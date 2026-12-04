#include "etl2md/query.hpp"

#include "calltree.hpp"
#include "capabilities.hpp"
#include "cursor.hpp"
#include "findings.hpp"
#include "grouping.hpp"
#include "io_metrics.hpp"
#include "offcpu.hpp"
#include "projection.hpp"
#include "ready_statistics.hpp"
#include "selection.hpp"
#include "timeline.hpp"
#include "validation.hpp"

#include <algorithm>
#include <bit>
#include <map>
#include <tuple>

namespace etl2md {
namespace {

constexpr std::size_t max_group_count = 65536;

bool ranked_io(QuerySort sort) {
    return sort == QuerySort::duration_desc || sort == QuerySort::bytes_desc;
}

template <typename Row>
Result<void> observe_io_group(Groups &groups, const GroupKey &key,
                              const Row &row, IoStatus status) {
    return groups.add(key,
                      {.evidence = row.completed.sequence ? row.completed.sequence
                                                          : row.started.sequence,
                       .status = status,
                       .bytes = io_bytes(row),
                       .elapsed = io_duration(row.started, row.completed)});
}

template <typename Row, typename Compare>
void page_ranked(std::vector<const Row *> &rows, std::size_t limit,
                 QueryResult &result, Compare compare) {
    result.matched_items = rows.size();
    const auto first = std::min(result.offset, rows.size());
    const auto last = first + std::min(limit, rows.size() - first);
    if (first == last) {
        return;
    }
    using Difference = std::iter_difference_t<decltype(rows.begin())>;
    auto begin = rows.begin();
    const auto end = rows.begin() + static_cast<Difference>(last);
    // Skip ordering earlier ranks when they outnumber the requested page.
    if (first > last - first) {
        const auto page = rows.begin() + static_cast<Difference>(first);
        std::nth_element(begin, page, rows.end(), compare);
        begin = page;
    }
    std::partial_sort(begin, end, rows.end(), compare);
    for (auto index = first; index < last; ++index) {
        result.items.emplace_back(*rows[index]);
    }
}

template <typename Row>
void page_ranked_io(std::vector<const Row *> &rows, const QuerySpec &spec,
                    QueryResult &result) {
    const auto measure = [&](const Row &row) {
        return spec.sort == QuerySort::bytes_desc
                   ? io_bytes(row)
                   : io_duration(row.started, row.completed);
    };
    page_ranked(rows, spec.limit, result, [&](const Row *lhs, const Row *rhs) {
        const auto left = measure(*lhs);
        const auto right = measure(*rhs);
        // Both pointers refer to rows in the same ordered index.
        return left == right ? lhs < rhs : left > right;
    });
}

} // namespace

const ResolvedSymbol *FunctionRow::sample_symbol(const CaptureSnapshot &capture) const {
    const auto *module = capture.modules().by_id(location.module);
    return resolved && module && capture.symbols()
               ? capture.symbols()->at({location.module, static_cast<std::uint32_t>(ip - module->image.base)})
               : nullptr;
}

PropertyMatch match_module(const CaptureSnapshot &capture, const Event &event,
                           const EventFilter &filter) {
    if (!filter.module) {
        return PropertyMatch::yes;
    }
    if (event.profile_state != ProfileState::decoded) {
        return PropertyMatch::no;
    }
    const auto id = capture.module_for(event, event.sample.instruction_pointer);
    if (id == 0) {
        return PropertyMatch::unknown;
    }
    return id == *filter.module ? PropertyMatch::yes : PropertyMatch::no;
}

PropertyMatch match_symbol(const CaptureSnapshot &capture, const Event &event,
                           const EventFilter &filter) {
    if (!filter.symbol && !filter.function_rva) {
        return PropertyMatch::yes;
    }
    if (event.profile_state != ProfileState::decoded) {
        return PropertyMatch::no;
    }
    const auto key =
        capture.symbol_address(event, event.sample.instruction_pointer);
    const auto &index = capture.symbols();
    const auto *symbol = index ? index->at(key) : nullptr;
    if (!symbol) {
        return PropertyMatch::unknown;
    }
    return (!filter.function_rva || symbol->function_rva == *filter.function_rva) &&
           (!filter.symbol || symbol->name.find(*filter.symbol) != std::string::npos)
               ? PropertyMatch::yes
               : PropertyMatch::no;
}

std::span<const Event> select_time(std::span<const Event> events,
                                   const EventFilter &filter) {
    const auto start = filter.from_ns
                           ? std::ranges::lower_bound(events, *filter.from_ns,
                                                      {}, &Event::time_ns)
                           : events.begin();
    const auto end =
        filter.to_ns
            ? std::ranges::lower_bound(start, events.end(), *filter.to_ns, {},
                                       &Event::time_ns)
        : filter.from_ns
            ? std::ranges::lower_bound(start, events.end(), unknown_time, {},
                                       &Event::time_ns)
            : events.end();
    return {start, end};
}

SchedulerNoticeRow decode_scheduler_notice(const CaptureSnapshot &capture, const Event &event,
                                          SchedulerNoticeKind kind) {
    SchedulerNoticeRow row{.kind = kind, .time = {event.time_ns, event.sequence}, .context = {},
                           .emitter_tid = event.header_tid, .cpu = event.cpu,
                           .from_cpu = {}, .to_cpu = {}};
    for (const auto &property : capture.properties(event)) {
        const auto *uns = std::get_if<std::uint64_t>(&property.value);
        const auto *sig = std::get_if<std::int64_t>(&property.value);
        const auto value = uns ? *uns : sig && *sig >= 0 ? static_cast<std::uint64_t>(*sig) : UINT64_MAX;
        const auto name = capture.property_name(property);
        if (name == "pid" && value > 0 && value <= INT32_MAX) {
            row.tid = static_cast<std::uint32_t>(value);
        } else if (value < UINT16_MAX) {
            if (name == "orig_cpu") {
                row.from_cpu = static_cast<std::uint16_t>(value);
            } else if (name == "target_cpu" || name == "dest_cpu") {
                row.to_cpu = static_cast<std::uint16_t>(value);
            }
        }
    }
    if (row.tid != unknown_os_id && event.time_ns != unknown_time) {
        const auto &identities = capture.identities();
        row.context.thread = identities.at(EntityKind::thread, row.tid, row.time);
        if (const auto *thread = identities.by_id(EntityKind::thread, row.context.thread)) {
            row.context.process = thread->owner_instance;
            row.pid = thread->owner_pid;
        }
    }
    return row;
}

bool matches(const Event &event, const EventFilter &filter) {
    return (!(filter.from_ns || filter.to_ns) ||
            event.time_ns != unknown_time) &&
           (!filter.from_ns || event.time_ns >= *filter.from_ns) &&
           (!filter.to_ns || event.time_ns < *filter.to_ns) &&
           matches_value(event.provider, filter.provider) &&
           matches_value(event.header_pid, filter.header_pid) &&
           matches_value(event.header_tid, filter.header_tid) &&
           matches_value(event.cpu, filter.cpu) &&
           matches_value(event.event_id, filter.event_id) &&
           matches_value(event.source_event, filter.perf_event) &&
           matches_value(event.level, filter.level) &&
           matches_value(event.opcode, filter.opcode) &&
           matches_value(event.sequence, filter.sequence) &&
           (!filter.sample_tid ||
            (event.profile_state == ProfileState::decoded &&
             event.sample.thread_id == *filter.sample_tid));
}

PropertyMatch match_context(const CaptureSnapshot &capture, const Event &event,
                            const EventFilter &filter) {
    if (!filter.process && !filter.thread && !filter.pid && !filter.tid) {
        return PropertyMatch::yes;
    }
    const auto context = capture.context(event);
    const auto &model = capture.identities();
    const auto *process = model.by_id(EntityKind::process, context.process);
    const auto *thread = model.by_id(EntityKind::thread, context.thread);
    if ((process && (!matches_value(context.process, filter.process) ||
                     !matches_value(process->os_id, filter.pid))) ||
        (thread && (!matches_value(context.thread, filter.thread) ||
                    !matches_value(thread->os_id, filter.tid)))) {
        return PropertyMatch::no;
    }
    if (((filter.process || filter.pid) && !process) ||
        ((filter.thread || filter.tid) && !thread)) {
        return PropertyMatch::unknown;
    }
    return PropertyMatch::yes;
}

bool matches_stack(const CaptureSnapshot &capture, const Event &event,
                   const EventFilter &filter) {
    if (!filter.stack) {
        return true;
    }
    const auto *link = capture.stacks().for_sample(event.sequence);
    return link && link->stack == *filter.stack;
}

namespace {

bool overlaps(const Lifetime &instance, const EventFilter &filter) {
    if (filter.to_ns && instance.first.ns >= *filter.to_ns) {
        return false;
    }
    if (!filter.from_ns) {
        return true;
    }
    if (instance.end && *instance.end == instance.first) {
        return instance.first.ns >= *filter.from_ns;
    }
    return !instance.end || instance.end->ns >= *filter.from_ns;
}

class EventCandidates {
  public:
    EventCandidates(const CaptureSnapshot &capture, const EventFilter &filter,
                    bool samples_only, bool newest_first)
        : events_(capture.events()), window_(select_time(events_, filter)),
          samples_only_(samples_only) {
        if (!window_.empty()) {
            const auto first =
                static_cast<std::size_t>(window_.data() - events_.data());
            const auto all_samples = capture.profile_event_indices();
            const auto start = std::ranges::lower_bound(all_samples, first);
            const auto end = std::ranges::lower_bound(start, all_samples.end(),
                                                      first + window_.size());
            samples_ = {start, end};
            if (newest_first) {
                const auto untimed = std::ranges::lower_bound(window_, unknown_time, {}, &Event::time_ns);
                const auto timed = static_cast<std::size_t>(untimed - window_.begin());
                // Reverse the time index only. Events without time stay last.
                newest_count_ = samples_only_
                    ? static_cast<std::size_t>(std::ranges::lower_bound(samples_, first + timed) - samples_.begin())
                    : timed;
            }
        }
    }

    [[nodiscard]] std::size_t size() const {
        return samples_only_ ? samples_.size() : window_.size();
    }

    [[nodiscard]] std::size_t sample_count() const { return samples_.size(); }

    [[nodiscard]] const Event &operator[](std::size_t index) const {
        if (index < newest_count_) {
            index = newest_count_ - 1 - index;
        }
        return samples_only_ ? events_[samples_[index]] : window_[index];
    }

  private:
    std::span<const Event> events_;
    std::span<const Event> window_;
    std::span<const std::size_t> samples_;
    std::size_t newest_count_{};
    bool samples_only_{};
};

} // namespace

bool selects_event(const CaptureSnapshot &capture, const Event &event,
                   const EventFilter &filter, QueryResult &result) {
    if (!matches(event, filter) || !matches_stack(capture, event, filter)) {
        return false;
    }
    const auto context = match_context(capture, event, filter);
    if (context == PropertyMatch::no) {
        return false;
    }
    const auto payload = match_properties(capture, event, filter);
    if (payload == PropertyMatch::no) {
        return false;
    }
    const auto module = match_module(capture, event, filter);
    const auto symbol = match_symbol(capture, event, filter);
    if (module == PropertyMatch::no || symbol == PropertyMatch::no) {
        return false;
    }
    const bool unresolved = context == PropertyMatch::unknown ||
                            module == PropertyMatch::unknown ||
                            symbol == PropertyMatch::unknown;
    const bool undecidable = payload == PropertyMatch::unknown;
    result.unresolved_context_events += unresolved;
    result.undecidable_events += undecidable;
    return !unresolved && !undecidable;
}

bool time_only(const EventFilter &filter) {
    EventFilter bounds;
    bounds.from_ns = filter.from_ns;
    bounds.to_ns = filter.to_ns;
    return filter == bounds;
}

namespace {

constexpr std::size_t bits_per_word = 64;
constexpr std::size_t words_per_block = 64;
constexpr std::size_t max_cached_candidates = 16uz * 1024 * 1024;

void append_event_page(const EventCandidates &candidates,
                       std::span<const std::uint64_t> masks,
                       std::span<const std::size_t> ranks, std::size_t limit,
                       QueryResult &result) {
    if (result.offset >= result.matched_items) {
        return;
    }
    const auto block = std::ranges::upper_bound(ranks, result.offset) - 1;
    auto skip = result.offset - *block;
    auto word =
        static_cast<std::size_t>(block - ranks.begin()) * words_per_block;
    for (; word < masks.size() && result.items.size() < limit; ++word) {
        auto mask = masks[word];
        const auto matches_here = static_cast<std::size_t>(std::popcount(mask));
        if (skip >= matches_here) {
            skip -= matches_here;
            continue;
        }
        while (skip != 0) {
            mask &= mask - 1;
            --skip;
        }
        while (mask != 0 && result.items.size() < limit) {
            const auto bit = static_cast<std::size_t>(std::countr_zero(mask));
            result.items.emplace_back(candidates[word * bits_per_word + bit]);
            mask &= mask - 1;
        }
    }
}

} // namespace

struct QueryExecution {
    static Result<QueryResult> run(const CaptureSnapshot &capture,
                                   const QuerySpec &spec, std::stop_token stop,
                                   EventPageCache *cache,
                                   const SampleVisitor *visitor);
};

Result<QueryResult> execute_query(const CaptureSnapshot &capture,
                                  const QuerySpec &spec, std::stop_token stop,
                                  EventPageCache *cache) {
    return QueryExecution::run(capture, spec, stop, cache, nullptr);
}

Result<QueryResult> QueryExecution::run(const CaptureSnapshot &capture,
                                        const QuerySpec &spec,
                                        std::stop_token stop,
                                        EventPageCache *cache,
                                        const SampleVisitor *visitor) {
    const auto valid = validate_query(capture, spec);
    if (!valid) {
        return std::unexpected(valid.error());
    }
    const auto &[stack_path, mixed_perf_samples, period_sort] = *valid;
    const auto &filter = spec.filter;
    const auto &stacks = capture.stacks();
    const bool functions = spec.view == View::cpu_functions;
    const bool cpu_view = spec.view == View::cpu_hotspots || spec.view == View::cpu_calltree || functions;
    const bool weighted_tree = spec.view == View::cpu_calltree && calltree_sorts_by_period(spec.sort);
    const bool module_view = spec.view == View::modules;
    const bool entity_view = spec.view == View::processes || spec.view == View::threads || module_view;
    const bool ready = spec.view == View::scheduler_ready;
    const bool blocked = spec.view == View::scheduler_blocked;
    const bool offcpu = spec.view == View::offcpu_hotspots || spec.view == View::offcpu_calltree;
    const bool scheduled = spec.view == View::scheduler_running || ready || blocked || offcpu;
    const bool scheduler_notices = spec.view == View::scheduler_wakeups || spec.view == View::scheduler_migrations;
    const bool disk_io = spec.view == View::disk_io;
    const bool file_io = spec.view == View::file_io;
    const bool usb_io = spec.view == View::usb_io;
    const bool grouped = !spec.group_by.empty();
    auto prefix = query_cursor_prefix(capture, spec);
    const auto offset = query_page_offset(spec.cursor, prefix);
    if (!offset) {
        return std::unexpected(offset.error());
    }
    QueryResult result{.items = {}, .offset = *offset, .cursor_prefix = prefix};
    result.items.reserve(spec.limit);
    const auto add_item = [&](const auto &item) {
        if (result.matched_items++ >= *offset &&
            result.items.size() < spec.limit) {
            result.items.emplace_back(item);
        }
    };
    const auto complete = [&]() -> Result<QueryResult> {
        if (*offset != 0 && *offset >= result.matched_items) {
            return std::unexpected("INVALID_CURSOR: position outside results");
        }
        return std::move(result);
    };

    if (spec.view == View::perf_metrics) {
        if (!query_view_available(capture, spec.view)) {
            return std::unexpected("VIEW_UNAVAILABLE: capture has no perf event attributes");
        }
        auto rest = filter;
        rest.text.reset();
        if (rest != EventFilter{}) {
            return std::unexpected("INVALID_FILTER: perf.metrics accepts text only");
        }
        const auto &metrics = capture.metadata().perf_metrics;
        for (std::size_t index = 0; index < metrics.size(); ++index) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            if (!filter.text || contains_text(metrics[index].name, *filter.text)) {
                add_item(PerfMetricRow{static_cast<std::uint32_t>(index + 1)});
            }
        }
        return complete();
    }
    if (offcpu) {
        if (const auto selected = populate_offcpu(capture, spec, result, stop); !selected) {
            return std::unexpected(selected.error());
        }
        return complete();
    }
    if (scheduler_notices) {
        Groups groups;
        for (const auto &event : select_time(capture.events(), filter)) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            const auto *metric = capture.perf_metric(event.source_event);
            const auto kind = metric ? scheduler_notice_kind(spec.view, *metric) : std::nullopt;
            if (!kind || !matches(event, filter)) {
                continue;
            }
            const auto payload = match_properties(capture, event, filter);
            result.undecidable_events += payload == PropertyMatch::unknown;
            if (payload != PropertyMatch::yes) {
                continue;
            }
            const auto row = decode_scheduler_notice(capture, event, *kind);
            if (!matches_operation(row, filter, result)) {
                continue;
            }
            if (grouped) {
                ++result.matched_events;
                if (const auto added = groups.add(group_key(spec, row), {.evidence = event.sequence}); !added) {
                    return std::unexpected(added.error());
                }
            } else {
                add_item(row);
            }
        }
        if (grouped) {
            if (const auto page = groups.page(capture, spec, result, stop); !page) {
                return std::unexpected(page.error());
            }
        }
        return complete();
    }

    if (spec.view == View::timeline) {
        if (const auto selected =
                populate_timeline(capture, spec, result, stop);
            !selected) {
            return std::unexpected(selected.error());
        }
        return complete();
    }
    if (spec.view == View::findings) {
        if (const auto selected =
                populate_findings(capture, spec, result, stop);
            !selected) {
            return std::unexpected(selected.error());
        }
        return complete();
    }
    if (spec.view == View::diagnose) {
        if (const auto diagnosis = populate_diagnosis(capture, spec, result, stop); !diagnosis) {
            return std::unexpected(diagnosis.error());
        }
        return complete();
    }
    if (spec.view == View::stack) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        for (std::size_t index = 0; index < stack_path->frames.size();
             ++index) {
            add_item(StackFrameRow{stack_path->frames[index], index});
        }
        return complete();
    }

    if (usb_io) {
        std::vector<const UsbOperation *> ranked;
        Groups groups;
        const auto operations = capture.usb().operations();
        const auto from = filter.from_ns.value_or(0);
        const auto to = filter.to_ns.value_or(unknown_time);
        const auto time = [](const UsbOperation &row) {
            return row.completed.ns;
        };
        for (auto it = std::ranges::lower_bound(operations, from, {}, time);
             it != operations.end() && time(*it) < to; ++it) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            const auto failed = usb_failed(*it);
            if (!matches_usb_filters(*it, failed, filter, result)) {
                continue;
            }
            auto &summary = result.usb_summary;
            summary.paired += it->requested_bytes.has_value();
            summary.known_transfers += it->transferred_bytes.has_value();
            summary.requested_bytes += it->requested_bytes.value_or(0);
            summary.transferred_bytes += it->transferred_bytes.value_or(0);
            summary.failed += failed;
            ++result.selected_operations;
            if (grouped) {
                const auto status = failed ? IoStatus::failed : IoStatus::success;
                if (const auto added = observe_io_group(groups, group_key(spec, *it, status), *it, status); !added) {
                    return std::unexpected(added.error());
                }
            } else if (ranked_io(spec.sort)) {
                ranked.push_back(&*it);
            } else {
                add_item(*it);
            }
        }
        if (grouped) {
            if (const auto page = groups.page(capture, spec, result, stop); !page) {
                return std::unexpected(page.error());
            }
        } else if (ranked_io(spec.sort)) {
            page_ranked_io(ranked, spec, result);
        }
        return complete();
    }
    if (scheduled || disk_io || file_io) {
        const auto from = filter.from_ns.value_or(0);
        const auto to = filter.to_ns.value_or(unknown_time);
        const auto matches_identity = [&](const auto &row) {
            return matches_operation(row, filter, result);
        };
        if (file_io) {
            const auto &files = capture.files();
            const auto operations = files.operations();
            const auto time = [](const FileOperation &row) {
                return row.started.ns;
            };
            const auto first =
                std::ranges::lower_bound(operations, from, {}, time);
            const auto last = std::ranges::lower_bound(
                std::ranges::subrange(first, operations.end()), to, {}, time);
            if (!grouped && !ranked_io(spec.sort) && !filter.path && !filter.path_exact &&
                !filter.file_operation && !filter.file_status && !filter.text && !filter.cpu &&
                !filter.tid && !filter.pid && !filter.thread &&
                !filter.process && !filter.perf_event && !filter.fd) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                result.matched_items = static_cast<std::size_t>(last - first);
                result.selected_operations = result.matched_items;
                result.file_summary = files.summarize(
                    static_cast<std::size_t>(first - operations.begin()),
                    static_cast<std::size_t>(last - operations.begin()));
                if (*offset < result.matched_items) {
                    const auto count =
                        std::min(spec.limit, result.matched_items - *offset);
                    // Both values are bounded by last - first for this range.
                    using Difference = std::iter_difference_t<decltype(first)>;
                    const auto page = first + static_cast<Difference>(*offset);
                    result.items.insert(result.items.end(), page,
                                        page + static_cast<Difference>(count));
                }
                return complete();
            }
            std::vector<const FileOperation *> ranked;
            Groups groups;
            for (auto it = first; it != last; ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if ((filter.file_operation && *filter.file_operation != it->kind) ||
                    !matches_file_filters(files, *it, filter, result)) {
                    continue;
                }
                result.file_summary.count(*it);
                ++result.selected_operations;
                if (grouped) {
                    const auto status = io_status(*it);
                    if (const auto added = observe_io_group(groups, group_key(files, spec, *it, status),
                                                             *it, status); !added) {
                        return std::unexpected(added.error());
                    }
                } else if (ranked_io(spec.sort)) {
                    ranked.push_back(&*it);
                } else {
                    add_item(*it);
                }
            }
            if (grouped) {
                if (const auto page = groups.page(capture, spec, result, stop); !page) {
                    return std::unexpected(page.error());
                }
            } else if (ranked_io(spec.sort)) {
                page_ranked_io(ranked, spec, result);
            }
            return complete();
        }
        if (disk_io) {
            std::vector<const DiskOperation *> ranked;
            Groups groups;
            const auto operations = capture.disk().operations();
            const auto time = [](const DiskOperation &row) {
                return row.completed.ns;
            };
            for (auto it = std::ranges::lower_bound(operations, from, {}, time);
                 it != operations.end() && time(*it) < to; ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if (!matches_disk_filters(*it, filter, result)) {
                    continue;
                }
                result.disk_summary.paired += it->started.ns != unknown_time;
                if (it->has_transfer && it->kind == DiskOperationKind::read) {
                    result.disk_summary.read_bytes += it->bytes;
                    ++result.disk_summary.known_transfers;
                } else if (it->has_transfer && it->kind == DiskOperationKind::write) {
                    result.disk_summary.written_bytes += it->bytes;
                    ++result.disk_summary.known_transfers;
                }
                if (it->has_completion_status()) {
                    ++result.disk_summary.known_status;
                    result.disk_summary.failed += it->completion_error != 0;
                }
                ++result.selected_operations;
                if (grouped) {
                    const auto status = io_status(*it);
                    if (const auto added = observe_io_group(groups, group_key(spec, *it, status), *it, status); !added) {
                        return std::unexpected(added.error());
                    }
                } else if (ranked_io(spec.sort)) {
                    ranked.push_back(&*it);
                } else {
                    add_item(*it);
                }
            }
            if (grouped) {
                if (const auto page = groups.page(capture, spec, result, stop); !page) {
                    return std::unexpected(page.error());
                }
            } else if (ranked_io(spec.sort)) {
                page_ranked_io(ranked, spec, result);
            }
            return complete();
        }
        if (blocked) {
            const auto intervals = capture.scheduler().blocked_intervals();
            const auto time = [](const ScheduledInterval &row) { return row.last.ns; };
            std::vector<const ScheduledInterval *> ranked;
            for (auto it = std::ranges::lower_bound(intervals, from, {}, time);
                 it != intervals.end() && time(*it) < to; ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if (matches_identity(*it)) {
                    if (spec.sort == QuerySort::duration_desc) {
                        ranked.push_back(&*it);
                    } else {
                        add_item(*it);
                    }
                }
            }
            if (spec.sort == QuerySort::duration_desc) {
                result.matched_items = ranked.size();
                const auto first = std::min(result.offset, ranked.size());
                const auto last = first + std::min(spec.limit, ranked.size() - first);
                std::partial_sort(ranked.begin(), ranked.begin() + static_cast<std::ptrdiff_t>(last),
                                  ranked.end(), [](const auto *lhs, const auto *rhs) {
                    const auto a = lhs->last.ns - lhs->first.ns;
                    const auto b = rhs->last.ns - rhs->first.ns;
                    return a != b ? a > b : lhs->last < rhs->last;
                });
                for (auto i = first; i < last; ++i) {
                    result.items.emplace_back(*ranked[i]);
                }
            }
            return complete();
        }
        if (ready) {
            const bool ranked = spec.sort == QuerySort::duration_desc;
            std::vector<ReadyObservation> durations;
            ReadySummary summary;
            const auto intervals = capture.scheduler().ready_intervals();
            const auto time = [](const ReadyInterval &row) {
                return row.latency.last.ns;
            };
            const auto first =
                std::ranges::lower_bound(intervals, from, {}, time);
            for (auto it = first; it != intervals.end() && time(*it) < to;
                 ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if (!matches_identity(it->latency)) {
                    continue;
                }
                const auto ns = it->latency.last.ns - it->latency.first.ns;
                durations.push_back(
                    {ns, static_cast<std::size_t>(it - intervals.begin())});
                if (ns > std::numeric_limits<std::uint64_t>::max() -
                             summary.total_ns) {
                    summary.total_overflow = true;
                } else {
                    summary.total_ns += ns;
                }
                if (!ranked) {
                    add_item(*it);
                }
            }
            if (!durations.empty()) {
                const auto ranks = ready_ranks(durations);
                const auto &p99 = intervals[ranks.p99.index].latency;
                summary.p50_ns = ranks.p50;
                summary.p95_ns = ranks.p95;
                summary.p99_ns = ranks.p99.ns;
                summary.max_ns = ranks.max;
                summary.p99_first_evidence = p99.first.sequence;
                summary.p99_last_evidence = p99.last.sequence;
                result.ready_summary = summary;
            }
            if (ranked) {
                result.matched_items = durations.size();
                const auto first_rank = std::min(result.offset, durations.size());
                const auto last_rank = first_rank + std::min(spec.limit, durations.size() - first_rank);
                std::partial_sort(durations.begin(), durations.begin() + static_cast<std::ptrdiff_t>(last_rank),
                                  durations.end(), [](const auto &a, const auto &b) {
                    return a.ns != b.ns ? a.ns > b.ns : a.index < b.index;
                });
                for (auto rank = first_rank; rank < last_rank; ++rank) {
                    result.items.emplace_back(intervals[durations[rank].index]);
                }
            }
            return complete();
        }
        for (auto row : capture.scheduler().intervals()) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            if (row.first.ns >= to) {
                break;
            }
            if (row.last.ns <= from || !matches_identity(row)) {
                continue;
            }
            row.first.ns = std::max(row.first.ns, from);
            row.last.ns = std::min(row.last.ns, to);
            add_item(row);
        }
        return complete();
    }

    if (module_view) {
        std::uint32_t id = 0;
        for (const auto &module : capture.modules().modules()) {
            ++id;
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            const auto start = module.image.time.ns;
            if (matches_value(id, filter.module) &&
                matches_value(module.process, filter.process) &&
                matches_value(module.image.pid, filter.pid) &&
                (!filter.to_ns || start < *filter.to_ns) &&
                (!filter.from_ns || !module.end ||
                 module.end->ns >= *filter.from_ns)) {
                add_item(ModuleRow{id});
            }
        }
        return complete();
    }
    if (entity_view) {
        const auto &identities = capture.identities();
        const auto kind = spec.view == View::processes ? EntityKind::process
                                                       : EntityKind::thread;
        std::uint32_t id = 0;
        for (const auto &instance : identities.lifetimes(kind)) {
            ++id;
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            if (!overlaps(instance, filter)) {
                continue;
            }
            if (kind == EntityKind::process) {
                if (!matches_value(id, filter.process) ||
                    !matches_value(instance.os_id, filter.pid)) {
                    continue;
                }
            } else if (!matches_value(id, filter.thread) ||
                       !matches_value(instance.os_id, filter.tid) ||
                       !matches_value(instance.owner_pid, filter.pid) ||
                       !matches_value(instance.owner_instance,
                                      filter.process)) {
                continue;
            }
            add_item(EntityRow{kind, id});
        }
        return complete();
    }

    const bool newest_first = spec.view == View::events && !grouped && spec.sort == QuerySort::time_desc;
    const EventCandidates candidates(capture, filter,
                                     cpu_view || filter.sample_tid ||
                                         filter.stack || filter.module ||
                                         filter.symbol, newest_first);
    // EventCandidates already enforces the time bounds.
    const bool selection_is_time_only = time_only(filter);
    if (spec.view == View::events && !grouped && selection_is_time_only) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        result.matched_items = candidates.size();
        result.matched_events = candidates.size();
        result.matched_samples = candidates.sample_count();
        for (auto pos = *offset;
             pos < candidates.size() && result.items.size() < spec.limit;
             ++pos) {
            result.items.emplace_back(candidates[pos]);
        }
        return complete();
    }
    if (spec.view == View::events && !grouped && cache && !filter.sequence &&
        candidates.size() <= max_cached_candidates) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        const auto same_capture = [&](const EventPageCache::Selection &entry) {
            return entry.capture == &capture &&
                   entry.revision == capture.revision();
        };
        const auto matches_selection =
            [&](const EventPageCache::Selection &entry) {
                return same_capture(entry) &&
                       entry.newest_first == newest_first &&
                       entry.filter == filter;
            };
        auto &recent = cache->recent_;
        auto &previous = cache->previous_;
        const bool recent_matches = matches_selection(recent);
        if (!recent_matches && matches_selection(previous)) {
            std::swap(recent, previous);
        } else if (!recent_matches) {
            EventPageCache::Selection prepared;
            prepared.capture = &capture;
            prepared.revision = capture.revision();
            prepared.filter = filter;
            prepared.newest_first = newest_first;
            prepared.candidates = candidates.size();
            prepared.matches.resize((candidates.size() + bits_per_word - 1) /
                                    bits_per_word);
            constexpr auto block_size = bits_per_word * words_per_block;
            prepared.block_ranks.reserve((candidates.size() + block_size - 1) /
                                         block_size);
            QueryResult summary;
            for (std::size_t index = 0; index < candidates.size(); ++index) {
                if (index % block_size == 0) {
                    if (stop.stop_requested()) {
                        return std::unexpected("CANCELLED: query cancelled");
                    }
                    prepared.block_ranks.push_back(summary.matched_items);
                }
                const auto &event = candidates[index];
                if (selects_event(capture, event, filter, summary)) {
                    const auto word = index / bits_per_word;
                    const auto bit = index % bits_per_word;
                    prepared.matches[word] |= std::uint64_t{1} << bit;
                    ++summary.matched_items;
                    summary.matched_samples +=
                        event.profile_state == ProfileState::decoded;
                }
            }
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            prepared.matched = summary.matched_items;
            prepared.samples = summary.matched_samples;
            prepared.unresolved = summary.unresolved_context_events;
            prepared.undecidable = summary.undecidable_events;
            if (same_capture(recent) &&
                recent.candidates <=
                    max_cached_candidates - prepared.candidates) {
                previous = std::move(recent);
            } else {
                previous = {};
            }
            recent = std::move(prepared);
        }
        result.matched_items = recent.matched;
        result.matched_events = recent.matched;
        result.matched_samples = recent.samples;
        result.unresolved_context_events = recent.unresolved;
        result.undecidable_events = recent.undecidable;
        append_event_page(candidates, recent.matches, recent.block_ranks,
                          spec.limit, result);
        return complete();
    }

    std::map<ProviderId, std::size_t> providers;
    std::map<std::pair<std::uint32_t, std::uint64_t>, HotspotRow> hotspots;
    std::map<std::tuple<StackScope, SymbolAddress, std::uint64_t, bool>,
             FunctionRow>
        function_counts;
    std::map<std::uint32_t, PathSamples> frequencies;
    Groups groups;
    LifetimeIndex::LookupCache lifetime_cache;
    std::size_t stack_hint = 0;
    const auto add_period = [&](std::optional<std::uint64_t> period) -> Result<void> {
        if (period && *period > UINT64_MAX - result.selected_period) {
            return std::unexpected("VALUE_OVERFLOW: selected perf periods exceed uint64");
        }
        result.selected_period += period.value_or(0);
        result.known_period_samples += period.has_value();
        return {};
    };
    const auto consume = [&](const Event &event) -> Result<void> {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        if (!selection_is_time_only && !selects_event(capture, event, filter, result)) {
            return {};
        }
        ++result.matched_events;
        const SampleStack *link = nullptr;
        if (event.profile_state == ProfileState::decoded) {
            ++result.matched_samples;
            if (cpu_view && !visitor) {
                link = stacks.for_sample(event.sequence, stack_hint);
                if (link) {
                    ++result.samples_with_stacks;
                    result.fragment_samples += link->fragment;
                }
            }
        }
        if (visitor) {
            return (*visitor)(event);
        }
        if (grouped) {
            const auto period = cpu_view && !mixed_perf_samples
                                    ? capture.perf_period(event) : std::nullopt;
            if (const auto added = add_period(period); !added) {
                return std::unexpected(added.error());
            }
            bool has_source_line = false;
            GroupValue distinct;
            auto *selected = spec.distinct_by ? &distinct : nullptr;
            const auto key = group_key(capture, spec, event, &lifetime_cache, &has_source_line, selected);
            return groups.add(key, {.evidence = event.sequence, .period = period, .has_source_line = has_source_line},
                              selected);
        }
        if (spec.view == View::events) {
            add_item(event);
        } else if (spec.view == View::providers) {
            ++providers[event.provider];
            if (providers.size() > max_group_count) {
                return std::unexpected(
                    "BUDGET_EXCEEDED: too many distinct providers");
            }
        } else if (functions) {
            const auto ip = event.sample.instruction_pointer;
            auto location = capture.symbol_address(event, ip);
            const auto &index = capture.symbols();
            const auto *symbol = index ? index->at(location) : nullptr;
            StackScope scope{};
            if (const auto *image = capture.modules().by_id(location.module)) {
                scope.process = image->process;
            } else {
                const auto ctx = capture.context(event);
                scope = {ctx.process, ctx.process ? 0 : ctx.thread,
                         (ctx.process || ctx.thread) ? 0 : event.sequence};
            }
            if (symbol) {
                location.rva = symbol->function_rva;
                ++result.samples_with_symbols;
            }
            const auto key = std::tuple{
                scope, location, location.module ? 0 : ip, symbol != nullptr};
            auto entry =
                function_counts
                    .try_emplace(key, FunctionRow{scope, location, ip, 0,
                                                  event.sequence,
                                                  link ? link->stack : 0,
                                                  symbol != nullptr})
                    .first;
            if (function_counts.size() > max_group_count) {
                return std::unexpected("BUDGET_EXCEEDED: too many distinct "
                                       "sampled functions or addresses");
            }
            auto &row = entry->second;
            ++row.count;
            row.samples_with_source_lines += symbol && !symbol->file.empty() && symbol->line != 0;
            const auto period = period_sort ? capture.perf_period(event) : std::nullopt;
            const bool known = period.has_value();
            const bool had_period = row.period.has_value();
            if (known) {
                if (const auto added = add_period(period); !added) {
                    return std::unexpected(added.error());
                }
                row.period = row.period.value_or(0) + *period;
                ++row.known_periods;
            }
            if ((known && !had_period) || (link && row.stack == 0 && (!had_period || known))) {
                row.ip = ip;
                row.evidence = event.sequence;
                row.stack = link ? link->stack : 0;
            }
        } else if (spec.view == View::cpu_hotspots) {
            const auto key = std::pair{event.sample.thread_id,
                                       event.sample.instruction_pointer};
            auto entry =
                hotspots
                    .try_emplace(key, HotspotRow{.sample = event.sample,
                                                 .evidence = event.sequence})
                    .first;
            if (hotspots.size() > max_group_count) {
                return std::unexpected("BUDGET_EXCEEDED: too many distinct "
                                       "sampled thread/address pairs");
            }
            ++entry->second.count;
            if (const auto period = capture.perf_period(event)) {
                if (const auto added = add_period(period); !added) {
                    return std::unexpected(added.error());
                }
                entry->second.period =
                    entry->second.period.value_or(0) + *period;
            }
            if (link && entry->second.stack == 0) {
                entry->second.evidence = event.sequence;
                entry->second.stack = link->stack;
            }
        } else if (spec.view == View::cpu_calltree && link) {
            auto &frequency =
                frequencies
                    .try_emplace(link->stack,
                                 PathSamples{.stack = link->stack,
                                             .first_sample = event.sequence})
                    .first->second;
            ++frequency.count;
            if (weighted_tree) {
                const auto period = capture.perf_period(event);
                if (const auto added = add_period(period); !added) {
                    return std::unexpected(added.error());
                }
                if (period && frequency.period.known == 0) {
                    frequency.first_period_sample = event.sequence;
                }
                frequency.period.sum += period.value_or(0);
                frequency.period.known += period.has_value();
            }
        }
        return {};
    };
    for (std::size_t index = 0; index < candidates.size(); ++index) {
        if (const auto consumed = consume(candidates[index]); !consumed) {
            return std::unexpected(consumed.error());
        }
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: query cancelled");
    }
    if (visitor) {
        return complete();
    }
    if (grouped) {
        if (const auto page = groups.page(capture, spec, result, stop); !page) {
            return std::unexpected(page.error());
        }
    } else if (spec.view == View::overview) {
        add_item(result.matched_events);
    } else if (spec.view == View::cpu_calltree) {
        std::vector<PathSamples> paths;
        paths.reserve(frequencies.size());
        for (const auto &entry : frequencies) {
            paths.push_back(entry.second);
        }
        const auto tree = build_calltree(stacks, paths, spec.max_depth, stop, spec.sort);
        if (!tree) {
            return std::unexpected(tree.error());
        }
        result.depth_limited_samples = tree->depth_limited_samples;
        for (const auto &row : tree->rows) {
            add_item(row);
        }
    } else if (functions) {
        std::vector<const FunctionRow *> ranked;
        ranked.reserve(function_counts.size());
        const auto before = [period_sort](const FunctionRow &left, const FunctionRow &right) {
            if (period_sort && left.period != right.period) {
                return left.period > right.period;
            }
            return left.count > right.count;
        };
        for (const auto &entry : function_counts) {
            const auto &function = entry.second;
            ranked.push_back(&function);
            if (function.resolved && (!result.leading_resolved_function ||
                before(function, *result.leading_resolved_function))) {
                result.leading_resolved_function = function;
            }
        }
        std::ranges::stable_sort(ranked, [&](const auto *left, const auto *right) {
            return before(*left, *right);
        });
        for (const auto *row : ranked) {
            add_item(*row);
        }
    } else if (spec.view == View::cpu_hotspots) {
        std::vector<const HotspotRow *> ranked;
        ranked.reserve(hotspots.size());
        for (const auto &[key, row] : hotspots) {
            ranked.push_back(&row);
        }
        page_ranked(ranked, spec.limit, result, [&](const auto *left, const auto *right) {
            if (period_sort && left->period != right->period) {
                return left->period > right->period;
            }
            if (left->count != right->count) {
                return left->count > right->count;
            }
            return std::tie(left->sample.thread_id,
                            left->sample.instruction_pointer) <
                   std::tie(right->sample.thread_id,
                            right->sample.instruction_pointer);
        });
    } else {
        for (const auto &[provider, count] : providers) {
            add_item(ProviderRow{.provider = provider, .count = count});
        }
    }
    return complete();
}

Result<QueryResult> visit_samples(const CaptureSnapshot &capture,
                                  const EventFilter &filter,
                                  const SampleVisitor &visitor,
                                  std::stop_token stop) {
    QuerySpec spec{};
    spec.view = View::cpu_hotspots;
    spec.filter = filter;
    return QueryExecution::run(capture, spec, stop, nullptr, &visitor);
}

} // namespace etl2md
