#include "etl2md/query.hpp"

#include "../core/digest.hpp"
#include "calltree.hpp"
#include "findings.hpp"
#include "ready_statistics.hpp"
#include "selection.hpp"
#include "timeline.hpp"

#include <algorithm>
#include <bit>
#include <map>
#include <tuple>

namespace etl2md {
namespace {

constexpr std::size_t max_group_count = 65536;

template <typename T>
void hash_filter(Digest &digest, const std::optional<T> &value) {
    digest.add(value.has_value());
    if (value) {
        digest.add(*value);
    }
}

std::string cursor_prefix(const CaptureSnapshot &capture,
                          const QuerySpec &spec) {
    const auto &filter = spec.filter;
    Digest digest;
    digest.add(capture.revision());
    digest.add(view_name(spec.view));
    digest.add(filter.provider ? provider_text(*filter.provider) : "");
    hash_filter(digest, filter.from_ns);
    hash_filter(digest, filter.to_ns);
    hash_filter(digest, filter.header_pid);
    hash_filter(digest, filter.header_tid);
    hash_filter(digest, filter.cpu);
    hash_filter(digest, filter.event_id);
    hash_filter(digest, filter.level);
    hash_filter(digest, filter.opcode);
    hash_filter(digest, filter.sequence);
    hash_filter(digest, filter.sample_tid);
    hash_filter(digest, filter.process);
    hash_filter(digest, filter.thread);
    hash_filter(digest, filter.pid);
    hash_filter(digest, filter.tid);
    hash_filter(digest, filter.stack);
    hash_filter(digest, filter.module);
    digest.add(filter.symbol.value_or(""));
    digest.add(spec.max_depth);
    if (spec.view == View::timeline) {
        hash_filter(digest, spec.bucket_ns);
        digest.add(
            timeline_metric_name(spec.metric.value_or(TimelineMetric::events)));
    }
    if (spec.view == View::findings) {
        hash_filter(digest, spec.bucket_ns);
        hash_filter(digest, spec.threshold);
        hash_filter(digest, spec.min_samples);
        digest.add(spec.rule ? finding_rule_name(*spec.rule) : "");
    }
    digest.add(filter.text.has_value());
    if (filter.text) {
        digest.add(*filter.text);
    }
    digest.add(filter.search_fields.size());
    for (const auto &field : filter.search_fields) {
        digest.add(field);
    }
    digest.add(filter.where.size());
    for (const auto &predicate : filter.where) {
        digest.add(predicate.field);
        digest.add(property_operator_name(predicate.op));
        if (predicate.value) {
            digest.add_property(*predicate.value);
        }
    }
    digest.add(spec.all_properties);
    digest.add(spec.fields.size());
    for (const auto &name : spec.fields) {
        digest.add(name);
    }
    if (spec.sort != QuerySort::native || spec.group_by != IoGroup::none ||
        filter.usb_device || filter.usb_pipe || filter.usb_transfer ||
        filter.usb_failed || filter.file_write || filter.path) {
        digest.add("io-options");
        digest.add(query_sort_name(spec.sort));
        digest.add(io_group_name(spec.group_by));
        hash_filter(digest, filter.usb_device);
        hash_filter(digest, filter.usb_pipe);
        digest.add(filter.usb_transfer ? usb_transfer_name(*filter.usb_transfer)
                                       : std::string_view{});
        hash_filter(digest, filter.usb_failed);
        hash_filter(digest, filter.file_write);
        digest.add(filter.path.value_or(""));
    }
    return "q1-" + digest.hex() + "-";
}

Result<std::size_t> page_offset(std::string_view cursor,
                                std::string_view prefix) {
    if (cursor.empty()) {
        return 0;
    }
    if (!cursor.starts_with(prefix)) {
        return std::unexpected("INVALID_CURSOR: query or capture changed");
    }
    cursor.remove_prefix(prefix.size());
    std::size_t offset = 0;
    const auto *first = cursor.data();
    const auto *end = first + cursor.size();
    const auto parsed = std::from_chars(first, end, offset);
    if (parsed.ec != std::errc{} || parsed.ptr != end || offset == 0) {
        return std::unexpected("INVALID_CURSOR: invalid position");
    }
    return offset;
}

std::optional<std::uint64_t> io_duration(EventTime start, EventTime end) {
    if (start.ns == unknown_time || end.ns == unknown_time ||
        end.ns < start.ns) {
        return {};
    }
    return end.ns - start.ns;
}

std::optional<std::uint64_t> io_bytes(const UsbOperation &row) {
    return row.transferred_bytes;
}

std::optional<std::uint64_t> io_bytes(const FileOperation &row) {
    return row.has_transfer ? std::optional<std::uint64_t>(row.transferred)
                            : std::nullopt;
}

std::optional<std::uint64_t> io_bytes(const DiskOperation &row) {
    return row.kind == DiskOperationKind::flush
               ? std::nullopt
               : std::optional<std::uint64_t>(row.bytes);
}

bool usb_failed(const UsbOperation &row) {
    return ((row.usbd_status | row.nt_status.value_or(0)) & 0x80000000U) != 0;
}

bool ranked_io(QuerySort sort) {
    return sort == QuerySort::duration_desc || sort == QuerySort::bytes_desc;
}

template <typename Row>
void page_ranked_io(std::vector<const Row *> &rows, const QuerySpec &spec,
                    QueryResult &result) {
    result.matched_items = rows.size();
    const auto first = std::min(result.offset, rows.size());
    const auto last = first + std::min(spec.limit, rows.size() - first);
    if (first == last) {
        return;
    }
    const auto measure = [&](const Row &row) {
        return spec.sort == QuerySort::bytes_desc
                   ? io_bytes(row)
                   : io_duration(row.started, row.completed);
    };
    std::partial_sort(rows.begin(), rows.begin() + last, rows.end(),
                      [&](const Row *lhs, const Row *rhs) {
                          const auto left = measure(*lhs);
                          const auto right = measure(*rhs);
                          // Both pointers refer to rows in the same ordered
                          // index.
                          return left == right ? lhs < rhs : left > right;
                      });
    for (auto index = first; index < last; ++index) {
        result.items.emplace_back(*rows[index]);
    }
}

struct IoGroupSamples {
    IoGroupRow row;
    std::vector<ReadyObservation> observations;

    template <typename Operation>
    void count(const Operation &operation, std::optional<bool> failure) {
        ++row.count;
        row.known_status += failure.has_value();
        row.failed += failure.value_or(false);
        if (const auto bytes = io_bytes(operation)) {
            ++row.known_bytes;
            row.bytes += *bytes;
        }
        if (const auto elapsed =
                io_duration(operation.started, operation.completed)) {
            if (observations.empty() || *elapsed > row.maximum) {
                row.maximum = *elapsed;
                row.evidence = operation.completed.sequence;
            }
            observations.push_back({*elapsed, observations.size()});
        }
    }
};

using UsbGroupKey = std::tuple<UsbProvider, std::uint64_t, std::uint64_t>;

template <typename Key, typename Label>
Result<void> page_io_groups(std::map<Key, IoGroupSamples> &groups,
                            const QuerySpec &spec, QueryResult &result,
                            Label label, std::stop_token stop) {
    for (auto &[key, group] : groups) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        group.row.label = label(key);
        group.row.durations = group.observations.size();
        if (!group.observations.empty()) {
            const auto ranks = ready_ranks(group.observations);
            group.row.p50 = ranks.p50;
            group.row.p95 = ranks.p95;
            group.row.p99 = ranks.p99.ns;
        }
    }
    std::vector<const IoGroupRow *> rows;
    rows.reserve(groups.size());
    for (const auto &[key, group] : groups) {
        rows.push_back(&group.row);
    }
    const auto measure =
        [&](const IoGroupRow &row) -> std::optional<std::uint64_t> {
        if (spec.sort == QuerySort::duration_desc) {
            return row.durations ? std::optional(row.maximum) : std::nullopt;
        }
        if (spec.sort == QuerySort::bytes_desc) {
            return row.known_bytes ? std::optional(row.bytes) : std::nullopt;
        }
        return row.count;
    };
    std::stable_sort(rows.begin(), rows.end(),
                     [&](const auto *lhs, const auto *rhs) {
                         return measure(*lhs) > measure(*rhs);
                     });
    result.matched_items = rows.size();
    const auto first = std::min(result.offset, rows.size());
    const auto last = first + std::min(spec.limit, rows.size() - first);
    for (auto index = first; index < last; ++index) {
        result.items.emplace_back(*rows[index]);
    }
    return {};
}

} // namespace

std::string query_cursor_prefix(const CaptureSnapshot &capture,
                                const QuerySpec &spec) {
    return cursor_prefix(capture, spec);
}

std::string_view query_sort_name(QuerySort sort) {
    switch (sort) {
    case QuerySort::native:
        return "native";
    case QuerySort::time_asc:
        return "time_asc";
    case QuerySort::duration_desc:
        return "duration_desc";
    case QuerySort::bytes_desc:
        return "bytes_desc";
    }
    return {};
}

std::string_view io_group_name(IoGroup group) {
    switch (group) {
    case IoGroup::none:
        return "none";
    case IoGroup::device:
        return "device";
    case IoGroup::pipe:
        return "pipe";
    case IoGroup::path:
        return "path";
    case IoGroup::thread:
        return "thread";
    }
    return {};
}

Result<QuerySort> parse_query_sort(std::string_view value) {
    for (const auto sort : {QuerySort::native, QuerySort::time_asc,
                            QuerySort::duration_desc, QuerySort::bytes_desc}) {
        if (query_sort_name(sort) == value) {
            return sort;
        }
    }
    return std::unexpected("INVALID_ARGUMENT: sort accepts native, time_asc, "
                           "duration_desc or bytes_desc");
}

Result<IoGroup> parse_io_group(std::string_view value) {
    for (const auto group : {IoGroup::none, IoGroup::device, IoGroup::pipe,
                             IoGroup::path, IoGroup::thread}) {
        if (io_group_name(group) == value) {
            return group;
        }
    }
    return std::unexpected("INVALID_ARGUMENT: group-by accepts device, pipe, "
                           "path or thread");
}

std::string describe_query_view(const CaptureSnapshot &capture, View view) {
    std::string result = "# " + std::string(view_name(view)) + "\n";
    const auto coverage = [&](std::size_t count) {
        result += "Availability: ";
        result += count == 0 ? "unavailable in this capture\n"
                             : std::to_string(count) + " decoded operations\n";
        result += "Sort: time_asc, duration_desc, bytes_desc. Unknown measures "
                  "sort last.\n";
    };
    const std::string_view time_cpu =
        "from_ns (inclusive), to_ns (exclusive), cpu";
    if (view == View::usb_io) {
        coverage(capture.usb().operations().size());
        result +=
            "Filters: " + std::string(time_cpu) +
            " at completion, usb_device, usb_pipe, usb_transfer, usb_status.\n"
            "Transfers: control, control_ex, bulk_or_interrupt, isochronous. "
            "Status: success or failed. Group by: device or pipe.\n"
            "Handles are capture-local decimal strings. For a PID, first use "
            "events with header_pid and inspect a dispatch for device and "
            "pipe.\n"
            "Example: etl2md query usb.etl --view usb.io --sort duration_desc "
            "--limit 5\n";
    } else if (view == View::file_io || view == View::disk_io) {
        const bool file = view == View::file_io;
        coverage(file ? capture.files().operations().size()
                      : capture.disk().operations().size());
        result +=
            "Filters: " + std::string(time_cpu) + ", process, thread, pid, tid";
        result +=
            file ? ", path (substring), operation (read or write). Time refers "
                   "to the request. Group by: path or thread.\n"
                 : ". Time refers to completion; identity refers to the "
                   "issuer.\n";
        if (file) {
            result +=
                "Example: etl2md query system.etli --storage disk --view "
                "file.io "
                "--path physical_part --operation write --sort duration_desc\n";
        }
    } else if (view == View::events) {
        result +=
            "Availability: " + std::to_string(capture.events().size()) +
            " retained headers\n"
            "Filters: time, cpu, provider, event_id, level, opcode, "
            "header_pid, header_tid, sample_tid, process, thread, pid, tid, "
            "stack, module, symbol, text, where. Use inspect to discover "
            "properties.\n";
    } else if (view == View::cpu_hotspots || view == View::cpu_functions ||
               view == View::cpu_calltree) {
        result +=
            "CPU samples: " + std::to_string(capture.profile_samples()) +
            "; linked stacks: " + std::to_string(capture.stacks().linked()) +
            ".\n";
        if (capture.metadata().stack_budget_exceeded) {
            result += "Stack correlation exceeded its budget. Use cpu.hotspots "
                      "for addresses or cpu.functions for module offsets.\n";
        }
        result += "Filters: time, cpu, sample_tid, process, thread, pid, tid, "
                  "module, stack and symbol when available.\n"
                  "Example: etl2md query system.etli --storage disk --view "
                  "cpu.hotspots --thread T9\n";
    } else if (view == View::scheduler_running ||
               view == View::scheduler_ready) {
        result += "Filters: " + std::string(time_cpu) +
                  ", process, thread, pid, tid.\n";
        if (view == View::scheduler_running) {
            result += "Bounded intervals: " +
                      std::to_string(capture.scheduler().intervals().size()) +
                      ".\n";
        } else {
            result +=
                "Completed ready intervals: " +
                std::to_string(capture.scheduler().ready_intervals().size()) +
                ".\n";
        }
    } else if (view == View::timeline) {
        result +=
            "Options: metric and bucket_ns. Filters depend on the metric. "
            "Time is a half-open window in nanoseconds.\nAvailable metrics:\n";
        for (const auto metric : timeline_metrics) {
            if (timeline_metric_available(capture, metric)) {
                result += "- ";
                result += timeline_metric_name(metric);
                result += '\n';
            }
        }
    } else if (view == View::findings) {
        result += "Options: rule, threshold, min_samples and bucket_ns where "
                  "applicable. "
                  "Available rules and threshold units:\n";
        for (const auto rule : finding_rules) {
            if (finding_rule_available(capture, rule)) {
                result += "- ";
                result += finding_rule_name(rule);
                result += " (";
                result += finding_rule_unit(rule);
                result += ")\n";
            }
        }
    } else if (view == View::processes || view == View::threads ||
               view == View::modules) {
        result += "Filters: time, process, pid";
        if (view == View::threads) {
            result += ", thread, tid";
        } else if (view == View::modules) {
            result += ", module";
        }
        result += ".\n";
    } else if (view == View::stack) {
        result += "Filter: stack instance ID. Linked samples: " +
                  std::to_string(capture.stacks().linked()) + ".\n";
    } else {
        result += "Use query with this view for capture-level event counts and "
                  "coverage.\n";
    }
    return result;
}

QueryFollowup query_followup(const QueryResult &result) {
    if (result.items.empty()) {
        return {};
    }
    const auto &item = result.items.front();
    if (const auto *usb = std::get_if<UsbOperation>(&item)) {
        return {usb->started.sequence, usb->completed.sequence};
    }
    if (const auto *file = std::get_if<FileOperation>(&item)) {
        constexpr std::uint64_t padding = 1'000'000;
        const auto end = file->completed.ns == unknown_time
                             ? file->started.ns
                             : file->completed.ns;
        return {file->started.sequence, file->completed.sequence,
                file->context.thread,
                file->started.ns - std::min(padding, file->started.ns),
                std::min(end, unknown_time - padding - 1) + padding};
    }
    if (const auto *disk = std::get_if<DiskOperation>(&item)) {
        return {disk->started.sequence, disk->completed.sequence};
    }
    if (const auto *group = std::get_if<IoGroupRow>(&item)) {
        return {0, group->evidence};
    }
    return {};
}

Result<View> parse_view(std::string_view value) {
    if (value == "events") {
        return View::events;
    }
    if (value == "providers") {
        return View::providers;
    }
    if (value == "overview") {
        return View::overview;
    }
    if (value == "processes") {
        return View::processes;
    }
    if (value == "threads") {
        return View::threads;
    }
    if (value == "modules") {
        return View::modules;
    }
    if (value == "cpu.hotspots") {
        return View::cpu_hotspots;
    }
    if (value == "cpu.functions") {
        return View::cpu_functions;
    }
    if (value == "cpu.calltree") {
        return View::cpu_calltree;
    }
    if (value == "scheduler.running") {
        return View::scheduler_running;
    }
    if (value == "scheduler.ready") {
        return View::scheduler_ready;
    }
    if (value == "disk.io") {
        return View::disk_io;
    }
    if (value == "timeline") {
        return View::timeline;
    }
    if (value == "findings") {
        return View::findings;
    }
    if (value == "file.io") {
        return View::file_io;
    }
    if (value == "usb.io") {
        return View::usb_io;
    }
    if (value == "stack") {
        return View::stack;
    }
    return std::unexpected("VIEW_UNAVAILABLE: use overview, providers, "
                           "processes, threads, modules, events, CPU views "
                           "or scheduler views");
}

std::string_view view_name(View view) {
    switch (view) {
    case View::overview:
        return "overview";
    case View::providers:
        return "providers";
    case View::processes:
        return "processes";
    case View::threads:
        return "threads";
    case View::modules:
        return "modules";
    case View::events:
        return "events";
    case View::cpu_hotspots:
        return "cpu.hotspots";
    case View::cpu_functions:
        return "cpu.functions";
    case View::cpu_calltree:
        return "cpu.calltree";
    case View::scheduler_running:
        return "scheduler.running";
    case View::scheduler_ready:
        return "scheduler.ready";
    case View::disk_io:
        return "disk.io";
    case View::file_io:
        return "file.io";
    case View::usb_io:
        return "usb.io";
    case View::timeline:
        return "timeline";
    case View::findings:
        return "findings";
    case View::stack:
        return "stack";
    }
    return {};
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
    if (!filter.symbol) {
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
    return symbol->name.find(*filter.symbol) != std::string::npos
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
                    bool samples_only)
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
        }
    }

    [[nodiscard]] std::size_t size() const {
        return samples_only_ ? samples_.size() : window_.size();
    }

    [[nodiscard]] std::size_t sample_count() const { return samples_.size(); }

    [[nodiscard]] const Event &operator[](std::size_t index) const {
        return samples_only_ ? events_[samples_[index]] : window_[index];
    }

  private:
    std::span<const Event> events_;
    std::span<const Event> window_;
    std::span<const std::size_t> samples_;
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

bool time_only(EventFilter filter) {
    filter.from_ns.reset();
    filter.to_ns.reset();
    return filter == EventFilter{};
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
    if (view_name(spec.view).empty() || spec.filter.from_ns == unknown_time ||
        spec.filter.to_ns == unknown_time ||
        (spec.filter.from_ns && spec.filter.to_ns &&
         *spec.filter.from_ns >= *spec.filter.to_ns)) {
        return std::unexpected(
            "INVALID_FILTER: expected a valid view and [from_ns, to_ns) range");
    }
    if (spec.limit == 0 || spec.limit > 500 || spec.max_bytes == 0 ||
        spec.max_bytes > max_page_bytes || spec.max_tokens == 0 ||
        spec.max_tokens > max_page_tokens) {
        return std::unexpected("INVALID_BUDGET: limit 1..500, max_bytes "
                               "1..65536, max_tokens 1..8000");
    }
    const auto valid_field = [](std::string_view field) {
        return !field.empty() && field.size() <= 512 &&
               field.find('\0') == std::string_view::npos;
    };
    if (spec.fields.size() > 32 || spec.filter.search_fields.size() > 32 ||
        spec.filter.where.size() > 32 ||
        (!spec.filter.search_fields.empty() && !spec.filter.text) ||
        (spec.filter.text &&
         (spec.filter.text->empty() || spec.filter.text->size() > 1024)) ||
        (spec.view != View::events &&
         (!spec.fields.empty() || spec.all_properties)) ||
        !std::ranges::all_of(spec.fields, valid_field) ||
        !std::ranges::all_of(spec.filter.search_fields, valid_field)) {
        return std::unexpected(
            "INVALID_FILTER: invalid property projection or search scope");
    }
    for (const auto &predicate : spec.filter.where) {
        if (!valid_field(predicate.field) ||
            property_operator_name(predicate.op).empty() ||
            ((predicate.op == PropertyOperator::exists) ==
             predicate.value.has_value())) {
            return std::unexpected(
                "INVALID_FILTER: invalid property predicate");
        }
    }
    const bool functions = spec.view == View::cpu_functions;
    const bool cpu_view = spec.view == View::cpu_hotspots ||
                          spec.view == View::cpu_calltree || functions;
    if (cpu_view && capture.profile_samples() == 0) {
        return std::unexpected(
            "VIEW_UNAVAILABLE: capture has no decodable PerfInfo CPU samples");
    }
    if (spec.max_depth == 0 || spec.max_depth > 64) {
        return std::unexpected(
            "INVALID_ARGUMENT: max_depth must be within 1..64");
    }
    const auto &stacks = capture.stacks();
    if (spec.view == View::cpu_calltree && stacks.linked() == 0) {
        return std::unexpected(
            capture.metadata().stack_budget_exceeded
                ? "VIEW_UNAVAILABLE: stack correlation exceeded its budget"
                : "VIEW_UNAVAILABLE: no CPU samples linked to a StackWalk");
    }
    const bool module_view = spec.view == View::modules;
    const bool entity_view = spec.view == View::processes ||
                             spec.view == View::threads || module_view;
    const auto &filter = spec.filter;
    const bool running = spec.view == View::scheduler_running;
    const bool ready = spec.view == View::scheduler_ready;
    const bool scheduled = running || ready;
    const bool disk_io = spec.view == View::disk_io;
    const bool file_io = spec.view == View::file_io;
    const bool usb_io = spec.view == View::usb_io;
    if (query_sort_name(spec.sort).empty() ||
        io_group_name(spec.group_by).empty() ||
        (spec.sort != QuerySort::native && !disk_io && !file_io && !usb_io)) {
        return std::unexpected("INVALID_ARGUMENT: sort is supported on usb.io, "
                               "file.io and disk.io; see describe");
    }
    const bool grouped = spec.group_by != IoGroup::none;
    const bool usb_group =
        spec.group_by == IoGroup::device || spec.group_by == IoGroup::pipe;
    if (grouped &&
        (spec.sort == QuerySort::time_asc || !(usb_group ? usb_io : file_io))) {
        return std::unexpected("INVALID_ARGUMENT: group usb.io by device or "
                               "pipe and file.io by path or thread. Sort "
                               "groups by duration_desc or bytes_desc");
    }
    if ((!usb_io && (filter.usb_device || filter.usb_pipe ||
                     filter.usb_transfer || filter.usb_failed)) ||
        (!file_io && (filter.path || filter.file_write))) {
        return std::unexpected("INVALID_FILTER: USB filters require usb.io; "
                               "path and operation require file.io");
    }
    if (filter.path && (filter.path->empty() || filter.path->size() > 1024 ||
                        filter.path->find('\0') != std::string::npos)) {
        return std::unexpected(
            "INVALID_FILTER: path must contain 1..1024 bytes");
    }
    if ((spec.view != View::timeline && spec.metric) ||
        (spec.view != View::timeline && spec.view != View::findings &&
         spec.bucket_ns)) {
        return std::unexpected("INVALID_ARGUMENT: metric requires timeline. "
                               "Bucket width requires timeline or findings");
    }
    if (spec.view != View::findings &&
        (spec.rule || spec.threshold || spec.min_samples)) {
        return std::unexpected("INVALID_ARGUMENT: rule, threshold and sample "
                               "minimum require findings");
    }
    if (usb_io &&
        (filter.process || filter.thread || filter.pid || filter.tid)) {
        return std::unexpected(
            "INVALID_FILTER: usb.io has no per-process attribution; query "
            "events with header_pid, inspect a dispatch, then filter usb.io "
            "by usb_device or usb_pipe");
    }
    if ((scheduled || disk_io || file_io || usb_io) &&
        (filter.provider || filter.header_pid || filter.header_tid ||
         filter.event_id || filter.level || filter.opcode || filter.sequence ||
         filter.sample_tid || (!file_io && filter.text) || filter.symbol ||
         filter.stack || filter.module || !filter.where.empty() ||
         !filter.search_fields.empty())) {
        return std::unexpected(
            "INVALID_FILTER: " + std::string(view_name(spec.view)) +
            (usb_io ? " accepts time, CPU, device, pipe, transfer and status "
                      "filters; see describe"
             : file_io
                 ? " accepts time, CPU, identity, path and operation filters"
                 : " accepts time, CPU and identity filters only"));
    }
    if (disk_io && capture.disk().operations().empty()) {
        return std::unexpected(
            "VIEW_UNAVAILABLE: no decoded disk I/O completions");
    }
    if (file_io && capture.files().operations().empty()) {
        return std::unexpected(
            "VIEW_UNAVAILABLE: no decoded file read or write requests; "
            "use an ETL or V5 index with FileIo events");
    }
    if (usb_io && capture.usb().operations().empty()) {
        return std::unexpected("VIEW_UNAVAILABLE: no decoded UCX or USBPORT "
                               "transfer completions");
    }
    if (running && capture.scheduler().intervals().empty()) {
        return std::unexpected(
            capture.scheduler().limited()
                ? "VIEW_UNAVAILABLE: no bounded CSwitch intervals within the "
                  "retention budget"
                : "VIEW_UNAVAILABLE: no bounded CSwitch intervals");
    }
    if (ready && !capture.scheduler().has_ready_evidence()) {
        return std::unexpected("VIEW_UNAVAILABLE: capture has no ReadyThread "
                               "or CSwitch Ready records");
    }
    if (entity_view &&
        (filter.provider || filter.header_pid || filter.header_tid ||
         filter.cpu || filter.event_id || filter.level || filter.opcode ||
         filter.sequence || filter.sample_tid || filter.text || filter.symbol ||
         !filter.where.empty() || filter.stack ||
         (!module_view && filter.module) ||
         (spec.view != View::threads && (filter.thread || filter.tid)))) {
        return std::unexpected("INVALID_FILTER: entity views accept time and "
                               "identity filters only");
    }
    if (spec.view == View::stack &&
        (!filter.stack || filter.from_ns || filter.to_ns || filter.provider ||
         filter.header_pid || filter.header_tid || filter.cpu ||
         filter.event_id || filter.level || filter.opcode || filter.sequence ||
         filter.sample_tid || filter.text || !filter.where.empty() ||
         filter.process || filter.thread || filter.pid || filter.tid ||
         filter.module || filter.symbol)) {
        return std::unexpected(
            "INVALID_FILTER: the stack view accepts only a stack ID");
    }
    const auto *stack_path =
        filter.stack ? stacks.path(*filter.stack) : nullptr;
    if (filter.symbol && !valid_field(*filter.symbol)) {
        return std::unexpected("INVALID_FILTER: invalid symbol name");
    }
    if (filter.symbol && !capture.symbols()) {
        return std::unexpected("VIEW_UNAVAILABLE: local symbols are disabled");
    }
    if (filter.stack && !stack_path) {
        return std::unexpected(
            "STACK_NOT_FOUND: stack ID is absent from the capture");
    }
    if (filter.module && !capture.modules().by_id(*filter.module)) {
        return std::unexpected(
            "MODULE_NOT_FOUND: module ID is absent from the capture");
    }
    const auto &identities = capture.identities();
    if ((filter.process &&
         !identities.by_id(EntityKind::process, *filter.process)) ||
        (filter.thread &&
         !identities.by_id(EntityKind::thread, *filter.thread))) {
        return std::unexpected(
            "ENTITY_NOT_FOUND: identity is absent from the capture");
    }
    auto prefix = cursor_prefix(capture, spec);
    const auto offset = page_offset(spec.cursor, prefix);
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
        std::map<UsbGroupKey, IoGroupSamples> groups;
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
            if ((filter.cpu && *filter.cpu != it->cpu) ||
                (filter.usb_device && *filter.usb_device != it->device) ||
                (filter.usb_transfer && *filter.usb_transfer != it->kind) ||
                (filter.usb_failed && *filter.usb_failed != failed)) {
                continue;
            }
            if (filter.usb_pipe &&
                (it->pipe == 0 || *filter.usb_pipe != it->pipe)) {
                result.undecidable_events += it->pipe == 0;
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
                const auto pipe = spec.group_by == IoGroup::pipe ? it->pipe : 0;
                groups[{it->provider, it->device, pipe}].count(*it, failed);
            } else if (ranked_io(spec.sort)) {
                ranked.push_back(&*it);
            } else {
                add_item(*it);
            }
        }
        if (grouped) {
            const auto label = [&](const UsbGroupKey &key) {
                const auto &[provider, device, pipe] = key;
                auto name =
                    std::string(provider == UsbProvider::ucx ? "UCX"
                                                             : "USBPORT") +
                    " device " + std::to_string(device);
                if (spec.group_by == IoGroup::pipe) {
                    name += pipe != 0 ? " pipe " + std::to_string(pipe)
                                      : " pipe N/A";
                }
                return name;
            };
            if (const auto page =
                    page_io_groups(groups, spec, result, label, stop);
                !page) {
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
            if (!grouped && !ranked_io(spec.sort) && !filter.path &&
                !filter.file_write && !filter.text && !filter.cpu &&
                !filter.tid && !filter.pid && !filter.thread &&
                !filter.process) {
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
            std::map<std::uint32_t, IoGroupSamples> groups;
            for (auto it = first; it != last; ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if ((filter.file_write && *filter.file_write != it->write) ||
                    !matches_identity(*it)) {
                    continue;
                }
                if (filter.text || filter.path) {
                    const auto path = files.path(it->path);
                    result.undecidable_events += path.empty();
                    if ((filter.text && !contains_text(path, *filter.text)) ||
                        (filter.path && !contains_text(path, *filter.path))) {
                        continue;
                    }
                }
                result.file_summary.count(*it);
                ++result.selected_operations;
                if (grouped) {
                    const auto key = spec.group_by == IoGroup::path
                                         ? it->path
                                         : it->context.thread;
                    const auto failure =
                        it->completed.ns == unknown_time
                            ? std::nullopt
                            : std::optional((it->status & 0x80000000U) != 0);
                    groups[key].count(*it, failure);
                    if (groups.size() > max_group_count) {
                        return std::unexpected("BUDGET_EXCEEDED: too many I/O "
                                               "groups; narrow time or path");
                    }
                } else if (ranked_io(spec.sort)) {
                    ranked.push_back(&*it);
                } else {
                    add_item(*it);
                }
            }
            if (grouped) {
                const auto label = [&](std::uint32_t id) {
                    if (spec.group_by == IoGroup::thread) {
                        return id == 0 ? std::string("N/A")
                                       : "T" + std::to_string(id);
                    }
                    const auto path = files.path(id);
                    return std::string(path.empty() ? "N/A" : path);
                };
                if (const auto page =
                        page_io_groups(groups, spec, result, label, stop);
                    !page) {
                    return std::unexpected(page.error());
                }
            } else if (ranked_io(spec.sort)) {
                page_ranked_io(ranked, spec, result);
            }
            return complete();
        }
        if (disk_io) {
            std::vector<const DiskOperation *> ranked;
            const auto operations = capture.disk().operations();
            const auto time = [](const DiskOperation &row) {
                return row.completed.ns;
            };
            for (auto it = std::ranges::lower_bound(operations, from, {}, time);
                 it != operations.end() && time(*it) < to; ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if (!matches_identity(*it)) {
                    continue;
                }
                result.disk_summary.paired += it->started.ns != unknown_time;
                if (it->kind == DiskOperationKind::read) {
                    result.disk_summary.read_bytes += it->bytes;
                } else if (it->kind == DiskOperationKind::write) {
                    result.disk_summary.written_bytes += it->bytes;
                }
                ++result.selected_operations;
                if (ranked_io(spec.sort)) {
                    ranked.push_back(&*it);
                } else {
                    add_item(*it);
                }
            }
            if (ranked_io(spec.sort)) {
                page_ranked_io(ranked, spec, result);
            }
            return complete();
        }
        if (ready) {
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
                add_item(*it);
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

    const EventCandidates candidates(capture, filter,
                                     cpu_view || filter.sample_tid ||
                                         filter.stack || filter.module ||
                                         filter.symbol);
    if (spec.view == View::events && time_only(filter)) {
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
    if (spec.view == View::events && cache && !filter.sequence &&
        candidates.size() <= max_cached_candidates) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        if (cache->capture_ != &capture ||
            cache->revision_ != capture.revision() ||
            cache->filter_ != filter) {
            EventPageCache prepared;
            prepared.capture_ = &capture;
            prepared.revision_ = capture.revision();
            prepared.filter_ = filter;
            prepared.matches_.resize((candidates.size() + bits_per_word - 1) /
                                     bits_per_word);
            constexpr auto block_size = bits_per_word * words_per_block;
            prepared.block_ranks_.reserve((candidates.size() + block_size - 1) /
                                          block_size);
            auto &summary = prepared.summary_;
            for (std::size_t index = 0; index < candidates.size(); ++index) {
                if (index % block_size == 0) {
                    if (stop.stop_requested()) {
                        return std::unexpected("CANCELLED: query cancelled");
                    }
                    prepared.block_ranks_.push_back(summary.matched_items);
                }
                const auto &event = candidates[index];
                if (selects_event(capture, event, filter, summary)) {
                    const auto word = index / bits_per_word;
                    const auto bit = index % bits_per_word;
                    prepared.matches_[word] |= std::uint64_t{1} << bit;
                    ++summary.matched_items;
                    summary.matched_samples +=
                        event.profile_state == ProfileState::decoded;
                }
            }
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            summary.matched_events = summary.matched_items;
            *cache = std::move(prepared);
        }
        result.matched_items = cache->summary_.matched_items;
        result.matched_events = cache->summary_.matched_events;
        result.matched_samples = cache->summary_.matched_samples;
        result.unresolved_context_events =
            cache->summary_.unresolved_context_events;
        result.undecidable_events = cache->summary_.undecidable_events;
        append_event_page(candidates, cache->matches_, cache->block_ranks_,
                          spec.limit, result);
        return complete();
    }

    std::map<ProviderId, std::size_t> providers;
    std::map<std::pair<std::uint32_t, std::uint64_t>, HotspotRow> hotspots;
    std::map<std::tuple<StackScope, SymbolAddress, std::uint64_t, bool>,
             FunctionRow>
        function_counts;
    std::map<std::uint32_t, PathSamples> frequencies;
    const auto consume = [&](const Event &event) -> Result<void> {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        if (!selects_event(capture, event, filter, result)) {
            return {};
        }
        ++result.matched_events;
        const SampleStack *link = nullptr;
        if (event.profile_state == ProfileState::decoded) {
            ++result.matched_samples;
            if (cpu_view && !visitor) {
                link = stacks.for_sample(event.sequence);
                if (link) {
                    ++result.samples_with_stacks;
                    result.fragment_samples += link->fragment;
                }
            }
        }
        if (visitor) {
            return (*visitor)(event);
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
            if (link && row.stack == 0) {
                row.ip = ip;
                row.evidence = event.sequence;
                row.stack = link->stack;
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
    if (spec.view == View::overview) {
        add_item(result.matched_events);
    } else if (spec.view == View::cpu_calltree) {
        std::vector<PathSamples> paths;
        paths.reserve(frequencies.size());
        for (const auto &entry : frequencies) {
            paths.push_back(entry.second);
        }
        const auto tree = build_calltree(stacks, paths, spec.max_depth, stop);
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
        for (const auto &entry : function_counts) {
            ranked.push_back(&entry.second);
        }
        std::ranges::stable_sort(ranked, std::ranges::greater{},
                                 [](const auto *row) { return row->count; });
        for (const auto *row : ranked) {
            add_item(*row);
        }
    } else if (spec.view == View::cpu_hotspots) {
        std::vector<HotspotRow> ranked;
        ranked.reserve(hotspots.size());
        for (const auto &[key, row] : hotspots) {
            ranked.push_back(row);
        }
        std::ranges::sort(ranked, [](const auto &left, const auto &right) {
            if (left.count != right.count) {
                return left.count > right.count;
            }
            return std::tie(left.sample.thread_id,
                            left.sample.instruction_pointer) <
                   std::tie(right.sample.thread_id,
                            right.sample.instruction_pointer);
        });
        for (const auto &row : ranked) {
            add_item(row);
        }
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
