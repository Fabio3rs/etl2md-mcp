#include "compare_plan.hpp"

#include "../core/digest.hpp"
#include "capabilities.hpp"
#include "cursor.hpp"
#include "grouping.hpp"
#include "perf_stat.hpp"
#include "selection.hpp"
#include "timeline.hpp"

#include <algorithm>
#include <charconv>
#include <map>
#include <ranges>

namespace etl2md {
namespace {

constexpr std::size_t max_groups = 65'536;

struct Build {
    std::string module{};
    std::uint64_t size{};
    std::uint32_t checksum{}, timestamp{};
    std::string build_id{};
    auto operator<=>(const Build &) const = default;
};

struct HotspotKey {
    Build build;
    std::uint64_t rva{};
    std::string symbol;
    auto operator<=>(const HotspotKey &) const = default;
};

struct Group {
    std::uint64_t count{};
    std::uint64_t period{};
    std::uint64_t evidence{};
    std::uint32_t stack{};
    Build build;
    std::uint64_t rva{};
    bool ambiguous{};
};

using Groups = std::map<HotspotKey, Group>;

struct Hotspots {
    Groups groups;
    CompareCoverage coverage;
};

struct OverviewMetric {
    std::string_view label;
    TimelineMetric metric;
    bool explicit_only{};
};

constexpr std::array overview_metrics{
    OverviewMetric{"Timed events", TimelineMetric::events},
    OverviewMetric{"CPU samples", TimelineMetric::cpu_samples},
    OverviewMetric{"Scheduled time including idle (ns)",
                   TimelineMetric::scheduled_ns},
    OverviewMetric{"Observed non-idle scheduled time (ns)", TimelineMetric::scheduler_busy_ns, true},
    OverviewMetric{"Ready latency P99 (ns)", TimelineMetric::ready_ns},
    OverviewMetric{"Disk read bytes", TimelineMetric::disk_read_bytes},
    OverviewMetric{"Disk write bytes", TimelineMetric::disk_write_bytes},
    OverviewMetric{"File read transferred bytes",
                   TimelineMetric::file_read_bytes},
    OverviewMetric{"File write transferred bytes",
                   TimelineMetric::file_write_bytes},
    OverviewMetric{"Blocked time (ns)", TimelineMetric::blocked_ns, true},
    OverviewMetric{"Off-CPU time (ns)", TimelineMetric::offcpu_ns, true},
    OverviewMetric{"Sum of file read latencies (ns)", TimelineMetric::file_read_ns, true},
    OverviewMetric{"Sum of file write latencies (ns)", TimelineMetric::file_write_ns, true},
    OverviewMetric{"Sum of file sync latencies (ns)", TimelineMetric::file_sync_ns, true},
    OverviewMetric{"Sum of disk read latencies (ns)", TimelineMetric::disk_read_ns, true},
    OverviewMetric{"Sum of disk write latencies (ns)", TimelineMetric::disk_write_ns, true},
    OverviewMetric{"Sum of disk flush latencies (ns)", TimelineMetric::disk_flush_ns, true},
    OverviewMetric{"USB transfer latency (ns)", TimelineMetric::usb_transfer_ns, true},
    OverviewMetric{"USB completion interval (ns)", TimelineMetric::usb_completion_interval_ns, true},
    OverviewMetric{"USB completion interval overlap (ns)", TimelineMetric::usb_completion_overlap_ns, true},
    OverviewMetric{"DXGI Present call interval (ns)", TimelineMetric::dxgi_present_interval_ns, true},
    OverviewMetric{"DXGK render DMA packet duration (ns)", TimelineMetric::dxgkrnl_render_dma_ns, true},
    OverviewMetric{"Observed DXGK render active time (ns)", TimelineMetric::dxgkrnl_render_active_ns, true},
    OverviewMetric{"Successful futex wait (ns)", TimelineMetric::futex_wait_ns, true},
    OverviewMetric{"Recorded counter delta", TimelineMetric::perf_stat_delta, true},
    OverviewMetric{"Anonymous RSS (bytes)", TimelineMetric::rss_anon_bytes, true},
    OverviewMetric{"File RSS (bytes)", TimelineMetric::rss_file_bytes, true},
    OverviewMetric{"Shared RSS (bytes)", TimelineMetric::rss_shared_bytes, true},
    OverviewMetric{"Windows working set (pages)", TimelineMetric::windows_working_set_pages, true},
    OverviewMetric{"Windows private working set (pages)", TimelineMetric::windows_private_working_set_pages, true},
    OverviewMetric{"Windows commit (pages)", TimelineMetric::windows_commit_pages, true}};

std::string module_name(std::string_view path, bool fold_case) {
    std::string name(path.substr(path.find_last_of("/\\") + 1));
    if (fold_case) {
        std::ranges::transform(name, name.begin(), [](unsigned char ch) {
            return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch + ('a' - 'A'))
                                          : static_cast<char>(ch);
        });
    }
    return name;
}

std::string hex(std::uint64_t value) {
    char buffer[16];
    const auto result =
        std::to_chars(buffer, buffer + sizeof(buffer), value, 16);
    return "0x" + std::string(buffer, result.ptr);
}

std::string build_text(const Build &build) {
    if (!build.build_id.empty()) {
        return "ELF Build ID " + build.build_id;
    }
    return "size " + hex(build.size) + ", timestamp " + hex(build.timestamp) +
           ", checksum " + hex(build.checksum);
}

Result<Hotspots> collect_hotspots(const CaptureSnapshot &capture,
                                  const EventFilter &filter, bool match_symbols,
                                  bool weight_by_period,
                                  std::stop_token stop) {
    Hotspots result;
    const bool perf = capture.metadata().source == CaptureSource::perf;
    std::map<std::uint32_t, Build> images;
    std::map<std::string, std::pair<Build, bool>> sampled_builds;
    const auto selected = visit_samples(
        capture, filter,
        [&](const Event &sample) -> Result<void> {
            std::uint64_t period{};
            if (weight_by_period) {
                const auto recorded = capture.perf_period(sample);
                if (!recorded) {
                    return std::unexpected("VIEW_UNAVAILABLE: selected sample has no recorded period");
                }
                period = *recorded;
                if (period > UINT64_MAX - result.coverage.total_period) {
                    return std::unexpected("OVERFLOW: selected perf periods exceed uint64");
                }
                result.coverage.total_period += period;
            }
            const auto location = capture.symbol_address(
                sample, sample.sample.instruction_pointer);
            const auto *module = capture.modules().by_id(location.module);
            if (!module || module->image.size == 0 ||
                (perf ? module->image.build_id.empty()
                      : module->image.timestamp == 0 && module->image.checksum == 0)) {
                return {};
            }
            auto image = images.find(location.module);
            if (image == images.end()) {
                image = images
                            .emplace(location.module,
                                     Build{module_name(module->image.path, !perf),
                                           perf ? 0 : module->image.size,
                                           module->image.checksum,
                                           module->image.timestamp,
                                           module->image.build_id})
                            .first;
            }
            const auto &build = image->second;
            if (build.module.empty()) {
                return {};
            }
            const auto file_offset = perf ? module->image.file_offset : 0;
            if (location.rva > UINT64_MAX - file_offset) {
                return {};
            }
            auto rva = file_offset + location.rva;
            HotspotKey key{perf ? Build{.build_id = build.build_id} : build, rva, {}};
            if (match_symbols) {
                const auto [entry, inserted] =
                    sampled_builds.try_emplace(build.module, build, false);
                entry->second.second |=
                    !inserted && entry->second.first != build;
                const auto *symbol = capture.symbols()->at(location);
                if (!symbol || symbol->name.empty()) {
                    return {};
                }
                if (symbol->function_rva > UINT64_MAX - file_offset) {
                    return {};
                }
                rva = file_offset + symbol->function_rva;
                key = {Build{.module = build.module}, 0, symbol->name};
            }
            auto [group, inserted] = result.groups.try_emplace(std::move(key));
            if (result.groups.size() > max_groups) {
                return std::unexpected(
                    "BUDGET_EXCEEDED: too many comparison groups");
            }
            auto &value = group->second;
            if (inserted) {
                value.build = build;
                value.rva = rva;
                value.evidence = sample.sequence;
            } else {
                value.ambiguous |= value.rva != rva ||
                    (perf ? value.build.build_id != build.build_id : value.build != build);
            }
            if (value.stack == 0) {
                if (const auto *link =
                        capture.stacks().for_sample(sample.sequence)) {
                    value.stack = link->stack;
                    value.evidence = sample.sequence;
                }
            }
            ++value.count;
            value.period += period;
            ++result.coverage.mapped;
            return {};
        },
        stop);
    if (!selected) {
        return std::unexpected(selected.error());
    }
    result.coverage.samples = selected->matched_samples;
    result.coverage.unresolved = selected->unresolved_context_events;
    result.coverage.undecidable = selected->undecidable_events;
    if (match_symbols) {
        for (auto &[key, group] : result.groups) {
            group.ambiguous |= sampled_builds.at(key.build.module).second;
        }
    }
    return result;
}

CompareValue group_value(const Group *group, bool symbol, bool weight_by_period) {
    return group ? CompareValue{weight_by_period ? group->period : group->count,
                                group->evidence,
                                0,
                                group->stack,
                                group->count,
                                group->count,
                                symbol ? build_text(group->build) : ""}
                 : CompareValue{0};
}

CompareDelta difference(std::uint64_t baseline, std::uint64_t candidate) {
    return candidate < baseline ? CompareDelta{baseline - candidate, true}
                                : CompareDelta{candidate - baseline, false};
}

void join_hotspots(ComparePlan &plan, const Hotspots &baseline,
                   const Hotspots &candidate, const CompareSpec &spec) {
    const bool symbol = spec.match_symbols;
    const auto emit = [&](const Groups::value_type &present, const Group *left,
                          const Group *right) {
        const auto &[key, anchor] = present;
        if ((left && left->ambiguous) || (right && right->ambiguous)) {
            plan.baseline.ambiguous += left ? left->count : 0;
            plan.candidate.ambiguous += right ? right->count : 0;
            return;
        }
        const auto &module = key.build.build_id.empty() ? key.build.module : anchor.build.module;
        auto name = symbol ? module + "!" + key.symbol
                           : module + "+" + hex(key.rva) + " (" +
                                 build_text(key.build) + ")";
        const bool weighted = !plan.period_unit.empty();
        plan.rows.push_back({std::move(name), group_value(left, symbol, weighted),
                             group_value(right, symbol, weighted)});
    };
    auto left = baseline.groups.begin();
    auto right = candidate.groups.begin();
    while (left != baseline.groups.end() && right != candidate.groups.end()) {
        if (left->first < right->first) {
            emit(*left, &left->second, nullptr);
            ++left;
        } else if (right->first < left->first) {
            emit(*right, nullptr, &right->second);
            ++right;
        } else {
            emit(*left, &left->second, &right->second);
            ++left;
            ++right;
        }
    }
    for (; left != baseline.groups.end(); ++left) {
        emit(*left, &left->second, nullptr);
    }
    for (; right != candidate.groups.end(); ++right) {
        emit(*right, nullptr, &right->second);
    }
    const auto sort = spec.sort.value_or(CompareSort::absolute_delta_desc);
    const bool absolute = sort == CompareSort::absolute_delta_desc || sort == CompareSort::absolute_delta_asc;
    const bool descending = sort == CompareSort::absolute_delta_desc || sort == CompareSort::delta_desc;
    const auto key = [absolute](const CompareRow &row) {
        const auto delta = difference(*row.baseline.number, *row.candidate.number);
        // Sort signed deltas exactly even when their magnitude exceeds INT64_MAX.
        return std::pair{!absolute && !delta.negative,
                         !absolute && delta.negative ? UINT64_MAX - delta.magnitude : delta.magnitude};
    };
    const auto peak = [](const CompareRow &row) { return std::max(*row.baseline.number, *row.candidate.number); };
    std::ranges::stable_sort(plan.rows, [&](const CompareRow &left_row, const CompareRow &right_row) {
        const auto left_key = key(left_row);
        const auto right_key = key(right_row);
        return left_key == right_key ? peak(left_row) > peak(right_row)
                                     : descending ? left_key > right_key : left_key < right_key;
    });
}

struct CounterSeries {
    std::uint64_t id;
    std::optional<std::uint64_t> last_measured_end{};
};
using CounterScope = std::map<std::pair<std::int32_t, std::uint32_t>, CounterSeries>;

Result<CompareValue> counter_value(const CaptureSnapshot &capture, const EventFilter &filter,
                                   CounterScope &scope, std::stop_token stop) {
    CompareValue value{};
    auto &measurement = value.counter.emplace();
    auto &coverage = measurement.coverage;
    std::uint64_t sum{};
    const auto from = filter.from_ns.value_or(0);
    const auto to = filter.to_ns.value_or(capture_end(capture));
    const auto events = capture.events();
    auto event = std::ranges::lower_bound(events, from, {}, &Event::time_ns);
    for (; event != events.end() && event->time_ns < to; ++event) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: comparison cancelled");
        }
        if (event->event_id != perf_stat_record_type || event->source_event != *filter.perf_event ||
            (filter.cpu && event->cpu != *filter.cpu)) {
            continue;
        }
        ++value.observations;
        const auto reading = timed_stat_reading(capture, *event);
        if (!reading.id || !reading.cpu || !reading.thread_index) {
            return std::unexpected("VIEW_UNAVAILABLE: perf stat series identity is missing; rebuild the index or increase the memory budget");
        }
        auto [series, inserted] = scope.try_emplace({*reading.cpu, *reading.thread_index}, CounterSeries{*reading.id});
        if (scope.size() > max_groups) {
            return std::unexpected("BUDGET_EXCEEDED: too many perf stat series; narrow the selection");
        }
        if (!inserted && series->second.id != *reading.id) {
            return std::unexpected("INCOMPATIBLE_CAPTURE: multiple perf stat IDs occupy the same CPU and thread slot");
        }
        if (!reading.delta || reading.interval == 0) {
            ++coverage.no_delta;
        } else if (reading.interval > event->time_ns - from) {
            ++coverage.clipped;
        } else if (reading.running == 0 || reading.enabled != reading.running) {
            ++coverage.incomplete_running;
        } else {
            if (*reading.delta > UINT64_MAX - sum) {
                return std::unexpected("OVERFLOW: perf counter total exceeds uint64");
            }
            if (series->second.last_measured_end &&
                event->time_ns - reading.interval < *series->second.last_measured_end) {
                return std::unexpected("INCOMPATIBLE_CAPTURE: measured perf stat intervals overlap in one series");
            }
            if (reading.interval > UINT64_MAX - measurement.elapsed_series_ns ||
                reading.running > UINT64_MAX - measurement.running_series_ns) {
                return std::unexpected("OVERFLOW: perf counter measured time exceeds uint64");
            }
            sum += *reading.delta;
            measurement.elapsed_series_ns += reading.interval;
            measurement.running_series_ns += reading.running;
            series->second.last_measured_end = event->time_ns;
            if (value.measured++ == 0) {
                value.first = event->sequence;
            }
            value.last = event->sequence;
        }
    }
    if (value.measured) {
        value.number = sum;
    }
    return value;
}

Result<CompareValue> overview_value(const CaptureSnapshot &capture,
                                    const EventFilter &filter,
                                    TimelineMetric metric, const CompareSpec &spec,
                                    std::stop_token stop) {
    const auto percentile = spec.percentile;
    const auto from = filter.from_ns.value_or(0);
    const auto to = filter.to_ns.value_or(capture_end(capture));
    const bool usb = metric == TimelineMetric::usb_transfer_ns;
    if (!(usb ? capture.usb().seen() != 0 : timeline_metric_available(capture, metric))) {
        return CompareValue{};
    }
    if (metric == TimelineMetric::file_read_bytes || metric == TimelineMetric::file_write_bytes) {
        const auto kind = metric == TimelineMetric::file_read_bytes
                              ? FileOperationKind::read : FileOperationKind::write;
        if (std::ranges::find(capture.files().operations(), kind, &FileOperation::kind) ==
            capture.files().operations().end()) {
            return CompareValue{};
        }
    }
    QuerySpec query{};
    query.filter = filter;
    query.limit = 2;
    if (metric == TimelineMetric::ready_ns && !percentile) {
        query.view = View::scheduler_ready;
        const auto ready = execute_query(capture, query, stop);
        if (!ready) {
            return std::unexpected(ready.error());
        }
        if (!ready->ready_summary) {
            return CompareValue{};
        }
        const auto &stats = *ready->ready_summary;
        return CompareValue{stats.p99_ns,
                            stats.p99_first_evidence,
                            stats.p99_last_evidence,
                            0,
                            ready->matched_items,
                            ready->matched_items,
                            {},
                            ready->unresolved_context_events,
                            ready->undecidable_events,
                            capture.scheduler().retained_through(true)};
    }
    query.view = View::timeline;
    query.metric = metric;
    query.bucket_ns = to - from;
    query.histogram_bounds = spec.histogram_bounds;
    if (timeline_rss_member(metric)) {
        query.group_by = {{GroupDimension::process, {}},
                          {GroupDimension::property, "mm_id"}};
    }
    if (percentile) {
        query.sort_keys = {{*percentile, SortOrder::desc}};
    }
    if (percentile || !query.histogram_bounds.empty() || metric == TimelineMetric::dxgkrnl_render_active_ns) {
        query.bucket_alignment = TimelineAlignment::selection;
    }
    QueryResult result;
    if (auto populated = populate_timeline(capture, query, result, stop);
        !populated) {
        return std::unexpected(populated.error());
    }
    CompareValue value;
    value.unresolved = result.unresolved_context_events;
    value.undecidable = result.undecidable_events;
    value.status_undecidable = result.status_undecidable_events;
    value.scheduler_retained_through = scheduler_retained_through(capture, query);
    if (!query.histogram_bounds.empty() && !result.items.empty()) {
        const auto &row = std::get<TimelineRow>(result.items.front());
        if (!row.outside_scheduler_retention) {
            value.histogram_counts = row.histogram_counts;
        }
    }
    if (percentile) {
        const auto quantile = timeline_quantile(*percentile);
        if (!quantile) {
            return std::unexpected("INVALID_ARGUMENT: unsupported comparison percentile");
        }
        if (!result.items.empty()) {
            const auto &row = std::get<TimelineRow>(result.items.front());
            value.observations = row.records;
            value.measured = row.observed;
            if (row.observed) {
                value.number = row.quantiles[*quantile];
                value.first = row.rank_request;
                value.last = row.rank_evidence;
                value.submission = row.rank_submission;
                value.ranked_futex_wait = row.ranked_futex_wait;
            }
        }
        if (result.futex_timeline_coverage) {
            value.futex = result.futex_timeline_coverage;
            value.observations = value.futex->attempts;
        }
        return value;
    }
    std::uint64_t sum = 0;
    bool overflow = false;
    for (const auto &item : result.items) {
        const auto &row = std::get<TimelineRow>(item);
        value.observations += row.records;
        value.measured += row.observed;
        if (row.first_evidence != 0 && value.first == 0) {
            value.first = row.first_evidence;
        }
        if (row.last_evidence != 0) {
            value.last = row.last_evidence;
        }
        if (row.overflow || row.sum > UINT64_MAX - sum) {
            overflow = true;
        } else {
            sum += row.sum;
        }
    }
    if (!overflow &&
        (value.measured != 0 ||
         (value.observations == 0 && value.unresolved == 0 && value.undecidable == 0 &&
          value.status_undecidable == 0 &&
          !timeline_is_duration(metric)))) {
        value.number = sum;
    }
    return value;
}

bool logical_file_metric(TimelineMetric metric) {
    return metric == TimelineMetric::file_read_bytes ||
           metric == TimelineMetric::file_write_bytes;
}

bool io_byte_metric(TimelineMetric metric) {
    return logical_file_metric(metric) || metric == TimelineMetric::disk_read_bytes ||
           metric == TimelineMetric::disk_write_bytes;
}

bool valid_file_scope(const CaptureSnapshot &capture, const std::optional<std::string> &path,
                      std::optional<std::uint32_t> fd, std::optional<std::uint32_t> process,
                      std::optional<std::uint32_t> thread) {
    if ((process && !capture.identities().by_id(EntityKind::process, *process)) ||
        (thread && !capture.identities().by_id(EntityKind::thread, *thread))) {
        return false;
    }
    if (capture.metadata().source == CaptureSource::perf) {
        return !path && fd && *fd <= INT32_MAX && (process || thread);
    }
    return !fd && path && !path->empty() && path->size() <= 4096 &&
           path->find('\0') == std::string::npos;
}

bool scoped_metric(TimelineMetric metric) {
    return logical_file_metric(metric) || timeline_is_duration(metric) || metric == TimelineMetric::disk_read_bytes ||
           metric == TimelineMetric::disk_write_bytes || timeline_rss_member(metric).has_value();
}

Result<void> select_rss_side(const CaptureSnapshot &capture, PerfRssMember member,
                            std::uint32_t mm_id, std::optional<std::uint32_t> event,
                            EventFilter &filter) {
    if (!capture.identities().by_id(EntityKind::process, filter.process.value_or(0))) {
        return std::unexpected("INVALID_FILTER: RSS process instance is absent from this capture");
    }
    if (event) {
        const auto *source = capture.perf_metric(*event);
        if (!source || !source->has_rss(member)) {
            return std::unexpected("INVALID_FILTER: selected perf event has no eligible RSS values");
        }
    } else {
        const auto &metrics = capture.metadata().perf_metrics;
        for (std::size_t i = 0; i < metrics.size(); ++i) {
            if (!metrics[i].has_rss(member)) {
                continue;
            }
            if (event) {
                return std::unexpected("INVALID_FILTER: multiple RSS events; select the perf event on that side");
            }
            event = static_cast<std::uint32_t>(i + 1);
        }
    }
    filter.perf_event = event;
    filter.where.push_back({"mm_id", PropertyOperator::eq, std::uint64_t{mm_id}});
    return {};
}

} // namespace

Result<GroupSortField> parse_compare_percentile(std::string_view name) {
    const auto key = parse_group_sort_key(name, "asc");
    if (!key || !timeline_quantile(key->field)) {
        return std::unexpected("INVALID_ARGUMENT: percentile accepts p1, p25, p50, p75, p90, p95, p99 or p999");
    }
    return key->field;
}

std::string_view compare_sort_name(CompareSort sort) {
    switch (sort) {
    case CompareSort::absolute_delta_desc: return "absolute_delta:desc";
    case CompareSort::absolute_delta_asc: return "absolute_delta:asc";
    case CompareSort::delta_desc: return "delta:desc";
    case CompareSort::delta_asc: return "delta:asc";
    }
    return {};
}

Result<CompareSort> parse_compare_sort(std::string_view name) {
    for (const auto sort : {CompareSort::absolute_delta_desc, CompareSort::absolute_delta_asc,
                            CompareSort::delta_desc, CompareSort::delta_asc}) {
        if (name == compare_sort_name(sort)) {
            return sort;
        }
    }
    return std::unexpected("INVALID_ARGUMENT: compare sort accepts delta:asc, delta:desc, "
                           "absolute_delta:asc or absolute_delta:desc");
}

std::string_view compare_unit(const CompareRow &row, const ComparePlan &plan) {
    if (!plan.period_unit.empty()) {
        return plan.period_unit;
    }
    const auto metric = row.metric.value_or(TimelineMetric::cpu_samples);
    if (metric == TimelineMetric::events) {
        return "events";
    }
    return metric == TimelineMetric::perf_stat_delta ? plan.stat_unit : timeline_measurement(metric).unit;
}

CompareNumbers compare_numbers(const CompareRow &row, const CompareSpec &spec,
                                const ComparePlan &plan) {
    CompareNumbers numbers{};
    const auto left = row.baseline.number;
    const auto right = row.candidate.number;
    if (left && right) {
        const auto [magnitude, negative] = difference(*left, *right);
        numbers.delta = CompareDelta{magnitude, negative};
        numbers.status = *left == *right ? "equal" : *left == 0 ? "new"
                         : *right == 0 ? "removed" : "changed";
        if (*left != 0) {
            numbers.delta_percent = (negative ? -100.0 : 100.0) *
                                    static_cast<double>(magnitude) / static_cast<double>(*left);
            numbers.ratio = static_cast<double>(*right) / static_cast<double>(*left);
        }
    }
    const auto normalization = [&](std::uint64_t left_divisor, std::uint64_t right_divisor,
                                   long double scale) {
        CompareNormalized normalized{};
        if (!row.additive) {
            return normalized;
        }
        const auto first = left && left_divisor
            ? std::optional(static_cast<long double>(*left) / left_divisor * scale)
            : std::nullopt;
        const auto last = right && right_divisor
            ? std::optional(static_cast<long double>(*right) / right_divisor * scale)
            : std::nullopt;
        if (first) {
            normalized.baseline = static_cast<double>(*first);
        }
        if (last) {
            normalized.candidate = static_cast<double>(*last);
        }
        if (first && last) {
            normalized.delta = static_cast<double>(*last - *first);
            if (*first != 0) {
                normalized.delta_percent = static_cast<double>(100 * (*last - *first) / *first);
            }
        }
        return normalized;
    };
    const bool gpu_active = row.metric == TimelineMetric::dxgkrnl_render_active_ns;
    if (spec.window == CompareWindow::independent && !spec.baseline_mm_id &&
        !spec.baseline_pid && plan.stat_unit.empty() && !gpu_active) {
        numbers.per_second = normalization(plan.baseline_to - plan.baseline_from,
                                           plan.candidate_to - plan.candidate_from,
                                           1'000'000'000.L);
    }
    if (spec.baseline_work && spec.candidate_work) {
        numbers.per_work = normalization(*spec.baseline_work, *spec.candidate_work, 1.L);
    }
    if (row.baseline.counter && row.candidate.counter) {
        numbers.per_counter_running_second = normalization(row.baseline.counter->running_series_ns,
                                                            row.candidate.counter->running_series_ns,
                                                            1'000'000'000.L);
    }
    if (!plan.period_unit.empty()) {
        numbers.period_share = normalization(plan.baseline.total_period,
                                             plan.candidate.total_period, 100.L);
    }
    if (gpu_active) {
        numbers.gpu_active_share = normalization(plan.baseline_to - plan.baseline_from,
                                                 plan.candidate_to - plan.candidate_from, 100.L);
    }
    return numbers;
}

Result<ComparePlan> prepare_compare(const CaptureSnapshot &baseline,
                                    const CaptureSnapshot &candidate,
                                    const CompareSpec &spec,
                                    std::stop_token stop) {
    const bool cpu = spec.view == View::cpu_hotspots;
    const bool perf = baseline.metadata().source == CaptureSource::perf;
    const auto rss = timeline_rss_member(spec.metric.value_or(TimelineMetric::events));
    const bool windows_memory = spec.metric && !timeline_process_memory_field(*spec.metric).empty();
    const bool stat = spec.metric == TimelineMetric::perf_stat_delta;
    const bool cross_source = baseline.metadata().source != candidate.metadata().source;
    if (cross_source && (cpu || !spec.metric || !logical_file_metric(*spec.metric))) {
        return std::unexpected(
            "INCOMPATIBLE_CAPTURE: ETL/perf comparison requires an explicit logical file byte metric");
    }
    if (!perf && spec.filter.perf_event) {
        return std::unexpected(
            "INVALID_FILTER: perf_event requires perf captures");
    }
    if (!cpu && spec.view != View::overview) {
        return std::unexpected(
            "INVALID_ARGUMENT: compare supports overview and cpu.hotspots");
    }
    if (spec.weight_by_period && (!cpu || !perf)) {
        return std::unexpected("INVALID_ARGUMENT: period weighting requires perf cpu.hotspots");
    }
    if (spec.sort && (!cpu || compare_sort_name(*spec.sort).empty())) {
        return std::unexpected("INVALID_ARGUMENT: comparison sort applies to cpu.hotspots");
    }
    if ((spec.metric && (spec.view != View::overview || timeline_metric_name(*spec.metric).empty())) ||
        (spec.window != CompareWindow::common && spec.window != CompareWindow::independent)) {
        return std::unexpected("INVALID_ARGUMENT: explicit metrics require overview and a valid window mode");
    }
    if (spec.percentile && (!spec.metric || (!timeline_is_duration(*spec.metric) && !rss && !windows_memory) ||
                           !timeline_quantile(*spec.percentile))) {
        return std::unexpected("INVALID_ARGUMENT: percentile requires an explicit duration or memory metric");
    }
    if (!spec.histogram_bounds.empty()) {
        if (!spec.metric || (!spec.percentile && !io_byte_metric(*spec.metric))) {
            return std::unexpected("INVALID_ARGUMENT: comparison histograms require an explicit I/O byte metric "
                                   "or an explicit metric with a percentile");
        }
        if (auto valid = validate_histogram(*spec.metric, spec.histogram_bounds); !valid) {
            return std::unexpected(valid.error());
        }
    }
    if (spec.metric && *spec.metric != TimelineMetric::cpu_samples && spec.filter.perf_event) {
        return std::unexpected("INVALID_FILTER: perf_event applies to CPU comparison metrics");
    }
    if (stat && (!spec.baseline_perf_event || !spec.candidate_perf_event)) {
        return std::unexpected("INVALID_ARGUMENT: perf.stat.delta requires a perf event on each side");
    }
    if (stat && spec.filter.cpu == UINT16_MAX) {
        return std::unexpected("INVALID_FILTER: perf stat comparison requires a known CPU number");
    }
    if (rss && (!perf || !spec.percentile || !spec.baseline_process || !spec.candidate_process ||
                !spec.baseline_mm_id || !spec.candidate_mm_id || *spec.baseline_mm_id == 0 ||
                *spec.candidate_mm_id == 0 || spec.baseline_thread || spec.candidate_thread ||
                spec.baseline_work || spec.candidate_work)) {
        return std::unexpected("INVALID_ARGUMENT: RSS comparison requires two perf captures, a percentile, "
                               "and a process and positive mm_id per side. RSS uses process scope and bytes.");
    }
    if ((!rss && (spec.baseline_mm_id || spec.candidate_mm_id)) ||
        (!rss && !stat && (spec.baseline_perf_event || spec.candidate_perf_event))) {
        return std::unexpected("INVALID_ARGUMENT: per-side mm_id requires RSS and per-side perf_event requires RSS or perf.stat.delta");
    }
    const bool present = spec.metric == TimelineMetric::dxgi_present_interval_ns;
    const bool futex = spec.metric == TimelineMetric::futex_wait_ns;
    const bool dma = spec.metric == TimelineMetric::dxgkrnl_render_dma_ns;
    const bool gpu_render = spec.metric && timeline_is_gpu_render(*spec.metric);
    const auto valid_header_pid = [](std::optional<std::uint32_t> pid) {
        return pid && *pid != 0 && *pid != unknown_os_id;
    };
    const bool header_pid_pair = valid_header_pid(spec.baseline_header_pid) &&
                                 valid_header_pid(spec.candidate_header_pid);
    if (present) {
        if (perf || !spec.percentile || !spec.baseline_swap_chain || !spec.candidate_swap_chain ||
            spec.baseline_swap_chain == 0 || spec.candidate_swap_chain == 0 ||
            spec.baseline_thread || spec.candidate_thread) {
            return std::unexpected("INVALID_ARGUMENT: DXGI intervals require two ETL captures, a percentile and a positive swap chain per side");
        }
        const bool has_header_pid = spec.baseline_header_pid || spec.candidate_header_pid;
        if (has_header_pid) {
            if (!header_pid_pair || spec.baseline_process || spec.candidate_process) {
                return std::unexpected("INVALID_FILTER: DXGI intervals require a header PID per side or a process instance per side");
            }
        } else if (!baseline.identities().by_id(EntityKind::process, spec.baseline_process.value_or(0)) ||
                   !candidate.identities().by_id(EntityKind::process, spec.candidate_process.value_or(0))) {
            return std::unexpected("INVALID_FILTER: DXGI intervals require a known process instance per side or a header PID per side");
        }
    } else if (spec.baseline_swap_chain || spec.candidate_swap_chain) {
        return std::unexpected("INVALID_FILTER: per-side swap chain requires dxgi.present.interval.ns");
    }
    if (futex) {
        if (!perf || !spec.percentile || !header_pid_pair || spec.baseline_process || spec.candidate_process ||
            spec.baseline_thread || spec.candidate_thread) {
            return std::unexpected("INVALID_ARGUMENT: futex comparison requires two perf captures, a percentile "
                                   "and a positive header PID per side");
        }
    } else if (!present && !gpu_render && (spec.baseline_header_pid || spec.candidate_header_pid)) {
        return std::unexpected("INVALID_FILTER: per-side header PID requires DXGI intervals, DXGK render DMA or futex waits");
    }
    if (gpu_render) {
        if (perf || !header_pid_pair || !spec.baseline_gpu_context ||
            !spec.candidate_gpu_context || spec.baseline_gpu_context == 0 || spec.candidate_gpu_context == 0 ||
            spec.baseline_process || spec.candidate_process || spec.baseline_thread || spec.candidate_thread) {
            return std::unexpected("INVALID_ARGUMENT: DXGK render comparison requires two ETL captures "
                                   "and a positive submission header PID and GPU context per side");
        }
        if (dma != spec.percentile.has_value()) {
            return std::unexpected("INVALID_ARGUMENT: DXGK packet duration requires a percentile; "
                                   "DXGK render active time compares window totals");
        }
    } else if (spec.baseline_gpu_context || spec.candidate_gpu_context) {
        return std::unexpected("INVALID_FILTER: per-side GPU context requires a DXGK render metric");
    }
    if (windows_memory) {
        if (perf || !spec.percentile || !spec.baseline_pid || !spec.candidate_pid ||
            *spec.baseline_pid == 0 || *spec.candidate_pid == 0 ||
            *spec.baseline_pid == unknown_os_id || *spec.candidate_pid == unknown_os_id ||
            spec.baseline_process || spec.candidate_process || spec.baseline_thread ||
            spec.candidate_thread || spec.baseline_work || spec.candidate_work) {
            return std::unexpected("INVALID_ARGUMENT: Windows memory comparison requires two ETL captures, a percentile and a measured PID per side");
        }
    } else if (spec.baseline_pid || spec.candidate_pid) {
        return std::unexpected("INVALID_FILTER: per-side measured PIDs require a Windows memory metric");
    }
    const bool usb = spec.metric && timeline_is_usb(*spec.metric);
    const bool raw_tid_scope = spec.baseline_tid || spec.candidate_tid;
    if (raw_tid_scope) {
        if (!spec.baseline_tid || !spec.candidate_tid ||
            *spec.baseline_tid == 0 || *spec.candidate_tid == 0 ||
            *spec.baseline_tid == unknown_os_id || *spec.candidate_tid == unknown_os_id ||
            spec.baseline_thread || spec.candidate_thread) {
            return std::unexpected("INVALID_FILTER: supply two positive scheduler TIDs or two thread instances");
        }
        if (spec.metric != TimelineMetric::scheduled_ns && spec.metric != TimelineMetric::scheduler_busy_ns &&
            spec.metric != TimelineMetric::ready_ns &&
            spec.metric != TimelineMetric::blocked_ns && spec.metric != TimelineMetric::offcpu_ns) {
            return std::unexpected("INVALID_FILTER: per-side TIDs require an explicit scheduler metric");
        }
    }
    const bool scope = spec.baseline_process || spec.candidate_process ||
                       spec.baseline_thread || spec.candidate_thread || raw_tid_scope;
    const bool file_scope = spec.baseline_path_exact || spec.candidate_path_exact ||
                            spec.baseline_fd || spec.candidate_fd;
    if (file_scope) {
        if (!spec.metric || (!logical_file_metric(*spec.metric) && !timeline_file_latency(*spec.metric))) {
            return std::unexpected("INVALID_FILTER: per-side paths and descriptors require an explicit file metric");
        }
        if (spec.filter.text || !valid_file_scope(baseline, spec.baseline_path_exact, spec.baseline_fd,
                                                spec.baseline_process, spec.baseline_thread) ||
            !valid_file_scope(candidate, spec.candidate_path_exact, spec.candidate_fd,
                              spec.candidate_process, spec.candidate_thread)) {
            return std::unexpected("INVALID_FILTER: select each ETL side by exact path and each perf side "
                                   "by descriptor and a known process or thread instance. Omit the shared text filter.");
        }
    }
    if (usb && (!spec.percentile || perf)) {
        return std::unexpected("INVALID_ARGUMENT: USB duration comparison requires two ETL captures and a percentile");
    }
    if (usb && scope) {
        return std::unexpected("INVALID_FILTER: USB latency comparison does not use process or thread selectors");
    }
    if (spec.baseline_usb_device || spec.candidate_usb_device || spec.baseline_usb_pipe || spec.candidate_usb_pipe) {
        if (!usb) {
            return std::unexpected("INVALID_FILTER: per-side device and pipe require a USB metric");
        }
        if (!spec.baseline_usb_device || !spec.candidate_usb_device ||
            spec.baseline_usb_device == 0 || spec.candidate_usb_device == 0 ||
            spec.baseline_usb_pipe.has_value() != spec.candidate_usb_pipe.has_value() ||
            spec.baseline_usb_pipe == 0 || spec.candidate_usb_pipe == 0) {
            return std::unexpected("INVALID_FILTER: supply two positive USB device handles and optionally two positive pipe handles");
        }
    }
    if (spec.filter.path || spec.filter.path_exact || spec.filter.fd || spec.filter.file_operation || spec.filter.usb_device ||
        spec.filter.usb_pipe || spec.filter.disk_device || spec.filter.disk_operation ||
        (!usb && (spec.filter.usb_provider || spec.filter.usb_transfer || spec.filter.usb_failed))) {
        return std::unexpected("INVALID_FILTER: I/O filters require an I/O query");
    }
    const auto io_view = spec.metric ? timeline_source_view(*spec.metric) : View::timeline;
    if ((spec.baseline_disk_device || spec.candidate_disk_device) &&
        (io_view != View::disk_io || !spec.baseline_disk_device || !spec.candidate_disk_device)) {
        return std::unexpected("INVALID_FILTER: per-side disk devices require an explicit disk metric and both devices");
    }
    if ((spec.filter.file_status && io_view != View::file_io) ||
        (spec.filter.disk_status && io_view != View::disk_io)) {
        return std::unexpected("INVALID_FILTER: I/O status selectors require an explicit matching metric");
    }
    auto common_filter = spec.filter;
    common_filter.file_status.reset();
    common_filter.disk_status.reset();
    common_filter.perf_event.reset();
    if (stat) {
        common_filter.cpu.reset();
    }
    if (usb) {
        common_filter.usb_provider.reset();
        common_filter.usb_transfer.reset();
        common_filter.usb_failed.reset();
    }
    if (spec.metric && (logical_file_metric(*spec.metric) || timeline_file_latency(*spec.metric))) {
        common_filter.text.reset();
    }
    if (!cpu && (!time_only(common_filter) ||
                 (scope && (!spec.metric || !scoped_metric(*spec.metric))) ||
                 spec.match_symbols)) {
        return std::unexpected(
            "INVALID_FILTER: overview accepts time and metric-specific path or instance selectors");
    }
    if (spec.filter.process || spec.filter.thread || spec.filter.pid ||
        spec.filter.tid || spec.filter.sample_tid || spec.filter.header_pid ||
        spec.filter.header_tid || spec.filter.stack || spec.filter.module ||
        spec.filter.sequence || spec.filter.symbol || spec.filter.function_rva) {
        return std::unexpected(
            "INVALID_FILTER: capture-local selectors require a baseline or "
            "candidate instance option");
    }
    if ((spec.baseline_process.has_value() !=
         spec.candidate_process.has_value()) ||
        (spec.baseline_thread.has_value() !=
         spec.candidate_thread.has_value())) {
        return std::unexpected("INVALID_FILTER: supply the corresponding "
                               "instance selector for both captures");
    }
    if (spec.baseline_work.has_value() != spec.candidate_work.has_value() ||
        spec.baseline_work == 0 || spec.candidate_work == 0) {
        return std::unexpected("INVALID_ARGUMENT: work normalization requires "
                               "positive units for both captures");
    }
    if (spec.workload.size() > 512 ||
        spec.workload.find('\0') != std::string::npos) {
        return std::unexpected(
            "INVALID_ARGUMENT: workload label exceeds bounds");
    }
    if (spec.limit == 0 || spec.limit > 500 || spec.max_bytes == 0 ||
        spec.max_bytes > max_page_bytes || spec.max_tokens == 0 ||
        spec.max_tokens > max_page_tokens) {
        return std::unexpected("INVALID_BUDGET: limit 1..500, max_bytes "
                               "1..65536, max_tokens 1..8000");
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: comparison cancelled");
    }
    if (spec.window == CompareWindow::common &&
        (spec.baseline_from_ns || spec.baseline_to_ns || spec.candidate_from_ns || spec.candidate_to_ns)) {
        return std::unexpected("INVALID_FILTER: per-side time bounds require an independent comparison window");
    }
    ComparePlan plan;
    plan.baseline_end = capture_end(baseline);
    plan.candidate_end = capture_end(candidate);
    const auto requested_end = spec.filter.to_ns.value_or(unknown_time);
    plan.baseline_to = std::min(plan.baseline_end, spec.baseline_to_ns.value_or(requested_end));
    plan.candidate_to = std::min(plan.candidate_end, spec.candidate_to_ns.value_or(requested_end));
    if (spec.window == CompareWindow::common) {
        plan.baseline_to = plan.candidate_to = std::min(plan.baseline_to, plan.candidate_to);
    }
    const auto requested_start = spec.filter.from_ns.value_or(0);
    plan.baseline_from = spec.baseline_from_ns.value_or(requested_start);
    plan.candidate_from = spec.candidate_from_ns.value_or(requested_start);
    if (plan.baseline_to == unknown_time || plan.candidate_to == unknown_time ||
        plan.baseline_from >= plan.baseline_to || plan.candidate_from >= plan.candidate_to) {
        return std::unexpected("INVALID_FILTER: comparison requires a nonempty "
                               "time window on each side");
    }
    auto left_filter = spec.filter;
    left_filter.from_ns = plan.baseline_from;
    left_filter.to_ns = plan.baseline_to;
    left_filter.path_exact = spec.baseline_path_exact;
    left_filter.fd = spec.baseline_fd;
    left_filter.disk_device = spec.baseline_disk_device;
    auto right_filter = left_filter;
    right_filter.from_ns = plan.candidate_from;
    right_filter.to_ns = plan.candidate_to;
    right_filter.path_exact = spec.candidate_path_exact;
    right_filter.fd = spec.candidate_fd;
    right_filter.disk_device = spec.candidate_disk_device;
    const bool both_sampled = baseline.profile_samples() != 0 &&
                              candidate.profile_samples() != 0;
    const bool compare_cpu_samples = cpu || spec.metric == TimelineMetric::cpu_samples ||
        spec.filter.perf_event || (!spec.metric && both_sampled);
    if (perf && compare_cpu_samples) {
        const auto &left_metrics = baseline.metadata().perf_metrics;
        if (!left_filter.perf_event) {
            for (std::uint32_t i = 0; i < left_metrics.size(); ++i) {
                if (!left_metrics[i].samples) {
                    continue;
                }
                if (left_filter.perf_event) {
                    return std::unexpected("INVALID_FILTER: compare needs one "
                                           "baseline perf_event from describe");
                }
                left_filter.perf_event = i + 1;
            }
        }
        const auto *metric =
            baseline.perf_metric(left_filter.perf_event.value_or(0));
        if (!metric || !metric->samples) {
            return std::unexpected(
                "INVALID_FILTER: baseline perf event has no CPU samples");
        }
        right_filter.perf_event.reset();
        const auto &right_metrics = candidate.metadata().perf_metrics;
        bool different_scope = false;
        bool different_config = false;
        for (std::uint32_t i = 0; i < right_metrics.size(); ++i) {
            const auto &other = right_metrics[i];
            if (other.samples && other.type == metric->type &&
                other.config == metric->config && other.name == metric->name) {
                if (metric->recording && other.recording) {
                    if (!metric->recording->same_event(*other.recording)) {
                        different_config = true;
                        continue;
                    }
                    if (metric->recording->scope != other.recording->scope) {
                        different_scope = true;
                        continue;
                    }
                }
                if (right_filter.perf_event) {
                    return std::unexpected("INCOMPATIBLE_CAPTURE: candidate "
                                           "has ambiguous perf events");
                }
                right_filter.perf_event = i + 1;
            }
        }
        if (!right_filter.perf_event) {
            if (different_scope) {
                return std::unexpected("INCOMPATIBLE_CAPTURE: perf event recording scope differs");
            }
            if (different_config) {
                return std::unexpected("INCOMPATIBLE_CAPTURE: perf event config1/config2/config3 differ");
            }
            return std::unexpected(
                "INCOMPATIBLE_CAPTURE: candidate has no matching perf event");
        }
        plan.perf_event = metric->name;
        const auto *other = candidate.perf_metric(*right_filter.perf_event);
        if (metric->recording) {
            plan.baseline_recording = &*metric->recording;
        }
        if (other->recording) {
            plan.candidate_recording = &*other->recording;
        }
        if (spec.weight_by_period) {
            if (!metric->has_period() || !other->has_period()) {
                return std::unexpected("VIEW_UNAVAILABLE: both perf events need per-sample periods or a fixed period attribute");
            }
            plan.period_unit = metric->period_unit();
        }
    }
    left_filter.process = spec.baseline_process;
    left_filter.thread = spec.baseline_thread;
    left_filter.tid = spec.baseline_tid;
    left_filter.pid = spec.baseline_pid;
    left_filter.usb_device = spec.baseline_usb_device;
    left_filter.usb_pipe = spec.baseline_usb_pipe;
    right_filter.process = spec.candidate_process;
    right_filter.thread = spec.candidate_thread;
    right_filter.tid = spec.candidate_tid;
    right_filter.pid = spec.candidate_pid;
    right_filter.usb_device = spec.candidate_usb_device;
    right_filter.usb_pipe = spec.candidate_usb_pipe;
    if (present || futex || gpu_render) {
        left_filter.header_pid = spec.baseline_header_pid;
        right_filter.header_pid = spec.candidate_header_pid;
    }
    if (present) {
        left_filter.where.push_back({"pIDXGISwapChain", PropertyOperator::eq, *spec.baseline_swap_chain});
        right_filter.where.push_back({"pIDXGISwapChain", PropertyOperator::eq, *spec.candidate_swap_chain});
    }
    if (gpu_render) {
        left_filter.where.push_back({"hContext", PropertyOperator::eq, *spec.baseline_gpu_context});
        right_filter.where.push_back({"hContext", PropertyOperator::eq, *spec.candidate_gpu_context});
    }
    if (rss) {
        const auto member = rss.value();
        if (const auto selected = select_rss_side(baseline, member, *spec.baseline_mm_id,
                                                  spec.baseline_perf_event, left_filter); !selected) {
            return std::unexpected("Baseline: " + selected.error());
        }
        if (const auto selected = select_rss_side(candidate, member, *spec.candidate_mm_id,
                                                  spec.candidate_perf_event, right_filter); !selected) {
            return std::unexpected("Candidate: " + selected.error());
        }
        plan.baseline_metric_event = left_filter.perf_event;
        plan.candidate_metric_event = right_filter.perf_event;
    }
    if (stat) {
        const auto *left = baseline.perf_metric(*spec.baseline_perf_event);
        const auto *right = candidate.perf_metric(*spec.candidate_perf_event);
        if (!left || !right || !left->timed_stat_deltas || !right->timed_stat_deltas) {
            return std::unexpected("VIEW_UNAVAILABLE: both selected events need timed perf stat deltas");
        }
        if (!left->recording || !right->recording) {
            return std::unexpected("VIEW_UNAVAILABLE: rebuild legacy perf indexes to verify counter attributes");
        }
        if (left->type != right->type || left->config != right->config || left->name != right->name ||
            left->stat_unit() != right->stat_unit() ||
            !left->recording->same_event(*right->recording) ||
            left->recording->scope != right->recording->scope) {
            return std::unexpected("INCOMPATIBLE_CAPTURE: perf stat event identity, units or recording scope differ");
        }
        left_filter.perf_event = plan.baseline_metric_event = spec.baseline_perf_event;
        right_filter.perf_event = plan.candidate_metric_event = spec.candidate_perf_event;
        plan.perf_event = left->name;
        plan.stat_unit = left->stat_unit();
        plan.baseline_recording = &*left->recording;
        plan.candidate_recording = &*right->recording;
    }
    Digest digest;
    digest.add("compare-v1");
    QuerySpec source{};
    source.view = spec.view;
    source.metric = spec.metric == TimelineMetric::blocked_ns ? spec.metric : std::nullopt;
    source.filter = left_filter;
    digest.add(query_cursor_prefix(baseline, source));
    source.filter = right_filter;
    digest.add(query_cursor_prefix(candidate, source));
    digest.add(spec.match_symbols);
    if (spec.sort && *spec.sort != CompareSort::absolute_delta_desc) {
        digest.add("comparison-sort");
        digest.add(compare_sort_name(*spec.sort));
    }
    if (spec.weight_by_period) {
        digest.add("perf-period");
    }
    if (plan.baseline_recording || plan.candidate_recording) {
        for (const auto *recording : {plan.baseline_recording, plan.candidate_recording}) {
            digest.add(recording != nullptr);
            if (recording) {
                digest.add(recording->target);
                digest.add(recording->frequency);
                digest.add(recording->scope);
                digest.add(recording->config1);
                digest.add(recording->config2);
                digest.add(recording->config3);
            }
        }
    }
    digest.add(spec.baseline_work.value_or(0));
    digest.add(spec.candidate_work.value_or(0));
    digest.add(spec.workload);
    if (spec.metric) {
        digest.add("metric");
        digest.add(timeline_metric_name(*spec.metric));
    }
    if (spec.percentile) {
        digest.add("percentile");
        digest.add(group_sort_field_name(*spec.percentile));
    }
    if (!spec.histogram_bounds.empty()) {
        digest.add("comparison-histogram");
        digest.add(spec.histogram_bounds.size());
        for (const auto bound : spec.histogram_bounds) {
            digest.add(bound);
        }
    }
    if (spec.window == CompareWindow::independent) {
        digest.add("independent");
    }
    if (spec.match_symbols) {
        for (const auto *capture : {&baseline, &candidate}) {
            const auto &index = capture->symbols();
            if (index) {
                digest.add(index->resolved.size());
                for (const auto &symbol : index->resolved) {
                    digest.add(symbol.lookup.module);
                    digest.add(symbol.lookup.rva);
                    digest.add(symbol.function_rva);
                    digest.add(symbol.name);
                }
            }
        }
    }
    plan.cursor_prefix = "d1-" + digest.hex() + "-";
    if (!spec.cursor.empty()) {
        if (!spec.cursor.starts_with(plan.cursor_prefix)) {
            return std::unexpected(
                "INVALID_CURSOR: comparison inputs or selection changed");
        }
        const auto number =
            std::string_view(spec.cursor).substr(plan.cursor_prefix.size());
        const auto parsed = std::from_chars(
            number.data(), number.data() + number.size(), plan.offset);
        if (parsed.ec != std::errc{} ||
            parsed.ptr != number.data() + number.size() || !plan.offset) {
            return std::unexpected(
                "INVALID_CURSOR: invalid comparison position");
        }
    }
    const bool same = &baseline == &candidate && left_filter == right_filter;
    if (cpu) {
        if (spec.match_symbols &&
            (!baseline.symbols() || !candidate.symbols())) {
            return std::unexpected("VIEW_UNAVAILABLE: symbol matching requires "
                                   "local symbols for both captures");
        }
        const auto left =
            collect_hotspots(baseline, left_filter, spec.match_symbols, spec.weight_by_period, stop);
        if (!left) {
            return std::unexpected(left.error());
        }
        Result<Hotspots> right;
        if (!same) {
            right = collect_hotspots(candidate, right_filter,
                                     spec.match_symbols, spec.weight_by_period, stop);
            if (!right) {
                return std::unexpected(right.error());
            }
        }
        const auto &other = same ? *left : *right;
        plan.baseline = left->coverage;
        plan.candidate = other.coverage;
        join_hotspots(plan, *left, other, spec);
    } else {
        for (const auto &entry : overview_metrics) {
            if ((spec.metric && *spec.metric != entry.metric) ||
                (!spec.metric && entry.explicit_only) ||
                (spec.filter.perf_event && entry.metric != TimelineMetric::cpu_samples)) {
                continue;
            }
            if (entry.metric == TimelineMetric::cpu_samples && perf && !compare_cpu_samples) {
                plan.rows.push_back({std::string(entry.label), {}, {}, true, entry.metric});
                continue;
            }
            auto selected_left = left_filter;
            auto selected_right = right_filter;
            if (entry.metric != TimelineMetric::cpu_samples && !rss && !stat) {
                selected_left.perf_event.reset();
                selected_right.perf_event.reset();
            }
            CounterScope left_scope, right_scope;
            const auto left = stat ? counter_value(baseline, selected_left, left_scope, stop)
                                   : overview_value(baseline, selected_left, entry.metric, spec, stop);
            if (!left) {
                return std::unexpected(left.error());
            }
            const auto right = same ? left
                                    : stat ? counter_value(candidate, selected_right, right_scope, stop)
                                           : overview_value(candidate, selected_right, entry.metric, spec, stop);
            if (!right) {
                return std::unexpected(right.error());
            }
            std::string label(entry.label);
            if (stat) {
                const auto &other_scope = same ? left_scope : right_scope;
                const auto measured = [](const auto &series) { return series.second.last_measured_end.has_value(); };
                if (!left_scope.empty() && !other_scope.empty() &&
                    !std::ranges::equal(left_scope | std::views::keys, other_scope | std::views::keys)) {
                    return std::unexpected("INCOMPATIBLE_CAPTURE: perf stat CPU and thread-slot scopes differ; "
                                           "select a common CPU with --cpu or filter.cpu, or record equivalent thread scopes");
                }
                if (left->number && right->number &&
                    !std::ranges::equal(left_scope | std::views::filter(measured) | std::views::keys,
                                        other_scope | std::views::filter(measured) | std::views::keys)) {
                    return std::unexpected("INCOMPATIBLE_CAPTURE: fully running perf stat series differ in the selected windows");
                }
                plan.baseline_counter_series = left_scope.size();
                plan.candidate_counter_series = other_scope.size();
                label = std::string(plan.perf_event) + " (" + std::string(plan.stat_unit) + ")";
            }
            if (spec.percentile) {
                label = std::string(timeline_metric_name(entry.metric)) + ' ' +
                        std::string(group_sort_field_name(*spec.percentile)) +
                        (rss ? " (bytes)" : windows_memory ? " (pages)" : " (ns)");
            }
            plan.rows.push_back({std::move(label), *left, *right,
                                 !spec.percentile && entry.metric != TimelineMetric::ready_ns, entry.metric});
        }
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: comparison cancelled");
    }
    if (plan.offset != 0 && plan.offset >= plan.rows.size()) {
        return std::unexpected("INVALID_CURSOR: position outside comparison");
    }
    return plan;
}

} // namespace etl2md
