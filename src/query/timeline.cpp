#include "timeline.hpp"
#include "../core/process_memory.hpp"

#include "capabilities.hpp"
#include "findings.hpp"
#include "grouping.hpp"
#include "io_metrics.hpp"
#include "offcpu.hpp"
#include "perf_stat.hpp"
#include "projection.hpp"
#include "ready_statistics.hpp"
#include "selection.hpp"

#include <algorithm>
#include <functional>
#include <limits>
#include <numeric>
#include <ranges>
#include <set>

namespace etl2md {

std::string_view timeline_metric_name(TimelineMetric metric) {
    switch (metric) {
    case TimelineMetric::events:
        return "events";
    case TimelineMetric::cpu_samples:
        return "cpu.samples";
    case TimelineMetric::scheduled_ns:
        return "scheduler.running.ns";
    case TimelineMetric::scheduler_busy_ns:
        return "scheduler.busy.ns";
    case TimelineMetric::ready_ns:
        return "scheduler.ready.ns";
    case TimelineMetric::blocked_ns:
        return "scheduler.blocked.ns";
    case TimelineMetric::offcpu_ns:
        return "scheduler.offcpu.ns";
    case TimelineMetric::disk_read_ns: return "disk.read.ns";
    case TimelineMetric::disk_write_ns: return "disk.write.ns";
    case TimelineMetric::disk_flush_ns: return "disk.flush.ns";
    case TimelineMetric::disk_read_bytes:
        return "disk.read.bytes";
    case TimelineMetric::disk_write_bytes:
        return "disk.write.bytes";
    case TimelineMetric::file_read_bytes:
        return "file.read.bytes";
    case TimelineMetric::file_write_bytes:
        return "file.write.bytes";
    case TimelineMetric::file_read_ns:
        return "file.read.ns";
    case TimelineMetric::file_write_ns:
        return "file.write.ns";
    case TimelineMetric::file_sync_ns:
        return "file.sync.ns";
    case TimelineMetric::futex_wait_ns:
        return "futex.wait.ns";
    case TimelineMetric::usb_transfer_ns:
        return "usb.transfer.ns";
    case TimelineMetric::usb_completion_interval_ns:
        return "usb.completion.interval.ns";
    case TimelineMetric::usb_completion_overlap_ns:
        return "usb.completion.overlap.ns";
    case TimelineMetric::dxgi_present_interval_ns:
        return "dxgi.present.interval.ns";
    case TimelineMetric::dxgkrnl_render_dma_ns:
        return "dxgkrnl.dma.render.ns";
    case TimelineMetric::dxgkrnl_render_active_ns:
        return "dxgkrnl.dma.render.active.ns";
    case TimelineMetric::perf_stat_delta:
        return "perf.stat.delta";
    case TimelineMetric::rss_file_bytes:
        return "memory.rss.file.bytes";
    case TimelineMetric::rss_anon_bytes:
        return "memory.rss.anon.bytes";
    case TimelineMetric::rss_shared_bytes:
        return "memory.rss.shared.bytes";
    case TimelineMetric::windows_working_set_pages:
        return "memory.windows.working_set.pages";
    case TimelineMetric::windows_private_working_set_pages:
        return "memory.windows.private_working_set.pages";
    case TimelineMetric::windows_commit_pages:
        return "memory.windows.commit.pages";
    }
    return {};
}

Result<TimelineMetric> parse_timeline_metric(std::string_view value) {
    const auto match =
        std::ranges::find(timeline_metrics, value, timeline_metric_name);
    if (match == timeline_metrics.end()) {
        return std::unexpected("INVALID_ARGUMENT: unsupported timeline metric");
    }
    return *match;
}

TimelineMeasurement timeline_measurement(TimelineMetric metric) {
    using enum TimelineMetric;
    switch (metric) {
    case events: return {"records", "count", "event", "Timed retained events"};
    case cpu_samples: return {"samples", "sample_count", "sample", "Timed decoded samples"};
    case scheduled_ns: return {"ns", "overlap_duration", "bucket_overlap", "Verified scheduled interval intersections"};
    case scheduler_busy_ns: return {"ns", "overlap_duration", "bucket_overlap", "Verified non-idle interval intersections"};
    case ready_ns: return {"ns", "duration", "switch_in", "Complete ready intervals"};
    case blocked_ns: return {"ns", "duration", "wakeup", "Matched blocked exits and wakeups"};
    case offcpu_ns: return {"ns", "duration", "switch_in", "Intervals with a verified switch-out"};
    case disk_read_bytes:
    case disk_write_bytes: return {"bytes", "transfer_size", "completion", "Disk completions with known transferred bytes"};
    case disk_read_ns:
    case disk_write_ns:
    case disk_flush_ns: return {"ns", "duration", "completion", "Disk completions with verified starts"};
    case file_read_bytes:
    case file_write_bytes: return {"bytes", "transfer_size", "request", "File requests with known transferred bytes"};
    case file_read_ns:
    case file_write_ns:
    case file_sync_ns: return {"ns", "duration", "request", "File requests with timed completions"};
    case perf_stat_delta: return {"counter", "counter_delta", "round_end", "Known timed deltas of the selected counter"};
    case rss_file_bytes:
    case rss_anon_bytes:
    case rss_shared_bytes: return {"bytes", "gauge", "event", "Recorded RSS updates for the selected component"};
    case windows_working_set_pages:
    case windows_private_working_set_pages:
    case windows_commit_pages: return {"pages", "gauge", "snapshot", "Snapshots with a value for the measured PID"};
    case usb_transfer_ns: return {"ns", "duration", "completion", "USB completions with verified dispatches"};
    case usb_completion_interval_ns:
        return {"ns", "duration", "later_completion", "Intervals between selected completions on the same pipe"};
    case usb_completion_overlap_ns:
        return {"ns", "overlap_duration", "bucket_overlap", "Positive intersections of bounded completion gaps"};
    case dxgi_present_interval_ns:
        return {"ns", "duration", "later_present", "Intervals between paired non-test Present starts"};
    case dxgkrnl_render_dma_ns:
        return {"ns", "duration", "completion_interrupt", "Render packets with matched starts and submissions"};
    case dxgkrnl_render_active_ns:
        return {"ns", "union_duration", "bucket_overlap", "Contiguous pieces of the render interval union"};
    case futex_wait_ns: return {"ns", "duration", "entry", "Matched successful futex waits"};
    }
    return {};
}

std::string_view timeline_unit(const CaptureSnapshot &capture, TimelineMetric metric,
                               std::optional<std::uint32_t> perf_event) {
    if (metric == TimelineMetric::perf_stat_delta && perf_event) {
        if (const auto *counter = capture.perf_metric(*perf_event)) {
            return counter->stat_unit();
        }
    }
    return timeline_measurement(metric).unit;
}

Result<TimelineAlignment> parse_timeline_alignment(std::string_view value) {
    if (value == "capture") {
        return TimelineAlignment::capture;
    }
    if (value == "selection") {
        return TimelineAlignment::selection;
    }
    return std::unexpected("INVALID_ARGUMENT: bucket alignment must be capture or selection");
}

bool timeline_metric_available(const CaptureSnapshot &capture,
                               TimelineMetric metric) {
    if (const auto member = timeline_rss_member(metric)) {
        return std::ranges::any_of(capture.metadata().perf_metrics, [&](const auto &source) {
            return source.has_rss(*member);
        });
    }
    switch (metric) {
    case TimelineMetric::events:
        return !capture.events().empty() &&
               capture.events().front().time_ns != unknown_time;
    case TimelineMetric::cpu_samples:
        return capture.profile_samples() != 0 &&
               capture.events()[capture.profile_event_indices().front()]
                       .time_ns != unknown_time;
    case TimelineMetric::scheduled_ns:
    case TimelineMetric::scheduler_busy_ns:
        return !capture.scheduler().intervals().empty();
    case TimelineMetric::ready_ns:
        return !capture.scheduler().ready_intervals().empty();
    case TimelineMetric::blocked_ns:
        return !capture.scheduler().blocked_intervals().empty();
    case TimelineMetric::offcpu_ns:
        return std::ranges::any_of(capture.scheduler().ready_intervals(), [](const auto &row) {
            return offcpu_start(row).ns != unknown_time;
        });
    case TimelineMetric::disk_read_bytes:
    case TimelineMetric::disk_write_bytes:
        return !capture.disk().operations().empty();
    case TimelineMetric::disk_read_ns:
    case TimelineMetric::disk_write_ns:
    case TimelineMetric::disk_flush_ns:
        return capture.disk().has_duration(*timeline_disk_latency(metric));
    case TimelineMetric::file_read_bytes:
    case TimelineMetric::file_write_bytes:
        return !capture.files().operations().empty();
    case TimelineMetric::file_read_ns:
    case TimelineMetric::file_write_ns:
    case TimelineMetric::file_sync_ns:
        return capture.files().has_duration(*timeline_file_latency(metric));
    case TimelineMetric::futex_wait_ns:
        return finding_rule_available(capture, FindingRule::futex_wait_latency);
    case TimelineMetric::usb_transfer_ns:
        return capture.usb().has_timed_pair();
    case TimelineMetric::usb_completion_interval_ns:
    case TimelineMetric::usb_completion_overlap_ns:
        return !capture.usb().operations().empty();
    case TimelineMetric::dxgi_present_interval_ns:
        return !capture.presents().starts().empty();
    case TimelineMetric::dxgkrnl_render_dma_ns:
    case TimelineMetric::dxgkrnl_render_active_ns:
        return !capture.gpu_render().packets().empty();
    case TimelineMetric::perf_stat_delta:
        return std::ranges::any_of(capture.metadata().perf_metrics, [](const auto &counter) {
            return counter.timed_stat_deltas != 0;
        });
    case TimelineMetric::windows_working_set_pages:
    case TimelineMetric::windows_private_working_set_pages:
    case TimelineMetric::windows_commit_pages:
        return !capture.process_memory_event_indices().empty();
    case TimelineMetric::rss_file_bytes:
    case TimelineMetric::rss_anon_bytes:
    case TimelineMetric::rss_shared_bytes:
        break;
    }
    return false;
}

bool timeline_has_rate(TimelineMetric metric) {
    return !timeline_is_duration(metric) && metric != TimelineMetric::perf_stat_delta &&
           !timeline_is_memory_gauge(metric);
}

bool timeline_has_status(TimelineMetric metric) {
    return timeline_is_usb(metric) || timeline_file_latency(metric).has_value() ||
           metric == TimelineMetric::file_read_bytes || metric == TimelineMetric::file_write_bytes ||
           metric == TimelineMetric::disk_read_bytes || metric == TimelineMetric::disk_write_bytes;
}

std::optional<FileOperationKind> timeline_file_latency(TimelineMetric metric) {
    switch (metric) {
    case TimelineMetric::file_read_ns: return FileOperationKind::read;
    case TimelineMetric::file_write_ns: return FileOperationKind::write;
    case TimelineMetric::file_sync_ns: return FileOperationKind::sync;
    default: return std::nullopt;
    }
}

std::optional<PerfRssMember> timeline_rss_member(TimelineMetric metric) {
    switch (metric) {
    case TimelineMetric::rss_file_bytes: return PerfRssMember::file;
    case TimelineMetric::rss_anon_bytes: return PerfRssMember::anonymous;
    case TimelineMetric::rss_shared_bytes: return PerfRssMember::shared;
    default: return std::nullopt;
    }
}

std::string_view timeline_process_memory_field(TimelineMetric metric) {
    switch (metric) {
    case TimelineMetric::windows_working_set_pages: return "WorkingSetPageCount";
    case TimelineMetric::windows_private_working_set_pages: return "PrivateWorkingSetPageCount";
    case TimelineMetric::windows_commit_pages: return "CommitPageCount";
    default: return {};
    }
}

bool timeline_is_memory_gauge(TimelineMetric metric) {
    return timeline_rss_member(metric).has_value() || !timeline_process_memory_field(metric).empty();
}

std::optional<DiskOperationKind> timeline_disk_latency(TimelineMetric metric) {
    switch (metric) {
    case TimelineMetric::disk_read_ns: return DiskOperationKind::read;
    case TimelineMetric::disk_write_ns: return DiskOperationKind::write;
    case TimelineMetric::disk_flush_ns: return DiskOperationKind::flush;
    default: return std::nullopt;
    }
}

bool timeline_has_evidence_pair(TimelineMetric metric) {
    return metric == TimelineMetric::ready_ns ||
           metric == TimelineMetric::scheduler_busy_ns ||
           metric == TimelineMetric::futex_wait_ns ||
           timeline_is_usb(metric) || metric == TimelineMetric::dxgi_present_interval_ns ||
           metric == TimelineMetric::dxgkrnl_render_dma_ns ||
           timeline_file_latency(metric).has_value() ||
           timeline_disk_latency(metric).has_value();
}

bool timeline_is_duration(TimelineMetric metric) {
    return metric == TimelineMetric::ready_ns || metric == TimelineMetric::scheduled_ns ||
           metric == TimelineMetric::blocked_ns || metric == TimelineMetric::offcpu_ns ||
           metric == TimelineMetric::dxgkrnl_render_active_ns ||
           timeline_has_evidence_pair(metric);
}

bool timeline_is_gpu_render(TimelineMetric metric) {
    return metric == TimelineMetric::dxgkrnl_render_dma_ns ||
           metric == TimelineMetric::dxgkrnl_render_active_ns;
}

bool timeline_has_histogram(TimelineMetric metric) {
    return metric != TimelineMetric::events && metric != TimelineMetric::cpu_samples &&
           metric != TimelineMetric::dxgkrnl_render_active_ns;
}

std::vector<std::string_view> timeline_sort_fields(TimelineMetric metric) {
    std::vector<std::string_view> fields{"time", "count"};
    if (!timeline_is_memory_gauge(metric)) {
        fields.push_back("sum");
    }
    if (timeline_has_rate(metric)) {
        fields.push_back("rate");
    }
    if (metric == TimelineMetric::dxgkrnl_render_active_ns) {
        fields.push_back("active_percent");
    }
    if (metric == TimelineMetric::scheduled_ns) {
        fields.push_back("busy_percent");
    }
    if (metric != TimelineMetric::events && metric != TimelineMetric::cpu_samples) {
        for (const auto field : {"min", "max", "mean", "variance", "stddev", "p1", "p25", "p50", "p75", "p90", "p95",
                                 "p99", "p999", "above_threshold", "at_or_above_threshold"}) {
            fields.emplace_back(field);
        }
        if (timeline_has_rate(metric)) {
            fields.emplace_back("bytes");
        }
        if (timeline_has_status(metric)) {
            fields.emplace_back("failures");
        }
    }
    return fields;
}

std::vector<GroupSortKey> timeline_sort_keys(const QuerySpec &spec) {
    if (!spec.sort_keys.empty()) {
        return spec.sort_keys;
    }
    using enum GroupSortField;
    switch (spec.sort) {
    case QuerySort::time_desc: return {{time, SortOrder::desc}};
    case QuerySort::count_asc: return {{count, SortOrder::asc}};
    case QuerySort::count_desc: return {{count, SortOrder::desc}};
    case QuerySort::duration_desc: return {{max, SortOrder::desc}};
    case QuerySort::bytes_desc: return {{bytes, SortOrder::desc}};
    case QuerySort::p99_asc: return {{p99, SortOrder::asc}};
    case QuerySort::p99_desc: return {{p99, SortOrder::desc}};
    default: return {};
    }
}

std::optional<std::size_t> timeline_quantile(GroupSortField field) {
    if (field < GroupSortField::p1 || field > GroupSortField::p999) {
        return std::nullopt;
    }
    return static_cast<std::size_t>(field) - static_cast<std::size_t>(GroupSortField::p1);
}

std::uint64_t capture_end(const CaptureSnapshot &capture) {
    const auto events = capture.events();
    const auto end =
        std::ranges::lower_bound(events, unknown_time, {}, &Event::time_ns);
    const auto event_end =
        end == events.begin() ? 0 : std::prev(end)->time_ns + 1;
    const auto duration = capture.metadata().duration_ns;
    return duration == unknown_time ? event_end : std::max(duration, event_end);
}

namespace {

constexpr std::uint64_t target_buckets = 100;
constexpr std::uint64_t max_buckets = 4096;
constexpr std::size_t max_timeline_groups = 65'536;
constexpr std::size_t max_rank_observations = 2'000'000;

struct RankValue {
    std::uint64_t value;
    std::uint64_t divisor{1};
};

using RankedMetric = std::variant<RankValue, double>;

bool dispersion_sort(GroupSortField field) {
    return field == GroupSortField::variance || field == GroupSortField::stddev;
}

// Compare ratios exactly without overflowing a cross multiplication.
std::strong_ordering compare_ratios(RankValue lhs, RankValue rhs) {
    bool reversed = false;
    for (;;) {
        const auto lhs_whole = lhs.value / lhs.divisor;
        const auto rhs_whole = rhs.value / rhs.divisor;
        const auto lhs_rest = lhs.value % lhs.divisor;
        const auto rhs_rest = rhs.value % rhs.divisor;
        if (lhs_whole != rhs_whole || lhs_rest == 0 || rhs_rest == 0) {
            const auto order = lhs_whole != rhs_whole ? lhs_whole <=> rhs_whole
                                                      : (lhs_rest != 0) <=> (rhs_rest != 0);
            return reversed ? 0 <=> order : order;
        }
        lhs = {lhs.divisor, lhs_rest};
        rhs = {rhs.divisor, rhs_rest};
        reversed = !reversed;
    }
}

std::optional<RankedMetric> rank_value(const TimelineRow &row, GroupSortField field,
                                     bool rate_metric) {
    using enum GroupSortField;
    if (row.outside_scheduler_retention && field != time) {
        return std::nullopt;
    }
    const auto known = [](bool available, std::uint64_t value,
                          std::uint64_t divisor = 1) -> std::optional<RankedMetric> {
        return available ? std::optional<RankedMetric>(RankValue{value, divisor}) : std::nullopt;
    };
    if (const auto index = timeline_quantile(field)) {
        return known(row.observed != 0, row.quantiles[*index]);
    }
    const bool has_sum =
        !row.overflow && (row.observed != 0 || (rate_metric && row.records == 0));
    switch (field) {
    case time: return RankValue{row.start};
    case count: return RankValue{row.records};
    case min: return known(row.observed != 0, row.minimum);
    case max: return known(row.observed != 0, row.maximum);
    case sum:
    case bytes: return known(has_sum, row.sum);
    case mean: return known(row.observed != 0 && has_sum, row.sum, row.observed);
    case variance:
    case stddev:
        return row.observed ? std::optional<RankedMetric>(row.variance) : std::nullopt;
    case rate: return known(has_sum, row.sum, row.end - row.start);
    case active_percent: return known(!row.overflow, row.sum, row.end - row.start);
    case busy_percent: return known(row.cpu_covered_ns != 0, row.cpu_busy_ns, row.end - row.start);
    case failures: return known(row.known_status != 0 || row.records == 0, row.failed);
    case above_threshold:
        return known(row.observed != 0 || row.records == 0, row.above_threshold);
    case at_or_above_threshold:
        return known(row.observed != 0 || row.records == 0, row.at_or_above_threshold);
    default: return std::nullopt;
    }
}

Result<void> validate_sort(const QuerySpec &spec, TimelineMetric metric,
                           std::span<const GroupSortKey> keys) {
    if (keys.size() > max_sort_keys ||
        (!spec.sort_keys.empty() && spec.sort != QuerySort::native) ||
        (keys.empty() && spec.sort != QuerySort::native && spec.sort != QuerySort::time_asc)) {
        return std::unexpected("INVALID_ARGUMENT: unsupported timeline sort; see describe");
    }
    const auto available = timeline_sort_fields(metric);
    std::set<GroupSortField> seen;
    for (const auto key : keys) {
        if (!seen.insert(key.field).second) {
            return std::unexpected("INVALID_ARGUMENT: duplicate sort field");
        }
        if ((key.order != SortOrder::asc && key.order != SortOrder::desc) ||
            std::ranges::find(available, group_sort_field_name(key.field)) == available.end()) {
            return std::unexpected("INVALID_ARGUMENT: sort field unavailable for this timeline metric");
        }
    }
    const bool above_threshold = seen.contains(GroupSortField::above_threshold) ||
        std::ranges::find(spec.metrics, QueryMeasure::above_threshold) != spec.metrics.end();
    const bool at_or_above_threshold = seen.contains(GroupSortField::at_or_above_threshold) ||
        std::ranges::find(spec.metrics, QueryMeasure::at_or_above_threshold) != spec.metrics.end();
    if (!spec.threshold && (above_threshold || at_or_above_threshold)) {
        return std::unexpected(above_threshold ? "INVALID_ARGUMENT: above_threshold requires a timeline threshold"
            : "INVALID_ARGUMENT: at_or_above_threshold requires a timeline threshold");
    }
    if (spec.threshold && !above_threshold && !at_or_above_threshold) {
        return std::unexpected("INVALID_ARGUMENT: use above_threshold or at_or_above_threshold as a timeline sort key or projected metric");
    }
    return {};
}

std::uint64_t automatic_width(std::uint64_t duration) {
    const auto target =
        duration / target_buckets + (duration % target_buckets != 0);
    for (std::uint64_t power = 1;; power *= 10) {
        for (const auto scale : {1U, 2U, 5U}) {
            if (power * scale >= target) {
                return power * scale;
            }
        }
    }
}

void observe(TimelineRow &row, std::optional<std::uint64_t> value,
             std::uint64_t first_evidence, std::uint64_t last_evidence) {
    if (row.records++ == 0) {
        row.first_evidence = first_evidence;
    }
    row.last_evidence = last_evidence;
    if (!value) {
        return;
    }
    row.last_observed_evidence = last_evidence;
    if (row.observed++ == 0) {
        row.first_observed_evidence = first_evidence;
        row.minimum = row.maximum = *value;
        row.min_evidence = row.max_evidence = last_evidence;
        row.min_request = row.max_request = first_evidence;
    } else {
        if (*value < row.minimum) {
            row.minimum = *value;
            row.min_evidence = last_evidence;
            row.min_request = first_evidence;
        }
        if (*value > row.maximum) {
            row.maximum = *value;
            row.max_evidence = last_evidence;
            row.max_request = first_evidence;
        }
    }
    if (*value > UINT64_MAX - row.sum) {
        row.overflow = true;
    } else {
        row.sum += *value;
    }
}

template <typename Range, typename Time>
auto point_window(const Range &range, std::uint64_t from, std::uint64_t to,
                  const Time &time) {
    const auto first = std::ranges::lower_bound(range, from, {}, time);
    const auto last =
        std::ranges::lower_bound(first, range.end(), to, {}, time);
    return std::ranges::subrange(first, last);
}

template <typename Range, typename Lookup>
void header_timeline(const Range &range, const Lookup &event_at,
                     const CaptureSnapshot &capture, const EventFilter &filter,
                     std::vector<TimelineRow> &rows, QueryResult &result,
                     std::stop_token stop) {
    const auto time = [&](const auto &entry) {
        return event_at(entry).time_ns;
    };
    auto begin = std::ranges::lower_bound(range, rows.front().start, {}, time);
    const bool count_only = time_only(filter);
    for (auto &row : rows) {
        if (stop.stop_requested()) {
            return;
        }
        const auto end =
            std::ranges::lower_bound(begin, range.end(), row.end, {}, time);
        if (count_only) {
            if (begin != end) {
                row.records = row.observed = row.sum =
                    static_cast<std::uint64_t>(end - begin);
                row.minimum = row.maximum = 1;
                row.first_evidence = event_at(*begin).sequence;
                row.last_evidence = event_at(*std::prev(end)).sequence;
            }
        } else {
            for (auto it = begin; it != end && !stop.stop_requested(); ++it) {
                const auto &event = event_at(*it);
                if (selects_event(capture, event, filter, result)) {
                    observe(row, 1, event.sequence, event.sequence);
                }
            }
        }
        begin = end;
    }
}

} // namespace

Result<void> validate_histogram(TimelineMetric metric, std::span<const std::uint64_t> bounds) {
    if (!bounds.empty() && !timeline_has_histogram(metric)) {
        return std::unexpected("INVALID_ARGUMENT: histogram requires a timeline metric with scalar observations");
    }
    if (bounds.size() > max_histogram_bounds ||
        std::ranges::adjacent_find(bounds, std::greater_equal{}) != bounds.end()) {
        return std::unexpected("INVALID_ARGUMENT: histogram requires up to eight strictly increasing bounds");
    }
    return {};
}

Result<void> populate_timeline(const CaptureSnapshot &capture,
                               const QuerySpec &spec, QueryResult &result,
                               std::stop_token stop) {
    const auto metric = spec.metric.value_or(TimelineMetric::events);
    const auto &bounds = spec.histogram_bounds;
    if (auto valid = validate_histogram(metric, bounds); !valid) {
        return valid;
    }
    const bool grouped = !spec.group_by.empty();
    const auto keys = timeline_sort_keys(spec);
    if (auto valid = validate_sort(spec, metric, keys); !valid) {
        return valid;
    }
    const bool ranked = grouped || (!keys.empty() &&
        (keys.size() != 1 || keys.front() != GroupSortKey{GroupSortField::time, SortOrder::asc}));
    const bool rank_failures = std::ranges::find(keys, GroupSortField::failures,
                                               &GroupSortKey::field) != keys.end() ||
        std::ranges::any_of(spec.metrics, [](auto measure) {
            return measure == QueryMeasure::failures || measure == QueryMeasure::known_status;
        });
    const bool collect_dispersion = std::ranges::any_of(keys, [](const auto &key) {
        return dispersion_sort(key.field);
    }) || std::ranges::any_of(spec.metrics, [](QueryMeasure measure) {
        return measure == QueryMeasure::variance || measure == QueryMeasure::stddev;
    });
    std::array<bool, timeline_quantile_ranks.size()> percentiles{};
    for (const auto key : keys) {
        if (const auto index = timeline_quantile(key.field)) {
            percentiles[*index] = true;
        }
    }
    for (const auto measure : spec.metrics) {
        if (const auto index = projected_quantile(measure)) {
            percentiles[*index] = true;
        }
    }
    const auto &filter = spec.filter;
    const bool cpu_occupancy = std::ranges::any_of(spec.metrics, [](auto measure) {
        return measure == QueryMeasure::busy_percent || measure == QueryMeasure::coverage_percent;
    }) || std::ranges::find(keys, GroupSortField::busy_percent, &GroupSortKey::field) != keys.end();
    if (cpu_occupancy) {
        const bool per_cpu_group = spec.group_by.size() == 1 &&
                                   spec.group_by.front().dimension == GroupDimension::cpu;
        auto time_filter = filter;
        time_filter.cpu.reset();
        if ((!per_cpu_group && (grouped || !filter.cpu)) || !time_only(time_filter)) {
            return std::unexpected("INVALID_FILTER: CPU busy/coverage percentages require group_by cpu "
                                   "or a single CPU filter and accept only time and CPU filters");
        }
    }
    const bool stat_metric = metric == TimelineMetric::perf_stat_delta;
    const auto rss_member = timeline_rss_member(metric);
    const auto process_memory = timeline_process_memory_field(metric);
    const auto process_group = std::ranges::find(spec.group_by, GroupDimension::process,
                                                  &GroupField::dimension);
    const bool header_metric = metric == TimelineMetric::events ||
                               metric == TimelineMetric::cpu_samples;
    const bool file_metric = timeline_source_view(metric) == View::file_io;
    const bool futex_metric = metric == TimelineMetric::futex_wait_ns;
    const bool scheduler_busy = metric == TimelineMetric::scheduler_busy_ns;
    const auto file_latency = timeline_file_latency(metric);
    const auto disk_latency = timeline_disk_latency(metric);
    const bool usb_latency = metric == TimelineMetric::usb_transfer_ns;
    const bool usb_cadence = metric == TimelineMetric::usb_completion_interval_ns;
    const bool usb_overlap = metric == TimelineMetric::usb_completion_overlap_ns;
    const bool present_interval = metric == TimelineMetric::dxgi_present_interval_ns;
    const bool gpu_packet = metric == TimelineMetric::dxgkrnl_render_dma_ns;
    const bool gpu_active = metric == TimelineMetric::dxgkrnl_render_active_ns;
    const bool gpu_render = timeline_is_gpu_render(metric);
    if (stat_metric && (!filter.perf_event || filter.sample_tid || filter.stack ||
                        filter.module || filter.symbol)) {
        return std::unexpected("INVALID_FILTER: perf.stat.delta requires one perf_event "
                               "from describe and accepts event filters without sample context");
    }
    if (stat_metric) {
        const auto *counter = capture.perf_metric(*filter.perf_event);
        if (!counter || !counter->timed_stat_deltas) {
            return std::unexpected("VIEW_UNAVAILABLE: selected counter has no timed stat deltas");
        }
    }
    if (rss_member) {
        const GroupField address_space{GroupDimension::property, "mm_id"};
        if (process_group == spec.group_by.end() ||
            std::ranges::find(spec.group_by, address_space) == spec.group_by.end()) {
            return std::unexpected("INVALID_ARGUMENT: RSS timeline requires group_by process,property:mm_id");
        }
        if (filter.sample_tid || filter.stack || filter.module || filter.symbol) {
            return std::unexpected("INVALID_FILTER: RSS timeline accepts event filters without CPU sample context");
        }
        const auto counters = [&] {
            return std::ranges::count_if(capture.metadata().perf_metrics, [&](const auto &source) {
                return source.has_rss(*rss_member);
            });
        };
        if (filter.perf_event) {
            const auto *source = capture.perf_metric(*filter.perf_event);
            if (!source || !source->has_rss(*rss_member)) {
                return std::unexpected("VIEW_UNAVAILABLE: selected perf event has no eligible RSS values");
            }
        } else if (counters() > 1) {
            return std::unexpected("INVALID_FILTER: select one perf_event for RSS from describe");
        }
    }
    if (!process_memory.empty()) {
        auto scope = filter;
        scope.pid.reset();
        if (!filter.pid || *filter.pid == 0 || *filter.pid == unknown_os_id || !time_only(scope)) {
            return std::unexpected("INVALID_FILTER: Windows memory timeline requires a measured PID and accepts only time bounds");
        }
    }
    if (!header_metric && !stat_metric && !rss_member && !present_interval && !gpu_render && !futex_metric &&
        (filter.provider || filter.header_pid || filter.header_tid ||
         filter.event_id || filter.level || filter.opcode || filter.sequence ||
         filter.sample_tid || (!file_metric && filter.text) || filter.symbol ||
         filter.stack || filter.module || !filter.where.empty() ||
         !filter.search_fields.empty())) {
        return std::unexpected(
            "INVALID_FILTER: interval and I/O timeline metrics accept time, "
            "CPU "
            "and identity filters. File metrics also accept path, text and perf file filters");
    }
    if (!timeline_metric_available(capture, metric)) {
        return std::unexpected(
            "VIEW_UNAVAILABLE: no captured evidence for timeline metric " +
            std::string(timeline_metric_name(metric)));
    }
    const auto end = capture_end(capture);
    const auto to = std::min(filter.to_ns.value_or(end), end);
    const auto from = std::min(filter.from_ns.value_or(0), to);
    const auto width = spec.bucket_ns.value_or(automatic_width(to - from));
    if (width == 0 || width == unknown_time) {
        return std::unexpected(
            "INVALID_ARGUMENT: bucket width must be positive and finite");
    }
    result.timeline = TimelineSelection{from, to, width};
    const auto retained_through = scheduler_retained_through(capture, spec);
    if (from == to) {
        return {};
    }
    const auto origin = spec.bucket_alignment == TimelineAlignment::selection ? from : 0;
    const auto first_bucket = (from - origin) / width;
    const auto bucket_count = (to - 1 - origin) / width - first_bucket + 1;
    if (bucket_count > max_buckets) {
        return std::unexpected(
            "BUDGET_EXCEEDED: timeline exceeds 4096 buckets; narrow the window "
            "or increase bucket width");
    }
    if (!grouped) {
        result.matched_items = static_cast<std::size_t>(bucket_count);
    }
    if (!grouped && result.offset >= result.matched_items) {
        return {};
    }
    const auto page_size = grouped ? 0 : ranked ? result.matched_items
        : std::min(spec.limit, result.matched_items - result.offset);
    std::vector<TimelineRow> rows;
    rows.reserve(page_size);
    const auto make_row = [&bounds](std::uint64_t start, std::uint64_t end) {
        TimelineRow row{.start = start, .end = end};
        if (!bounds.empty()) {
            row.histogram_counts.resize(bounds.size() + 1);
        }
        return row;
    };
    auto begin = ranked ? from : std::max(from, origin + (first_bucket + result.offset) * width);
    for (std::size_t i = 0; i < page_size; ++i) {
        const auto next = begin + std::min(to - begin, width - (begin - origin) % width);
        rows.push_back(make_row(begin, next));
        begin = next;
    }
    const auto page_from = grouped ? from : rows.front().start;
    const auto page_to = grouped ? to : rows.back().end;
    const auto page_bucket = (page_from - origin) / width;
    std::vector<std::vector<ReadyObservation>> samples;
    std::vector<FutexFinding> futex_waits;
    std::span<const UsbOperation> usb_cadence_page;
    std::vector<std::uint64_t> previous_usb_completions;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> usb_overlap_evidence;
    const bool collect_percentiles = std::ranges::any_of(percentiles, std::identity{});
    if (collect_percentiles) {
        samples.resize(rows.size());
    }
    std::vector<std::optional<DurationMoments>> moments(collect_dispersion ? rows.size() : 0);
    std::size_t sample_count = 0;
    bool exhausted = false, group_limit = false;
    using BucketKey = std::pair<std::uint64_t, GroupKey>;
    std::map<BucketKey, std::size_t> groups;
    std::vector<const GroupKey *> group_keys;
    const auto at = [&](std::uint64_t time, const GroupKey &group) -> std::optional<std::size_t> {
        if (!grouped) {
            return static_cast<std::size_t>((time - origin) / width - page_bucket);
        }
        const auto aligned = time - (time - origin) % width;
        const auto [it, inserted] = groups.try_emplace({aligned, group}, rows.size());
        if (inserted) {
            if (rows.size() == max_timeline_groups) {
                group_limit = true;
                return std::nullopt;
            }
            rows.push_back(make_row(std::max(from, aligned), aligned + std::min(to - aligned, width)));
            group_keys.push_back(&it->first.second);
            if (collect_percentiles) {
                samples.emplace_back();
            }
            if (collect_dispersion) {
                moments.emplace_back();
            }
        }
        return it->second;
    };
    const auto sampling_stopped = [&] {
        return exhausted || group_limit || stop.stop_requested();
    };
    const bool paired_evidence = timeline_has_evidence_pair(metric);
    const auto record = [&](std::size_t index, std::uint64_t value,
                            std::uint64_t first, std::uint64_t last,
                            std::optional<bool> failure = std::nullopt,
                            bool has_value = true, std::size_t operation = 0) {
        auto &row = rows[index];
        if (rank_failures && failure) {
            ++row.known_status;
            row.failed += *failure;
        }
        if (!has_value) {
            observe(row, std::nullopt, first, last);
            return;
        }
        observe(row, value, first, last);
        if (!bounds.empty()) {
            const auto bound = std::ranges::lower_bound(bounds, value);
            ++row.histogram_counts[static_cast<std::size_t>(bound - bounds.begin())];
        }
        if (collect_dispersion) {
            auto &stats = moments[index];
            if (!stats) {
                stats.emplace(value);
            }
            stats->add(value);
        }
        if (spec.threshold && value >= *spec.threshold) {
            ++row.at_or_above_threshold;
            row.above_threshold += value > *spec.threshold;
        }
        if (collect_percentiles) {
            if (sample_count == max_rank_observations) {
                exhausted = true;
                return;
            }
            samples[index].push_back({value, paired_evidence ? operation : last});
            ++sample_count;
        }
    };

    if (gpu_render) {
        auto submission_filter = filter;
        submission_filter.from_ns.reset();
        submission_filter.to_ns.reset();
        const auto &gpu = capture.gpu_render();
        const auto packets = gpu.packets();
        const auto completed = [](const GpuRenderPacket &packet) { return packet.completed.ns; };
        if (gpu_packet) {
            for (const auto &packet : point_window(packets, page_from, page_to, completed)) {
                if (sampling_stopped()) {
                    break;
                }
                const auto &event = capture.events()[packet.submitted_event];
                if (selects_event(capture, event, submission_filter, result)) {
                    if (const auto index = at(packet.completed.ns, group_key(capture, spec, event))) {
                        record(*index, packet.completed.ns - packet.started.ns,
                               packet.started.sequence, packet.completed.sequence, std::nullopt, true,
                               static_cast<std::size_t>(&packet - packets.data()));
                    }
                }
            }
        } else {
            struct Span { EventTime start, end; };
            std::map<GroupKey, Span> pending;
            const auto emit = [&](const GroupKey &group, const Span &span) {
                const auto end_ns = std::min(page_to, span.end.ns);
                for (auto start = std::max(page_from, span.start.ns);
                     start < end_ns && !sampling_stopped();) {
                    const auto bucket = at(start, group);
                    if (!bucket) {
                        break;
                    }
                    const auto end = std::min(end_ns, rows[*bucket].end);
                    auto &row = rows[*bucket];
                    const auto first_end = row.last_evidence;
                    record(*bucket, end - start, span.start.sequence, span.end.sequence);
                    row.first_evidence = span.start.sequence;
                    if (first_end) {
                        row.last_evidence = first_end;
                    }
                    start = end;
                }
            };
            const auto upper = page_to + std::min(gpu.longest_packet_ns(), unknown_time - page_to);
            // Descending completions let each group merge overlapping packets
            // before touching any bucket. Adjacent packets share one span.
            for (const auto &packet : point_window(packets, page_from, upper, completed) |
                                      std::views::reverse) {
                if (sampling_stopped()) {
                    break;
                }
                if (packet.completed.ns <= page_from || packet.started.ns >= page_to) {
                    continue;
                }
                const auto &event = capture.events()[packet.submitted_event];
                if (!selects_event(capture, event, submission_filter, result)) {
                    continue;
                }
                const auto group = group_key(capture, spec, event);
                const Span next{packet.started, packet.completed};
                const auto [it, inserted] = pending.try_emplace(group, next);
                if (inserted) {
                    if (pending.size() > max_timeline_groups) {
                        group_limit = true;
                    }
                } else if (next.end.ns < it->second.start.ns) {
                    emit(group, it->second);
                    it->second = next;
                } else {
                    it->second.start = std::min(it->second.start, next.start);
                }
            }
            for (const auto &[group, span] : pending) {
                if (sampling_stopped()) {
                    break;
                }
                emit(group, span);
            }
        }
    } else if (present_interval) {
        const auto starts = capture.presents().starts();
        for (const auto &row : point_window(starts, page_from, page_to, &PresentStart::time_ns)) {
            if (sampling_stopped()) {
                break;
            }
            const auto &event = capture.events()[row.event_index];
            if (selects_event(capture, event, filter, result)) {
                if (const auto index = at(row.time_ns, group_key(capture, spec, event))) {
                    record(*index, row.interval_ns, row.previous_sequence, event.sequence,
                           std::nullopt, row.previous_sequence != 0,
                           static_cast<std::size_t>(&row - starts.data()));
                }
            }
        }
    } else if (!process_memory.empty()) {
        const auto property = process_memory_property(*filter.pid, process_memory);
        const auto events = capture.events();
        const auto time = [&](std::size_t index) { return events[index].time_ns; };
        for (const auto position : point_window(capture.process_memory_event_indices(), page_from, page_to, time)) {
            if (sampling_stopped()) {
                break;
            }
            const auto &event = events[position];
            const auto fields = capture.properties(event);
            const auto candidate = std::ranges::find_if(fields, [&](const auto &field) {
                return capture.property_name(field) == property;
            });
            if (candidate != fields.end()) {
                if (const auto *value = std::get_if<std::uint64_t>(&candidate->value)) {
                    if (const auto index = at(event.time_ns, {})) {
                        record(*index, *value, event.sequence, event.sequence);
                    }
                }
            }
        }
    } else if (rss_member) {
        const auto slot = static_cast<std::size_t>(process_group - spec.group_by.begin());
        for (const auto &event :
             point_window(capture.events(), page_from, page_to, &Event::time_ns)) {
            if (sampling_stopped()) {
                break;
            }
            const auto rss = capture.perf_rss(event);
            if (!rss || rss->member != *rss_member ||
                !selects_event(capture, event, filter, result)) {
                continue;
            }
            const auto group = group_key(capture, spec, event);
            if (std::holds_alternative<std::monostate>(group[slot])) {
                ++result.unresolved_context_events;
                continue;
            }
            if (const auto index = at(event.time_ns, group)) {
                record(*index, rss->bytes, event.sequence, event.sequence);
            }
        }
    } else if (stat_metric) {
        for (const auto &event :
             point_window(capture.events(), page_from, page_to, &Event::time_ns)) {
            if (sampling_stopped()) {
                break;
            }
            if (event.event_id != perf_stat_record_type ||
                !selects_event(capture, event, filter, result)) {
                continue;
            }
            const auto reading = timed_stat_reading(capture, event);
            const auto group = grouped ? group_key(capture, spec, event) : GroupKey{};
            if (const auto index = at(event.time_ns, group)) {
                record(*index, reading.delta.value_or(0), reading.previous ? reading.previous : event.sequence,
                       event.sequence, std::nullopt, reading.delta.has_value());
            }
        }
    } else if (header_metric) {
        const auto visit = [&](const auto &range, const auto &event_at) {
            if (!grouped) {
                header_timeline(range, event_at, capture, filter, rows, result, stop);
                return;
            }
            const auto time = [&](const auto &entry) { return event_at(entry).time_ns; };
            for (const auto &entry : point_window(range, page_from, page_to, time)) {
                if (sampling_stopped()) {
                    break;
                }
                const auto &event = event_at(entry);
                if (selects_event(capture, event, filter, result)) {
                    if (const auto index = at(event.time_ns, group_key(capture, spec, event))) {
                        record(*index, 1, event.sequence, event.sequence);
                    }
                }
            }
        };
        if (metric == TimelineMetric::cpu_samples || filter.sample_tid ||
            filter.stack || filter.module || filter.symbol) {
            visit(capture.profile_event_indices(), [&](std::size_t index) -> const Event & {
                return capture.events()[index];
            });
        } else {
            visit(capture.events(), std::identity{});
        }
    } else if (futex_metric) {
        auto scope = filter;
        scope.from_ns = from;
        scope.to_ns = to == unknown_time ? std::nullopt : std::optional{to};
        auto waits = timeline_futex_waits(capture, scope, result, stop);
        if (!waits) {
            return std::unexpected(waits.error());
        }
        futex_waits = std::move(*waits);
        const auto events = capture.events();
        for (std::size_t i = 0; i < futex_waits.size() && !sampling_stopped(); ++i) {
            const auto &wait = futex_waits[i];
            if (wait.first.ns >= page_from && wait.first.ns < page_to) {
                const auto index = at(wait.first.ns, group_key(capture, spec, events[wait.entry_index]));
                if (index) {
                    record(*index, wait.last.ns - wait.first.ns, wait.first.sequence, wait.last.sequence,
                           std::nullopt, true, i);
                }
            }
        }
    } else if (metric == TimelineMetric::scheduled_ns || scheduler_busy) {
        const auto &scheduler = capture.scheduler();
        const auto intervals = scheduler.intervals();
        const auto furthest = scheduler.longest_interval_ns();
        const auto earliest = page_from - std::min(page_from, furthest);
        const auto time = [](const ScheduledInterval &interval) {
            return interval.first.ns;
        };
        for (const auto &interval :
             point_window(intervals, earliest, page_to, time)) {
            if (sampling_stopped()) {
                break;
            }
            if (interval.last.ns <= page_from || (cpu_occupancy && interval.cpu == UINT16_MAX) ||
                (scheduler_busy && (interval.tid == 0 || interval.tid == unknown_os_id || interval.cpu == UINT16_MAX)) ||
                !matches_operation(interval, filter, result)) {
                continue;
            }
            const auto last = std::min(page_to, interval.last.ns);
            const auto group = grouped ? group_key(spec, interval) : GroupKey{};
            for (auto first = std::max(page_from, interval.first.ns);
                 first < last && !sampling_stopped();) {
                const auto index = at(first, group);
                if (!index) {
                    break;
                }
                const auto next = std::min(last, rows[*index].end);
                auto &row = rows[*index];
                const auto interval_index = static_cast<std::size_t>(&interval - intervals.data());
                if (scheduler_busy && (row.observed == 0 || next - first > row.maximum)) {
                    row.longest_busy_interval = interval_index;
                }
                if (cpu_occupancy && interval.tid != unknown_os_id) {
                    row.cpu_covered_ns += next - first;
                    if (interval.tid != 0) {
                        row.cpu_busy_ns += next - first;
                        if (!row.cpu_busy_evidence) {
                            row.cpu_busy_evidence = interval.first.sequence;
                        }
                    }
                }
                record(*index, next - first, interval.first.sequence,
                       interval.last.sequence, std::nullopt, true, interval_index);
                first = next;
            }
        }
    } else if (metric == TimelineMetric::blocked_ns) {
        const auto time = [](const ScheduledInterval &row) { return row.last.ns; };
        for (const auto &row : point_window(capture.scheduler().blocked_intervals(), page_from, page_to, time)) {
            if (sampling_stopped()) {
                break;
            }
            if (matches_operation(row, filter, result)) {
                const auto group = grouped ? group_key(spec, row) : GroupKey{};
                if (const auto index = at(time(row), group)) {
                    record(*index, row.last.ns - row.first.ns, row.first.sequence, row.last.sequence);
                }
            }
        }
    } else if (metric == TimelineMetric::ready_ns || metric == TimelineMetric::offcpu_ns) {
        const auto intervals = capture.scheduler().ready_intervals();
        const auto time = [](const ReadyInterval &row) {
            return row.latency.last.ns;
        };
        for (const auto &row : point_window(intervals, page_from, page_to, time)) {
            if (sampling_stopped()) {
                break;
            }
            const auto &latency = row.latency;
            if (matches_operation(latency, filter, result)) {
                const auto group = grouped ? group_key(spec, latency) : GroupKey{};
                if (const auto index = at(time(row), group)) {
                    const auto start = metric == TimelineMetric::ready_ns ? latency.first : offcpu_start(row);
                    const bool measured = start.ns != unknown_time;
                    record(*index, measured ? latency.last.ns - start.ns : 0,
                           measured ? start.sequence : latency.first.sequence, latency.last.sequence,
                           std::nullopt, measured,
                           static_cast<std::size_t>(&row - intervals.data()));
                }
            }
        }
    } else if (usb_cadence || usb_overlap) {
        const auto operations = capture.usb().operations();
        const auto in_page = point_window(operations, page_from, page_to,
                                         [](const UsbOperation &row) { return row.completed.ns; });
        usb_cadence_page = {in_page.begin(), in_page.end()};
        if (collect_percentiles && usb_cadence) {
            previous_usb_completions.resize(in_page.size());
        }
        std::map<UsbHandleGroup, EventTime> previous;
        QueryResult context;
        const auto scan_end = usb_overlap ? operations.end() : in_page.end();
        for (auto it = operations.begin(); it != scan_end && !sampling_stopped(); ++it) {
            const bool after_page = it >= in_page.end();
            if (after_page && previous.empty()) {
                break;
            }
            const auto &row = *it;
            if (row.completed.ns == unknown_time) {
                break;
            }
            const auto failed = usb_failed(row);
            auto &selection = it < in_page.begin() || after_page ? context : result;
            if (!matches_usb_filters(row, failed, filter, selection)) {
                continue;
            }
            if (row.device == 0 || row.pipe == 0) {
                ++selection.undecidable_events;
                continue;
            }
            const UsbHandleGroup pipe{row.provider, row.device, row.pipe};
            if (usb_overlap) {
                EventTime prior;
                if (after_page) {
                    const auto found = previous.find(pipe);
                    if (found == previous.end()) {
                        continue;
                    }
                    prior = found->second;
                    previous.erase(found);
                } else {
                    auto &last = previous[pipe];
                    prior = last;
                    last = row.completed;
                }
                if (!prior.sequence || row.completed.ns <= page_from || prior.ns == row.completed.ns) {
                    continue;
                }
                const auto end = std::min(page_to, row.completed.ns);
                const auto status = failed ? IoStatus::failed : IoStatus::success;
                const auto group = grouped ? group_key(spec, row, status) : GroupKey{};
                const auto operation = usb_overlap_evidence.size();
                if (collect_percentiles) {
                    usb_overlap_evidence.emplace_back(prior.sequence, row.completed.sequence);
                }
                for (auto start = std::max(page_from, prior.ns); start < end && !sampling_stopped();) {
                    const auto index = at(start, group);
                    if (!index) {
                        break;
                    }
                    const auto next = std::min(end, rows[*index].end);
                    record(*index, next - start, prior.sequence, row.completed.sequence, failed, true, operation);
                    start = next;
                }
                continue;
            }
            auto &prior = previous[pipe];
            if (it >= in_page.begin()) {
                const auto status = failed ? IoStatus::failed : IoStatus::success;
                const auto group = grouped ? group_key(spec, row, status) : GroupKey{};
                if (const auto index = at(row.completed.ns, group)) {
                    const auto operation = static_cast<std::size_t>(it - in_page.begin());
                    if (collect_percentiles) {
                        previous_usb_completions[operation] = prior.sequence;
                    }
                    const bool measured = prior.sequence != 0;
                    record(*index, measured ? row.completed.ns - prior.ns : 0,
                           prior.sequence, row.completed.sequence, failed, measured, operation);
                }
            }
            prior = row.completed;
        }
    } else if (usb_latency) {
        const auto operations = capture.usb().operations();
        const auto time = [](const UsbOperation &row) { return row.completed.ns; };
        for (const auto &row : point_window(operations, page_from, page_to, time)) {
            if (sampling_stopped()) {
                break;
            }
            const auto failed = usb_failed(row);
            if (!matches_usb_filters(row, failed, filter, result)) {
                continue;
            }
            const auto status = failed ? IoStatus::failed : IoStatus::success;
            const auto group = grouped ? group_key(spec, row, status) : GroupKey{};
            if (const auto index = at(time(row), group)) {
                const auto measured = io_duration(row.started, row.completed);
                record(*index, measured.value_or(0),
                       measured ? row.started.sequence : row.completed.sequence,
                       row.completed.sequence, failed, measured.has_value(),
                       static_cast<std::size_t>(&row - operations.data()));
            }
        }
    } else if (file_metric) {
        const auto kind = file_latency.value_or(metric == TimelineMetric::file_write_bytes
                              ? FileOperationKind::write : FileOperationKind::read);
        const auto time = [](const FileOperation &row) {
            return row.started.ns;
        };
        const auto &files = capture.files();
        for (const auto &row : point_window(files.operations(),
                                            page_from, page_to, time)) {
            if (sampling_stopped()) {
                break;
            }
            if (row.kind != kind || !matches_file_filters(files, row, filter, result)) {
                continue;
            }
            const auto status = io_status(row);
            const auto group = grouped ? group_key(files, spec, row, status) : GroupKey{};
            if (const auto index = at(time(row), group)) {
                const auto measured = file_latency ? io_duration(row.started, row.completed) : io_bytes(row);
                record(*index, measured.value_or(0), row.started.sequence,
                       row.completed.sequence ? row.completed.sequence : row.started.sequence,
                       status == IoStatus::unknown ? std::nullopt : std::optional(status == IoStatus::failed),
                       measured.has_value(),
                       static_cast<std::size_t>(&row - files.operations().data()));
            }
        }
    } else {
        const auto kind = disk_latency.value_or(metric == TimelineMetric::disk_write_bytes
                                                   ? DiskOperationKind::write
                                                   : DiskOperationKind::read);
        const auto time = [](const DiskOperation &row) {
            return row.completed.ns;
        };
        const auto operations = capture.disk().operations();
        for (const auto &row : point_window(operations,
                                            page_from, page_to, time)) {
            if (sampling_stopped()) {
                break;
            }
            if (row.kind == kind && matches_disk_filters(row, filter, result)) {
                const auto status = io_status(row);
                const auto group = grouped ? group_key(spec, row, status) : GroupKey{};
                if (const auto index = at(time(row), group)) {
                    const auto measured = disk_latency ? io_duration(row.started, row.completed) : io_bytes(row);
                    const auto request = disk_latency && measured ? row.started.sequence : row.completed.sequence;
                    record(*index, measured.value_or(0), request, row.completed.sequence,
                           status == IoStatus::unknown ? std::nullopt : std::optional(status == IoStatus::failed),
                           measured.has_value(),
                           static_cast<std::size_t>(&row - operations.data()));
                }
            }
        }
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: query cancelled");
    }
    if (exhausted) {
        return std::unexpected("BUDGET_EXCEEDED: exact timeline percentiles exceed two million observations; narrow the window");
    }
    if (group_limit) {
        return std::unexpected("BUDGET_EXCEEDED: timeline exceeds 65536 populated bucket/group pairs; narrow the selection");
    }
    if (grouped) {
        result.matched_items = rows.size();
        if (result.offset >= result.matched_items) {
            return {};
        }
    }
    if (retained_through) {
        for (auto &row : rows) {
            row.outside_scheduler_retention = row.records == 0 && row.start > *retained_through;
        }
    }
    if (!ranked && spec.metrics.empty()) {
        result.items.insert(result.items.end(), rows.begin(), rows.end());
        return {};
    }
    const auto primary = keys.empty() || keys.front().field == GroupSortField::time
        ? projected_evidence_field(spec.metrics).value_or(GroupSortField::time)
        : keys.front().field;
    for (std::size_t bucket = 0; bucket < rows.size(); ++bucket) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        auto &row = rows[bucket];
        if (collect_dispersion && moments[bucket]) {
            row.variance = moments[bucket]->variance();
        }
        const bool use_maximum = primary == GroupSortField::max ||
            (primary == GroupSortField::above_threshold && row.above_threshold) ||
            (primary == GroupSortField::at_or_above_threshold && row.at_or_above_threshold);
        row.rank_evidence = use_maximum ? row.max_evidence
                          : primary == GroupSortField::min ? row.min_evidence
                          : primary == GroupSortField::busy_percent ? row.cpu_busy_evidence : 0;
        row.rank_request = use_maximum ? row.max_request
                         : primary == GroupSortField::min ? row.min_request : 0;
        if ((stat_metric || scheduler_busy) && !row.rank_evidence && !timeline_quantile(primary)) {
            row.rank_request = row.max_request;
            row.rank_evidence = row.max_evidence;
        }
        if (samples.empty() || samples[bucket].empty()) {
            continue;
        }
        auto select = duration_selector(samples[bucket]);
        for (std::size_t i = timeline_quantile_ranks.size(); i-- != 0;) {
            if (percentiles[i]) {
                const auto ranked_observation = select(timeline_quantile_ranks[i]);
                row.quantiles[i] = ranked_observation.ns;
                if (timeline_quantile(primary) == i) {
                    if (metric == TimelineMetric::ready_ns) {
                        const auto &interval = capture.scheduler().ready_intervals()[
                            static_cast<std::size_t>(ranked_observation.index)].latency;
                        row.rank_request = interval.first.sequence;
                        row.rank_evidence = interval.last.sequence;
                    } else if (scheduler_busy) {
                        const auto &interval = capture.scheduler().intervals()[
                            static_cast<std::size_t>(ranked_observation.index)];
                        row.rank_request = interval.first.sequence;
                        row.rank_evidence = interval.last.sequence;
                    } else if (futex_metric) {
                        const auto &wait = futex_waits[static_cast<std::size_t>(ranked_observation.index)];
                        row.rank_request = wait.first.sequence;
                        row.rank_evidence = wait.last.sequence;
                        row.ranked_futex_wait = {wait.first.ns, wait.last.ns, wait.scheduler_tid};
                    } else if (file_latency) {
                        const auto &operation = capture.files().operations()[
                            static_cast<std::size_t>(ranked_observation.index)];
                        row.rank_request = operation.started.sequence;
                        row.rank_evidence = operation.completed.sequence;
                    } else if (disk_latency) {
                        const auto &operation = capture.disk().operations()[
                            static_cast<std::size_t>(ranked_observation.index)];
                        row.rank_request = operation.started.sequence;
                        row.rank_evidence = operation.completed.sequence;
                    } else if (usb_cadence) {
                        const auto operation = static_cast<std::size_t>(ranked_observation.index);
                        row.rank_request = previous_usb_completions[operation];
                        row.rank_evidence = usb_cadence_page[operation].completed.sequence;
                    } else if (usb_overlap) {
                        const auto &[first, last] = usb_overlap_evidence[static_cast<std::size_t>(ranked_observation.index)];
                        row.rank_request = first;
                        row.rank_evidence = last;
                    } else if (usb_latency) {
                        const auto &operation = capture.usb().operations()[
                            static_cast<std::size_t>(ranked_observation.index)];
                        row.rank_request = operation.started.sequence;
                        row.rank_evidence = operation.completed.sequence;
                    } else if (present_interval) {
                        const auto &start = capture.presents().starts()[
                            static_cast<std::size_t>(ranked_observation.index)];
                        row.rank_request = start.previous_sequence;
                        row.rank_evidence = capture.events()[start.event_index].sequence;
                    } else if (gpu_packet) {
                        const auto &packet = capture.gpu_render().packets()[
                            static_cast<std::size_t>(ranked_observation.index)];
                        row.rank_request = packet.started.sequence;
                        row.rank_evidence = packet.completed.sequence;
                        row.rank_submission = capture.events()[packet.submitted_event].sequence;
                    } else {
                        row.rank_evidence = ranked_observation.index;
                    }
                }
            }
        }
    }
    if (!ranked) {
        result.items.insert(result.items.end(), rows.begin(), rows.end());
        return {};
    }
    const bool rate_metric = timeline_has_rate(metric) || gpu_active;
    const auto before = [&](std::size_t left, std::size_t right) {
        const auto &lhs = rows[left];
        const auto &rhs = rows[right];
        for (const auto key : keys) {
            const auto a = rank_value(lhs, key.field, rate_metric);
            const auto b = rank_value(rhs, key.field, rate_metric);
            if (a.has_value() != b.has_value()) {
                return a.has_value();
            }
            if (a) {
                const auto order = dispersion_sort(key.field)
                    ? std::get<double>(*a) <=> std::get<double>(*b)
                    : std::partial_ordering(compare_ratios(std::get<RankValue>(*a), std::get<RankValue>(*b)));
                if (order != 0) {
                    return key.order == SortOrder::asc ? order < 0 : order > 0;
                }
            }
        }
        if (lhs.start != rhs.start) {
            return lhs.start < rhs.start;
        }
        return grouped && *group_keys[left] < *group_keys[right];
    };
    const auto last = result.offset + std::min(spec.limit, rows.size() - result.offset);
    std::vector<std::size_t> order(rows.size());
    std::iota(order.begin(), order.end(), std::size_t{0});
    using Difference = decltype(order)::difference_type;
    std::partial_sort(order.begin(), order.begin() + static_cast<Difference>(last), order.end(), before);
    const auto source_view = timeline_source_view(metric);
    for (auto index = result.offset; index < last; ++index) {
        auto &row = rows[order[index]];
        if (grouped) {
            const auto &key = *group_keys[order[index]];
            row.group = group_label(capture, source_view, spec.group_by, key);
            for (std::size_t i = 0; i < spec.group_by.size(); ++i) {
                const auto dimension = spec.group_by[i].dimension;
                if (const auto id = std::get_if<std::uint64_t>(&key[i])) {
                    switch (dimension) {
                    case GroupDimension::cpu: row.group_cpu = static_cast<std::uint16_t>(*id); break;
                    case GroupDimension::tid: row.group_tid = static_cast<std::uint32_t>(*id); break;
                    case GroupDimension::process: row.group_process = static_cast<std::uint32_t>(*id); break;
                    case GroupDimension::thread: row.group_thread = static_cast<std::uint32_t>(*id); break;
                    case GroupDimension::device:
                        if (source_view == View::disk_io) {
                            row.group_disk_device = static_cast<std::uint32_t>(*id);
                        }
                        break;
                    case GroupDimension::fd: row.group_fd = static_cast<std::uint32_t>(*id); break;
                    case GroupDimension::property:
                        if (rss_member && spec.group_by[i].property == "mm_id") {
                            row.group_mm_id = static_cast<std::uint32_t>(*id);
                        } else if (present_interval) {
                            row.group_swap_chain = *id;
                        } else if (gpu_render) {
                            row.group_gpu_context = *id;
                        } else if (futex_metric) {
                            row.group_futex_address = *id;
                        }
                        break;
                    default: break;
                    }
                } else if (dimension == GroupDimension::path) {
                    if (const auto *path = std::get_if<std::string_view>(&key[i])) {
                        row.group_path = *path;
                    }
                } else if (dimension == GroupDimension::status &&
                           (source_view == View::file_io || source_view == View::disk_io)) {
                    if (const auto *status = std::get_if<std::string_view>(&key[i])) {
                        row.group_io_status = *status;
                    } else {
                        row.group_io_status = io_status_name(IoStatus::unknown);
                    }
                } else if (timeline_is_usb(metric)) {
                    auto &scope = row.usb_group;
                    if (const auto *handle = std::get_if<UsbHandleGroup>(&key[i])) {
                        if (dimension == GroupDimension::pipe && handle->pipe == 0) {
                            continue;
                        }
                        scope.provider = handle->provider;
                        scope.device = handle->device;
                        if (dimension == GroupDimension::pipe) {
                            scope.pipe = handle->pipe;
                        }
                        ++scope.filterable_dimensions;
                    } else if (const auto *name = std::get_if<std::string_view>(&key[i])) {
                        if (dimension == GroupDimension::operation) {
                            scope.transfer = *name;
                            ++scope.filterable_dimensions;
                        } else if (dimension == GroupDimension::status) {
                            scope.failed = *name == "failed";
                            ++scope.filterable_dimensions;
                        }
                    }
                }
            }
        }
        result.items.emplace_back(std::move(row));
    }
    return {};
}

} // namespace etl2md
