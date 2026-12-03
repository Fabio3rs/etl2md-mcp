#include "timeline.hpp"

#include "selection.hpp"

#include <algorithm>
#include <limits>

namespace etl2md {

std::string_view timeline_metric_name(TimelineMetric metric) {
    switch (metric) {
    case TimelineMetric::events:
        return "events";
    case TimelineMetric::cpu_samples:
        return "cpu.samples";
    case TimelineMetric::scheduled_ns:
        return "scheduler.running.ns";
    case TimelineMetric::ready_ns:
        return "scheduler.ready.ns";
    case TimelineMetric::disk_read_bytes:
        return "disk.read.bytes";
    case TimelineMetric::disk_write_bytes:
        return "disk.write.bytes";
    case TimelineMetric::file_read_bytes:
        return "file.read.bytes";
    case TimelineMetric::file_write_bytes:
        return "file.write.bytes";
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

bool timeline_metric_available(const CaptureSnapshot &capture,
                               TimelineMetric metric) {
    switch (metric) {
    case TimelineMetric::events:
        return !capture.events().empty() &&
               capture.events().front().time_ns != unknown_time;
    case TimelineMetric::cpu_samples:
        return capture.profile_samples() != 0 &&
               capture.events()[capture.profile_event_indices().front()]
                       .time_ns != unknown_time;
    case TimelineMetric::scheduled_ns:
        return !capture.scheduler().intervals().empty();
    case TimelineMetric::ready_ns:
        return !capture.scheduler().ready_intervals().empty();
    case TimelineMetric::disk_read_bytes:
    case TimelineMetric::disk_write_bytes:
        return !capture.disk().operations().empty();
    case TimelineMetric::file_read_bytes:
    case TimelineMetric::file_write_bytes:
        return !capture.files().operations().empty();
    }
    return false;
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
    if (row.observed++ == 0) {
        row.minimum = row.maximum = *value;
    } else {
        row.minimum = std::min(row.minimum, *value);
        row.maximum = std::max(row.maximum, *value);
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

Result<void> populate_timeline(const CaptureSnapshot &capture,
                               const QuerySpec &spec, QueryResult &result,
                               std::stop_token stop) {
    const auto metric = spec.metric.value_or(TimelineMetric::events);
    const auto &filter = spec.filter;
    const bool header_metric = metric == TimelineMetric::events ||
                               metric == TimelineMetric::cpu_samples;
    const bool file_metric = metric == TimelineMetric::file_read_bytes ||
                             metric == TimelineMetric::file_write_bytes;
    if (!header_metric &&
        (filter.provider || filter.header_pid || filter.header_tid ||
         filter.event_id || filter.level || filter.opcode || filter.sequence ||
         filter.sample_tid || (!file_metric && filter.text) || filter.symbol ||
         filter.stack || filter.module || !filter.where.empty() ||
         !filter.search_fields.empty())) {
        return std::unexpected(
            "INVALID_FILTER: interval and I/O timeline metrics accept time, "
            "CPU "
            "and identity filters. File metrics also accept path text");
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
    if (from == to) {
        return {};
    }
    const auto first_bucket = from / width;
    const auto bucket_count = (to - 1) / width - first_bucket + 1;
    if (bucket_count > max_buckets) {
        return std::unexpected(
            "BUDGET_EXCEEDED: timeline exceeds 4096 buckets; narrow the window "
            "or increase bucket width");
    }
    result.matched_items = static_cast<std::size_t>(bucket_count);
    if (result.offset >= result.matched_items) {
        return {};
    }
    const auto page_size =
        std::min(spec.limit, result.matched_items - result.offset);
    std::vector<TimelineRow> rows;
    rows.reserve(page_size);
    auto begin = std::max(from, (first_bucket + result.offset) * width);
    for (std::size_t i = 0; i < page_size; ++i) {
        const auto next = begin + std::min(to - begin, width - begin % width);
        rows.push_back({.start = begin, .end = next});
        begin = next;
    }
    const auto page_from = rows.front().start;
    const auto page_to = rows.back().end;
    const auto page_bucket = page_from / width;
    const auto at = [&](std::uint64_t time) -> TimelineRow & {
        return rows[static_cast<std::size_t>(time / width - page_bucket)];
    };

    if (header_metric) {
        if (metric == TimelineMetric::cpu_samples || filter.sample_tid ||
            filter.stack || filter.module || filter.symbol) {
            header_timeline(
                capture.profile_event_indices(),
                [&](std::size_t index) -> const Event & {
                    return capture.events()[index];
                },
                capture, filter, rows, result, stop);
        } else {
            header_timeline(
                capture.events(),
                [](const Event &event) -> const Event & { return event; },
                capture, filter, rows, result, stop);
        }
    } else if (metric == TimelineMetric::scheduled_ns) {
        const auto &scheduler = capture.scheduler();
        const auto furthest = scheduler.longest_interval_ns();
        const auto earliest = page_from - std::min(page_from, furthest);
        const auto time = [](const ScheduledInterval &interval) {
            return interval.first.ns;
        };
        for (const auto &interval :
             point_window(scheduler.intervals(), earliest, page_to, time)) {
            if (stop.stop_requested()) {
                break;
            }
            if (interval.last.ns <= page_from ||
                !matches_operation(interval, filter, result)) {
                continue;
            }
            const auto last = std::min(page_to, interval.last.ns);
            for (auto first = std::max(page_from, interval.first.ns);
                 first < last;) {
                auto &row = at(first);
                const auto next = std::min(last, row.end);
                observe(row, next - first, interval.first.sequence,
                        interval.last.sequence);
                first = next;
            }
        }
    } else if (metric == TimelineMetric::ready_ns) {
        const auto time = [](const ReadyInterval &row) {
            return row.latency.last.ns;
        };
        for (const auto &row :
             point_window(capture.scheduler().ready_intervals(), page_from,
                          page_to, time)) {
            if (stop.stop_requested()) {
                break;
            }
            const auto &latency = row.latency;
            if (matches_operation(latency, filter, result)) {
                observe(at(time(row)), latency.last.ns - latency.first.ns,
                        latency.first.sequence, latency.last.sequence);
            }
        }
    } else if (file_metric) {
        const bool write = metric == TimelineMetric::file_write_bytes;
        const auto time = [](const FileOperation &row) {
            return row.started.ns;
        };
        for (const auto &row : point_window(capture.files().operations(),
                                            page_from, page_to, time)) {
            if (stop.stop_requested()) {
                break;
            }
            if (row.write != write || !matches_operation(row, filter, result)) {
                continue;
            }
            if (filter.text) {
                const auto path = capture.files().path(row.path);
                result.undecidable_events += path.empty();
                if (!contains_text(path, *filter.text)) {
                    continue;
                }
            }
            const auto bytes =
                row.has_transfer ? std::optional<std::uint64_t>{row.transferred}
                                 : std::nullopt;
            observe(at(time(row)), bytes, row.started.sequence,
                    row.completed.sequence ? row.completed.sequence
                                           : row.started.sequence);
        }
    } else {
        const auto kind = metric == TimelineMetric::disk_write_bytes
                              ? DiskOperationKind::write
                              : DiskOperationKind::read;
        const auto time = [](const DiskOperation &row) {
            return row.completed.ns;
        };
        for (const auto &row : point_window(capture.disk().operations(),
                                            page_from, page_to, time)) {
            if (stop.stop_requested()) {
                break;
            }
            if (row.kind == kind && matches_operation(row, filter, result)) {
                observe(at(time(row)), row.bytes, row.completed.sequence,
                        row.completed.sequence);
            }
        }
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: query cancelled");
    }
    result.items.insert(result.items.end(), rows.begin(), rows.end());
    return {};
}

} // namespace etl2md
