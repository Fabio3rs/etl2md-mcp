#include "timeline.hpp"

#include "findings.hpp"
#include "offcpu.hpp"

#include <algorithm>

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
    case TimelineMetric::disk_flush_ns: {
        const auto operation = timeline_disk_latency(metric);
        return operation && capture.disk().has_duration(*operation);
    }
    case TimelineMetric::file_read_bytes:
    case TimelineMetric::file_write_bytes:
        return !capture.files().operations().empty();
    case TimelineMetric::file_read_ns:
    case TimelineMetric::file_write_ns:
    case TimelineMetric::file_sync_ns: {
        const auto operation = timeline_file_latency(metric);
        return operation && capture.files().has_duration(*operation);
    }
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

} // namespace etl2md
