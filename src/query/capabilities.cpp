#include "capabilities.hpp"

#include "grouping.hpp"
#include "io_metrics.hpp"
#include "offcpu.hpp"

#include <algorithm>

namespace etl2md {

std::optional<SchedulerNoticeKind> scheduler_notice_kind(View view, const PerfMetric &metric) {
    constexpr std::uint32_t perf_type_tracepoint = 2;
    if (metric.type != perf_type_tracepoint) {
        return std::nullopt;
    }
    if (view == View::scheduler_wakeups) {
        if (metric.name == "sched:sched_wakeup") {
            return SchedulerNoticeKind::wakeup;
        }
        if (metric.name == "sched:sched_wakeup_new") {
            return SchedulerNoticeKind::wakeup_new;
        }
    }
    if (view == View::scheduler_migrations && metric.name == "sched:sched_migrate_task") {
        return SchedulerNoticeKind::migration;
    }
    return std::nullopt;
}

std::optional<std::uint64_t> scheduler_retained_through(const CaptureSnapshot &capture,
                                                       const QuerySpec &spec) {
    const auto view = spec.view == View::timeline && spec.metric ? timeline_source_view(*spec.metric) : spec.view;
    switch (view) {
    case View::scheduler_running: return capture.scheduler().retained_through(false);
    case View::scheduler_ready:
    case View::scheduler_blocked:
    case View::offcpu_hotspots:
    case View::offcpu_calltree: return capture.scheduler().retained_through(true);
    default: return std::nullopt;
    }
}

bool query_view_available(const CaptureSnapshot &capture, View view) {
    switch (view) {
    case View::providers: return capture.metadata().source != CaptureSource::perf;
    case View::perf_metrics: return !capture.metadata().perf_metrics.empty();
    case View::cpu_hotspots:
    case View::cpu_functions: return capture.profile_samples() != 0;
    case View::cpu_calltree: return capture.profile_samples() != 0 && capture.stacks().linked() != 0;
    case View::stack: return capture.stacks().paths() != 0;
    case View::scheduler_running: return !capture.scheduler().intervals().empty();
    case View::scheduler_ready: return capture.scheduler().has_ready_evidence();
    case View::scheduler_blocked: return !capture.scheduler().blocked_intervals().empty();
    case View::offcpu_hotspots:
    case View::offcpu_calltree: return offcpu_available(capture);
    case View::scheduler_wakeups:
    case View::scheduler_migrations:
        return std::ranges::any_of(capture.metadata().perf_metrics, [view](const auto &metric) {
            return scheduler_notice_kind(view, metric).has_value();
        });
    case View::usb_io: return !capture.usb().operations().empty();
    case View::disk_io: return !capture.disk().operations().empty();
    case View::file_io: return !capture.files().operations().empty();
    case View::timeline:
        return std::ranges::any_of(timeline_metrics, [&](auto metric) {
            return timeline_metric_available(capture, metric);
        });
    case View::findings:
        return std::ranges::any_of(finding_rules, [&](auto rule) {
            return finding_rule_available(capture, rule);
        });
    case View::overview:
    case View::processes:
    case View::threads:
    case View::modules:
    case View::events:
    case View::diagnose:
        return true;
    }
    return false;
}

bool query_sort_supported(const CaptureSnapshot &capture, View view,
                          QuerySort sort, bool grouped, bool grouped_time) {
    const bool io = view == View::usb_io || view == View::disk_io || view == View::file_io;
    const bool perf = capture.metadata().source == CaptureSource::perf;
    const bool disk_without_duration = view == View::disk_io && perf;
    switch (sort) {
    case QuerySort::native: return true;
    case QuerySort::time_asc:
        return view == View::timeline || (grouped ? grouped_time : io ||
            view == View::events || view == View::scheduler_wakeups || view == View::scheduler_migrations);
    case QuerySort::time_desc:
        return view == View::timeline || (grouped ? grouped_time : view == View::events);
    case QuerySort::duration_desc:
        return view == View::scheduler_ready || view == View::scheduler_blocked || view == View::offcpu_hotspots ||
            (io && (!grouped || !disk_without_duration));
    case QuerySort::bytes_desc: return io;
    case QuerySort::period_desc:
        if (perf && view == View::cpu_hotspots) {
            return true;
        }
        [[fallthrough]];
    case QuerySort::self_period_desc:
        return perf && !grouped &&
            (view == View::cpu_calltree || (view == View::cpu_functions && sort == QuerySort::period_desc)) &&
            std::ranges::any_of(capture.metadata().perf_metrics,
                                [](const auto &metric) { return metric.samples && metric.has_period(); });
    case QuerySort::inclusive_desc:
    case QuerySort::self_desc:
        return !grouped && (view == View::cpu_calltree || view == View::offcpu_calltree);
    case QuerySort::count_asc:
    case QuerySort::count_desc: return grouped;
    case QuerySort::p99_asc:
    case QuerySort::p99_desc: return grouped && io && !disk_without_duration;
    }
    return false;
}

namespace {

void identity_filters(ViewCapabilities &result, bool thread = true) {
    result.filters.push_back("process");
    result.filters.push_back("pid");
    if (thread) {
        result.filters.push_back("thread");
        result.filters.push_back("tid");
    }
}

std::optional<bool> measured_failure(const UsbOperation &row) {
    return usb_failed(row);
}

std::optional<bool> measured_failure(const FileOperation &row) {
    return row.completed.ns != unknown_time && row.status_known
               ? std::optional(row.failed) : std::nullopt;
}

std::optional<bool> measured_failure(const DiskOperation &row) {
    return row.has_completion_status() ? std::optional(row.completion_error != 0)
                                       : std::nullopt;
}

template <typename Row>
void io_capabilities(ViewCapabilities &result, std::span<const Row> operations) {
    std::uint64_t durations = 0, bytes = 0, status = 0, failures = 0;
    for (const auto &row : operations) {
        durations += io_duration(row.started, row.completed).has_value();
        bytes += io_bytes(row).has_value();
        const auto failure = measured_failure(row);
        status += failure.has_value();
        failures += failure.value_or(false);
    }
    result.metrics = {"operations"};
    if (durations) {
        result.metrics.push_back("duration_ns");
    }
    if (bytes) {
        result.metrics.push_back("transferred_bytes");
    }
    if (status) {
        result.metrics.push_back("failures");
    }
    result.coverage = {{"operations", operations.size()}, {"known_durations", durations},
                       {"known_bytes", bytes}, {"known_status", status}, {"failures", failures}};
}

} // namespace

std::vector<std::string_view> io_filter_fields(View source, CaptureSource backend, bool timeline) {
    std::vector<std::string_view> filters;
    filters.reserve(11);
    filters.insert(filters.end(), {"from_ns", "to_ns", "cpu"});
    const bool perf = backend == CaptureSource::perf;
    switch (source) {
    case View::usb_io:
        filters.insert(filters.end(), {"usb_device", "usb_pipe", "usb_provider", "usb_transfer", "usb_status"});
        break;
    case View::disk_io:
        filters.insert(filters.end(), {"disk_device", "disk_status"});
        if (!timeline) {
            filters.push_back("disk_operation");
        }
        if (!perf) {
            filters.insert(filters.end(), {"process", "pid", "thread", "tid"});
        }
        break;
    case View::file_io:
        filters.push_back("file_status");
        if (!timeline) {
            filters.push_back("operation");
        }
        filters.insert(filters.end(), {"process", "pid", "thread", "tid"});
        if (perf) {
            filters.insert(filters.end(), {"fd", "perf_event"});
        } else {
            filters.insert(filters.end(), {"path", "path_exact", "text"});
        }
        break;
    default:
        return {};
    }
    return filters;
}

ViewCapabilities query_view_capabilities(const CaptureSnapshot &capture, View view) {
    ViewCapabilities result{};
    result.available = query_view_available(capture, view);
    const bool perf = capture.metadata().source == CaptureSource::perf;
    result.filters = {"from_ns", "to_ns"};
    for (const auto sort : legacy_query_sorts) {
        if (query_sort_supported(capture, view, sort, false, false) &&
            !(view == View::disk_io && perf && sort == QuerySort::duration_desc)) {
            result.sorts.push_back(query_sort_name(sort));
        }
    }
    switch (view) {
    case View::perf_metrics:
        result.filters = {"text"};
        break;
    case View::events:
        result.time_anchor = "event_header";
        result.filters.insert(result.filters.end(), {"cpu", "event_id", "header_pid",
            "header_tid", "sample_tid", "stack", "module", "text", "fields", "where"});
        identity_filters(result);
        if (perf) {
            result.filters.push_back("perf_event");
        } else {
            result.filters.insert(result.filters.end(), {"provider", "opcode", "level"});
        }
        if (capture.symbols()) {
            result.filters.push_back("symbol");
        }
        result.metrics = {"records"};
        result.coverage = {{"retained_headers", capture.events().size()},
                           {"unknown_timestamps", capture.unknown_timestamps()}};
        break;
    case View::cpu_hotspots:
    case View::cpu_functions:
    case View::cpu_calltree:
        result.time_anchor = "sample";
        result.filters.insert(result.filters.end(), {"cpu", "sample_tid", "module", "stack"});
        identity_filters(result);
        if (perf) {
            result.filters.push_back("perf_event");
        }
        if (capture.symbols()) {
            result.filters.push_back("symbol");
            result.filters.push_back("function_rva");
        }
        result.metrics = {"samples"};
        if (std::ranges::any_of(capture.metadata().perf_metrics,
                [](const auto &metric) { return metric.samples != 0 && metric.has_period(); })) {
            result.metrics.push_back("sampled_period");
        }
        result.coverage = {{"decoded_samples", capture.profile_samples()},
                           {"sample_candidates", capture.profile_candidates()},
                           {"linked_stacks", capture.stacks().linked()}};
        break;
    case View::usb_io:
        result.time_anchor = "completion";
        result.filters = io_filter_fields(view, capture.metadata().source, false);
        io_capabilities(result, capture.usb().operations());
        result.coverage.emplace_back("unmatched_dispatches", capture.usb().unmatched_starts());
        result.coverage.emplace_back("undecoded", capture.usb().undecoded());
        result.coverage.emplace_back("omitted", capture.usb().omitted());
        break;
    case View::file_io:
        result.time_anchor = perf ? "syscall_entry" : "request";
        result.filters = io_filter_fields(view, capture.metadata().source, false);
        io_capabilities(result, capture.files().operations());
        if (perf) {
            const auto known = std::ranges::count_if(capture.files().operations(),
                [](const auto &row) { return row.descriptor.has_value(); });
            result.coverage.emplace_back("known_descriptors", static_cast<std::size_t>(known));
        }
        result.coverage.emplace_back("undecoded", capture.files().undecoded());
        result.coverage.emplace_back("omitted", capture.files().omitted());
        break;
    case View::disk_io:
        result.time_anchor = "completion";
        result.filters = io_filter_fields(view, capture.metadata().source, false);
        io_capabilities(result, capture.disk().operations());
        result.coverage.emplace_back("undecoded", capture.disk().undecoded());
        result.coverage.emplace_back("omitted", capture.disk().omitted());
        break;
    case View::scheduler_blocked:
        result.time_anchor = "wakeup";
        result.filters.push_back("cpu");
        identity_filters(result);
        result.metrics = {"duration_ns"};
        result.coverage = {{"completed_pairs", capture.scheduler().blocked_intervals().size()},
                           {"wakeups_seen", capture.scheduler().ready_records()},
                           {"wakeups_retained", capture.scheduler().ready_retained()},
                           {"switches_seen", capture.scheduler().records()},
                           {"switches_retained", capture.scheduler().retained()}};
        if (perf) {
            result.coverage.emplace_back("captured_switch_out_callchains", capture.switch_out_callchains());
        }
        break;
    case View::scheduler_wakeups:
    case View::scheduler_migrations:
        result.time_anchor = "tracepoint";
        result.filters.insert(result.filters.end(), {"cpu", "header_pid", "header_tid", "where"});
        identity_filters(result);
        result.metrics = {"records"};
        result.coverage = {{"reported_losses", capture.metadata().source_lost_samples}};
        break;
    case View::scheduler_running:
    case View::scheduler_ready:
        result.time_anchor = view == View::scheduler_running ? "interval_overlap" : "switch_in";
        result.filters.push_back("cpu");
        identity_filters(result);
        result.metrics = {"duration_ns"};
        if (view == View::scheduler_running) {
            result.coverage = {{"intervals", capture.scheduler().intervals().size()}};
        } else {
            result.coverage = {{"completed_pairs", capture.scheduler().ready_intervals().size()},
                               {"censored", capture.scheduler().ready_censored()}};
        }
        break;
    case View::offcpu_hotspots:
    case View::offcpu_calltree:
        result.time_anchor = "switch_in";
        result.filters.push_back("cpu");
        identity_filters(result);
        result.metrics = {"intervals", "offcpu_ns", "blocked_ns", "ready_ns"};
        result.coverage = {{"completed_ready_intervals", capture.scheduler().ready_intervals().size()},
                           {"captured_switch_out_callchains", capture.switch_out_callchains()}};
        break;
    case View::processes:
    case View::threads:
    case View::modules:
        result.time_anchor = "lifetime_overlap";
        identity_filters(result, view == View::threads);
        if (view == View::modules) {
            result.filters.push_back("module");
        }
        break;
    case View::stack:
        result.filters = {"stack"};
        result.coverage = {{"paths", capture.stacks().paths()}, {"linked", capture.stacks().linked()}};
        break;
    case View::diagnose:
        result.time_anchor = "selected_window";
        identity_filters(result);
        if (perf) {
            result.filters.push_back("perf_event");
        } else {
            result.filters.insert(result.filters.end(), {"path", "path_exact"});
        }
        break;
    case View::timeline:
    case View::findings:
        result.time_anchor = view == View::timeline ? "metric_dependent" : "rule_dependent";
        break;
    case View::overview:
    case View::providers:
        result.time_anchor = "event_header";
        break;
    }
    return result;
}

} // namespace etl2md
