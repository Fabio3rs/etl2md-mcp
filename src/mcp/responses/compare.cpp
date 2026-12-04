#include "compare.hpp"
#include "common.hpp"
#include "coverage.hpp"

#include "../../core/process_memory.hpp"
#include "../../query/capabilities.hpp"
#include "../../query/grouping.hpp"
#include "../../query/timeline.hpp"

#include <algorithm>

namespace etl2md::mcp {

namespace {

Json comparison_side(const CaptureSnapshot &capture, std::string_view handle,
                     std::uint64_t from, std::uint64_t to, std::uint64_t end,
                     const std::optional<std::uint64_t> &work) {
    const auto &metadata = capture.metadata();
    const bool perf = metadata.source == CaptureSource::perf;
    Json side = {{"capture", handle},
                 {"revision", capture.revision()},
                 {"source", perf ? "perf" : "etl"},
                 {"from_ns", std::to_string(from)},
                 {"to_ns", std::to_string(to)},
                 {"duration_ns", std::to_string(to - from)},
                 {"capture_extent_ns", std::to_string(end)},
                 {"unknown_timestamps", std::to_string(capture.unknown_timestamps())}};
    if (perf) {
        side["reported_losses"] = std::to_string(metadata.source_lost_samples);
    } else {
        side["lost_events"] = std::to_string(metadata.events_lost);
        side["lost_buffers"] = std::to_string(metadata.buffers_lost);
    }
    if (work) {
        side["work"] = std::to_string(*work);
    }
    return side;
}

std::vector<std::string> comparison_evidence(const CompareValue &value) {
    std::vector<std::string> evidence;
    if (value.submission) {
        evidence.push_back("E" + std::to_string(value.submission));
    }
    if (value.first) {
        evidence.push_back("E" + std::to_string(value.first));
    }
    if (value.last && value.last != value.first) {
        evidence.push_back("E" + std::to_string(value.last));
    }
    if (value.stack) {
        evidence.push_back("S" + std::to_string(value.stack));
    }
    return evidence;
}

Json comparison_value(const CompareValue &value, bool histogram) {
    Json result = {{"value", value.number ? Json(std::to_string(*value.number)) : Json(nullptr)},
                   {"observed", std::to_string(value.measured)},
                   {"records", std::to_string(value.observations)},
                   {"evidence", comparison_evidence(value)}};
    if (histogram) {
        result["histogram_counts"] = value.histogram_counts.empty() ? Json(nullptr)
                                                                    : decimal_strings(value.histogram_counts);
    }
    if (value.unresolved || value.undecidable) {
        result["unresolved"] = std::to_string(value.unresolved);
        result["undecidable"] = std::to_string(value.undecidable);
    }
    if (value.status_undecidable) {
        result["status_undecidable"] = std::to_string(value.status_undecidable);
    }
    if (!value.build.empty()) {
        result["build"] = value.build;
    }
    if (value.scheduler_retained_through) {
        result["scheduler_retained_through_ns"] = std::to_string(*value.scheduler_retained_through);
    }
    if (const auto &counter = value.counter) {
        result["counter_coverage"] = counter_coverage(counter->coverage);
        result["counter_elapsed_series_ns"] = std::to_string(counter->elapsed_series_ns);
        result["counter_running_series_ns"] = std::to_string(counter->running_series_ns);
    }
    if (const auto &futex = value.futex) {
        result["futex_coverage"] = futex_coverage(*futex, value.measured);
    }
    return result;
}

Json comparison_row(const CompareRow &row, const CompareSpec &spec, const ComparePlan &plan) {
    const auto numbers = compare_numbers(row, spec, plan);
    const auto decimal = [](std::optional<double> value) {
        return value ? Json(*value) : Json(nullptr);
    };
    const auto normalized = [&](const CompareNormalized &values) {
        return Json{{"baseline", decimal(values.baseline)},
                    {"candidate", decimal(values.candidate)},
                    {"delta", decimal(values.delta)}};
    };
    Json result = {{"label", row.name}, {"unit", compare_unit(row, plan)}, {"status", numbers.status},
                   {"baseline", comparison_value(row.baseline, !spec.histogram_bounds.empty())},
                   {"candidate", comparison_value(row.candidate, !spec.histogram_bounds.empty())},
                   {"delta", numbers.delta
                       ? Json((numbers.delta->negative ? "-" : "") + std::to_string(numbers.delta->magnitude))
                       : Json(nullptr)},
                   {"delta_percent", decimal(numbers.delta_percent)},
                   {"ratio", decimal(numbers.ratio)}};
    if (row.metric) {
        result["metric"] = timeline_metric_name(*row.metric);
    }
    if (numbers.per_second) {
        result["per_second"] = normalized(*numbers.per_second);
    }
    if (numbers.per_work) {
        auto work = normalized(*numbers.per_work);
        work["delta_percent"] = decimal(numbers.per_work->delta_percent);
        result["per_work"] = std::move(work);
    }
    if (numbers.per_counter_running_second) {
        auto rate = normalized(*numbers.per_counter_running_second);
        rate["delta_percent"] = decimal(numbers.per_counter_running_second->delta_percent);
        result["per_counter_running_second"] = std::move(rate);
    }
    if (numbers.period_share) {
        const auto &share = *numbers.period_share;
        result["period_share"] = {{"baseline_percent", decimal(share.baseline)},
                                  {"candidate_percent", decimal(share.candidate)},
                                  {"delta_percentage_points", decimal(share.delta)}};
    }
    if (numbers.gpu_active_share) {
        const auto &share = *numbers.gpu_active_share;
        result["gpu_active_share"] = {{"baseline_percent", decimal(share.baseline)},
                                      {"candidate_percent", decimal(share.candidate)},
                                      {"delta_percentage_points", decimal(share.delta)}};
    }
    return result;
}

} // namespace

Result<void> populate_compare_response(const CaptureSnapshot &left, const CaptureSnapshot &right,
                                       const std::string &path, const Json &args, const CompareSpec &spec,
                                       const ComparePlan &plan, const MarkdownPage &page,
                                       std::stop_token stop, Json &structured) {
    const auto &baseline = args.at("baseline").get_ref<const std::string &>();
    const auto &candidate = args.at("candidate").get_ref<const std::string &>();
    structured = {{"artifact", path},
                  {"view", view_name(spec.view)},
                  {"window", spec.window == CompareWindow::common ? "common" : "independent"},
                  {"matched_count", plan.rows.size()},
                  {"returned_count", page.returned},
                  {"has_more", !page.next_cursor.empty()},
                  {"baseline", comparison_side(left, baseline, plan.baseline_from, plan.baseline_to,
                                               plan.baseline_end, spec.baseline_work)},
                  {"candidate", comparison_side(right, candidate, plan.candidate_from, plan.candidate_to,
                                                plan.candidate_end, spec.candidate_work)}};
    if (!page.next_cursor.empty()) {
        structured["next_cursor"] = page.next_cursor;
    }
    if (spec.sort) {
        structured["sort"] = compare_sort_name(*spec.sort);
    }
    if (!spec.workload.empty()) {
        structured["workload"] = spec.workload;
    }
    if (!plan.perf_event.empty()) {
        structured["perf_event"] = plan.perf_event;
        structured["baseline"]["perf_recording"] = perf_recording(plan.baseline_recording);
        structured["candidate"]["perf_recording"] = perf_recording(plan.candidate_recording);
        structured["perf_configuration_verified"] =
            plan.baseline_recording && plan.candidate_recording;
    }
    if (!plan.period_unit.empty()) {
        structured["weight"] = "period";
        structured["period_unit"] = plan.period_unit;
    }
    const auto add_scope = [&](std::string_view name, const std::optional<std::uint32_t> &process,
                               const std::optional<std::uint32_t> &thread,
                               const CompareCoverage &coverage) {
        auto &side = structured[name];
        if (process) {
            side["process"] = "P" + std::to_string(*process);
        }
        if (thread) {
            side["thread"] = "T" + std::to_string(*thread);
        }
        if (spec.view == View::cpu_hotspots) {
            side["samples"] = {{"selected", std::to_string(coverage.samples)},
                               {"mapped", std::to_string(coverage.mapped)},
                               {"ambiguous", std::to_string(coverage.ambiguous)},
                               {"unresolved", std::to_string(coverage.unresolved)},
                               {"undecidable", std::to_string(coverage.undecidable)}};
        }
        if (!plan.period_unit.empty()) {
            side["total_period"] = std::to_string(coverage.total_period);
        }
    };
    add_scope("baseline", spec.baseline_process, spec.baseline_thread, plan.baseline);
    add_scope("candidate", spec.candidate_process, spec.candidate_thread, plan.candidate);
    if (spec.baseline_tid && spec.candidate_tid) {
        structured["baseline"]["tid"] = *spec.baseline_tid;
        structured["candidate"]["tid"] = *spec.candidate_tid;
    }
    if (spec.baseline_pid && spec.candidate_pid) {
        structured["baseline"]["pid"] = *spec.baseline_pid;
        structured["candidate"]["pid"] = *spec.candidate_pid;
    }
    if (spec.baseline_mm_id && spec.candidate_mm_id) {
        structured["baseline"]["mm_id"] = *spec.baseline_mm_id;
        structured["candidate"]["mm_id"] = *spec.candidate_mm_id;
    }
    if (spec.baseline_mm_id || !plan.stat_unit.empty()) {
        structured["baseline"]["perf_event"] =
            plan.baseline_metric_event ? Json(*plan.baseline_metric_event) : Json(nullptr);
        structured["candidate"]["perf_event"] =
            plan.candidate_metric_event ? Json(*plan.candidate_metric_event) : Json(nullptr);
    }
    if (!plan.stat_unit.empty()) {
        structured["baseline"]["counter_series"] = std::to_string(plan.baseline_counter_series);
        structured["candidate"]["counter_series"] = std::to_string(plan.candidate_counter_series);
        if (spec.filter.cpu) {
            structured["baseline"]["cpu"] = *spec.filter.cpu;
            structured["candidate"]["cpu"] = *spec.filter.cpu;
        }
    }
    if (spec.percentile) {
        structured["percentile"] = group_sort_field_name(*spec.percentile);
    }
    if (!spec.histogram_bounds.empty()) {
        structured["histogram_bounds"] = decimal_strings(spec.histogram_bounds);
    }
    if (spec.metric == TimelineMetric::blocked_ns) {
        structured["baseline"]["blocked_coverage"] = blocked_capture_coverage(left);
        structured["candidate"]["blocked_coverage"] = blocked_capture_coverage(right);
    }
    if (spec.baseline_header_pid && spec.candidate_header_pid) {
        structured["baseline"]["header_pid"] = *spec.baseline_header_pid;
        structured["candidate"]["header_pid"] = *spec.candidate_header_pid;
    }
    if (spec.baseline_path_exact) {
        structured["baseline"]["path_exact"] = *spec.baseline_path_exact;
    }
    if (spec.candidate_path_exact) {
        structured["candidate"]["path_exact"] = *spec.candidate_path_exact;
    }
    if (spec.baseline_fd) {
        structured["baseline"]["fd"] = *spec.baseline_fd;
    }
    if (spec.candidate_fd) {
        structured["candidate"]["fd"] = *spec.candidate_fd;
    }
    if (spec.baseline_disk_device && spec.candidate_disk_device) {
        structured["baseline"]["disk_device"] = *spec.baseline_disk_device;
        structured["candidate"]["disk_device"] = *spec.candidate_disk_device;
    }
    if (spec.baseline_swap_chain && spec.candidate_swap_chain) {
        structured["baseline"]["swap_chain"] = std::to_string(*spec.baseline_swap_chain);
        structured["candidate"]["swap_chain"] = std::to_string(*spec.candidate_swap_chain);
        structured["baseline"]["dxgi_present_coverage"] = present_capture_coverage(left);
        structured["candidate"]["dxgi_present_coverage"] = present_capture_coverage(right);
    }
    if (spec.baseline_gpu_context && spec.candidate_gpu_context) {
        structured["baseline"]["gpu_context"] = std::to_string(*spec.baseline_gpu_context);
        structured["candidate"]["gpu_context"] = std::to_string(*spec.candidate_gpu_context);
        structured["baseline"]["dxgkrnl_render_coverage"] = gpu_render_coverage(left.gpu_render().coverage());
        structured["candidate"]["dxgkrnl_render_coverage"] = gpu_render_coverage(right.gpu_render().coverage());
    }
    if (spec.metric && timeline_is_usb(*spec.metric)) {
        if (spec.baseline_usb_device && spec.candidate_usb_device) {
            structured["baseline"]["usb_device"] = std::to_string(*spec.baseline_usb_device);
            structured["candidate"]["usb_device"] = std::to_string(*spec.candidate_usb_device);
        }
        if (spec.baseline_usb_pipe && spec.candidate_usb_pipe) {
            structured["baseline"]["usb_pipe"] = std::to_string(*spec.baseline_usb_pipe);
            structured["candidate"]["usb_pipe"] = std::to_string(*spec.candidate_usb_pipe);
        }
        const auto coverage = [](const UsbIndex &usb) {
            return Json{{"undecoded", std::to_string(usb.undecoded())},
                        {"omitted", std::to_string(usb.omitted())},
                        {"unmatched_dispatches", std::to_string(usb.unmatched_starts())}};
        };
        structured["baseline"]["usb_coverage"] = coverage(left.usb());
        structured["candidate"]["usb_coverage"] = coverage(right.usb());
    }
    const auto rows = std::span(plan.rows).subspan(plan.offset, page.returned);
    if (args.value("include_rows", false)) {
        auto values = Json::array();
        for (const auto &row : rows) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: comparison cancelled");
            }
            values.push_back(comparison_row(row, spec, plan));
        }
        structured["rows"] = std::move(values);
    }
    auto followups = Json::array();
    const auto add_followup = [&](Json action) {
        if (std::ranges::find(followups, action) == followups.end()) {
            followups.push_back(std::move(action));
        }
    };
    const bool disk_detail = spec.baseline_disk_device.has_value();
    const auto add_evidence = [&](std::string_view handle, const CaptureSnapshot &snapshot, const auto &side,
                                  std::optional<std::uint32_t> measured_pid) {
        for (const auto &row : rows) {
            const auto &value = row.*side;
            const auto ids = comparison_evidence(value);
            if (!ids.empty()) {
                for (const auto &id : ids) {
                    Json action = {{"tool", "inspect"},
                                   {"arguments", {{"capture", handle}, {"id", id}}}};
                    if (measured_pid) {
                        action["arguments"]["fields"] = {
                            process_memory_property(*measured_pid, timeline_process_memory_field(*spec.metric))};
                    } else if (spec.baseline_mm_id) {
                        action["arguments"]["fields"] = {"size", "member", "mm_id", "curr"};
                    } else if (spec.baseline_swap_chain) {
                        action["arguments"]["fields"] = {"pIDXGISwapChain", "Flags"};
                    } else if (spec.baseline_gpu_context) {
                        action["arguments"]["fields"] = dxgkrnl_render_fields;
                    } else if (!plan.stat_unit.empty()) {
                        action["arguments"]["fields"] = {"perf.stat.delta", "perf.stat.interval_ns",
                            "perf.stat.delta_enabled_ns", "perf.stat.delta_running_ns",
                            "perf.stat.previous_event", "perf.stat.id", "perf.stat.cpu", "perf.stat.thread_index"};
                    }
                    add_followup(std::move(action));
                    if (!spec.percentile && !disk_detail && !spec.baseline_gpu_context && plan.stat_unit.empty()) {
                        break;
                    }
                }
                if (const auto &wait = value.ranked_futex_wait; wait && wait->scheduler_tid &&
                    wait->return_ns < unknown_time - 1) {
                    const auto intervals = snapshot.scheduler().blocked_intervals();
                    const auto wakeup = [](const ScheduledInterval &interval) { return interval.last.ns; };
                    const auto first = std::ranges::lower_bound(intervals, wait->entry_ns, {}, wakeup);
                    const auto last = std::ranges::upper_bound(first, intervals.end(), wait->return_ns, {}, wakeup);
                    if (std::ranges::any_of(std::ranges::subrange(first, last), [&](const auto &interval) {
                            return interval.tid == wait->scheduler_tid;
                        })) {
                        Json filter = {{"tid", wait->scheduler_tid}, {"from_ns", std::to_string(wait->entry_ns)},
                                       {"to_ns", std::to_string(wait->return_ns + 1)}};
                        Json arguments = {{"capture", handle}, {"view", "scheduler.blocked"}, {"limit", 3},
                            {"filter", std::move(filter)}, {"sort", "duration_desc"}, {"max_bytes", spec.max_bytes}};
                        if (spec.max_tokens) {
                            arguments["max_tokens"] = *spec.max_tokens;
                        }
                        add_followup({{"tool", "query"}, {"arguments", std::move(arguments)},
                                      {"description", "Show scheduler waits during this ranked futex call."}});
                    }
                }
                break;
            }
        }
    };
    add_evidence(baseline, left, &CompareRow::baseline, spec.baseline_pid);
    add_evidence(candidate, right, &CompareRow::candidate, spec.candidate_pid);
    if (!rows.empty() && spec.metric && timeline_is_usb(*spec.metric) && spec.percentile) {
        const auto shared = args.value("filter", Json::object());
        const auto add_usb_detail = [&](std::string_view name, const CompareValue &value) {
            if (!value.number) {
                return;
            }
            const auto &side = structured.at(name);
            auto filter = shared;
            for (const auto field : {"from_ns", "to_ns", "usb_device", "usb_pipe"}) {
                if (const auto selected = side.find(field); selected != side.end()) {
                    filter[field] = *selected;
                }
            }
            const bool tail = *spec.metric == TimelineMetric::usb_transfer_ns && *value.number != 0;
            Json detail = {{"capture", side.at("capture")}, {"view", tail ? "findings" : "timeline"},
                {"filter", std::move(filter)}, {"limit", tail ? 5 : 1}, {"max_bytes", spec.max_bytes}};
            if (spec.max_tokens) {
                detail["max_tokens"] = *spec.max_tokens;
            }
            if (tail) {
                detail["options"] = {{"rule", "usb.transfer.latency.v1"}, {"threshold", std::to_string(*value.number)}};
            } else {
                const auto percentile = group_sort_field_name(*spec.percentile);
                detail["options"] = {{"metric", timeline_metric_name(*spec.metric)},
                    {"bucket_alignment", "selection"}, {"bucket_ns", side.at("duration_ns")}};
                if (!spec.histogram_bounds.empty()) {
                    detail["options"]["histogram_bounds"] = structured.at("histogram_bounds");
                }
                detail["metrics"] = {"count", "observed", percentile};
                detail["sort"] = Json::array({{{"field", percentile}, {"order", "desc"}}});
                detail["include_rows"] = true;
            }
            add_followup({{"tool", "query"}, {"arguments", std::move(detail)},
                {"description", tail ? "List USB transfers at or above this side's percentile."
                                     : "Show the USB percentile and its evidence in this window."}});
        };
        add_usb_detail("baseline", rows.front().baseline);
        add_usb_detail("candidate", rows.front().candidate);
    }
    if (!rows.empty() && (disk_detail || spec.baseline_path_exact || spec.baseline_fd)) {
        const auto view = disk_detail ? View::disk_io : View::file_io;
        const auto metric = *spec.metric;
        const auto disk_latency = timeline_disk_latency(metric);
        for (const auto name : {"baseline", "candidate"}) {
            const auto &side = structured.at(name);
            auto filter = args.value("filter", Json::object());
            if (disk_detail) {
                filter["disk_operation"] = disk_operation_name(disk_latency.value_or(
                    metric == TimelineMetric::disk_read_bytes ? DiskOperationKind::read : DiskOperationKind::write));
            } else {
                filter["operation"] = file_operation_name(timeline_file_latency(metric).value_or(
                    metric == TimelineMetric::file_read_bytes ? FileOperationKind::read : FileOperationKind::write));
            }
            for (const auto field : {"from_ns", "to_ns", "path_exact", "fd", "disk_device", "process", "thread"}) {
                if (const auto value = side.find(field); value != side.end()) {
                    filter[field] = *value;
                }
            }
            const bool by_bytes = disk_detail ? !disk_latency : !spec.histogram_bounds.empty() && !spec.percentile;
            if (disk_detail) {
                const auto &snapshot = std::string_view(name) == "baseline" ? left : right;
                if (!query_view_available(snapshot, view)) {
                    continue;
                }
            }
            Json arguments = {{"capture", side.at("capture")}, {"view", view_name(view)},
                {"filter", std::move(filter)}, {"sort", by_bytes ? "bytes_desc" : "duration_desc"},
                {"limit", 5}, {"max_bytes", spec.max_bytes}};
            if (spec.max_tokens) {
                arguments["max_tokens"] = *spec.max_tokens;
            }
            add_followup({{"tool", "query"}, {"arguments", std::move(arguments)},
                          {"description", disk_detail ? "Show disk completions in this comparison scope."
                                                      : "Show file requests in this comparison scope."}});
        }
    }
    structured["followups"] = std::move(followups);
    return {};
}

} // namespace etl2md::mcp
