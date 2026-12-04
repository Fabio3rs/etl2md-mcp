#include "query.hpp"
#include "common.hpp"
#include "coverage.hpp"
#include "followups.hpp"

#include "../../query/capabilities.hpp"
#include "../../query/grouping.hpp"
#include "../../query/projection.hpp"
#include "../../query/timeline.hpp"

#include <algorithm>

namespace etl2md::mcp {

namespace {

Json projected_row(const QueryItem &item, const QuerySpec &spec, const QueryResult &result) {
    Json row = {{"metrics", Json::object()}};
    auto overflow = Json::array();
    const auto *group = std::get_if<GroupRow>(&item);
    const auto *bucket = std::get_if<TimelineRow>(&item);
    const auto set_metric = [&](QueryMeasure measure) {
        const auto value = group ? projected_value(measure, *group, spec, result)
                                 : projected_value(measure, *bucket, spec);
        auto &cell = row["metrics"][query_measure_name(measure)];
        if (const auto *integer = std::get_if<std::uint64_t>(&value)) {
            cell = std::to_string(*integer);
        } else if (const auto *decimal = std::get_if<double>(&value)) {
            cell = *decimal;
        } else if (std::get<MetricAbsent>(value) == MetricAbsent::overflow) {
            overflow.push_back(query_measure_name(measure));
        }
    };
    for (const auto measure : spec.metrics) {
        set_metric(measure);
    }
    for (const auto component : projection_components(spec)) {
        if (component) {
            set_metric(*component);
        }
    }
    if (!overflow.empty()) {
        row["overflow"] = std::move(overflow);
    }
    std::uint64_t evidence{};
    if (group) {
        row["group"] = group->label;
        if (group->function) {
            row["function"] = {{"module", "M" + std::to_string(group->function->module)},
                               {"function_rva", group->function->rva},
                               {"samples_with_source_lines", std::to_string(group->samples_with_source_lines)}};
        }
        if (group->source_line) {
            const auto &site = *group->source_line;
            row["source"] = {{"module", "M" + std::to_string(site.module)}, {"file", site.file}, {"line", site.line}};
        }
        evidence = group->rank_evidence ? group->rank_evidence : group->representative;
    } else {
        if (!spec.group_by.empty()) {
            row["group"] = bucket->group;
        }
        row["from_ns"] = std::to_string(bucket->start);
        row["to_ns"] = std::to_string(bucket->end);
        if (bucket->outside_scheduler_retention) {
            row["outside_scheduler_retention"] = true;
        }
        if (!bucket->histogram_counts.empty()) {
            row["histogram_counts"] = bucket->outside_scheduler_retention ? Json(nullptr)
                                                                         : decimal_strings(bucket->histogram_counts);
        }
        if (spec.metric && (timeline_file_latency(*spec.metric) || timeline_disk_latency(*spec.metric)) &&
            bucket->rank_request != 0) {
            row["request_evidence"] = "E" + std::to_string(bucket->rank_request);
        }
        if (spec.metric == TimelineMetric::usb_transfer_ns && bucket->rank_request != 0) {
            row["dispatch_evidence"] = "E" + std::to_string(bucket->rank_request);
        }
        if (spec.metric && timeline_is_usb_cadence(*spec.metric) && bucket->rank_request != 0) {
            row["previous_completion_evidence"] = "E" + std::to_string(bucket->rank_request);
        }
        if (spec.metric == TimelineMetric::ready_ns && bucket->rank_request != 0) {
            row["ready_evidence"] = "E" + std::to_string(bucket->rank_request);
        }
        if (spec.metric == TimelineMetric::scheduler_busy_ns) {
            if (bucket->group_tid) {
                row["tid"] = *bucket->group_tid;
            }
            if (bucket->rank_request) {
                row["switch_in_evidence"] = "E" + std::to_string(bucket->rank_request);
            }
        }
        if (spec.metric == TimelineMetric::futex_wait_ns && bucket->rank_request != 0) {
            row["entry_evidence"] = "E" + std::to_string(bucket->rank_request);
        }
        if (spec.metric == TimelineMetric::dxgi_present_interval_ns && bucket->rank_request != 0) {
            row["previous_present_evidence"] = "E" + std::to_string(bucket->rank_request);
        }
        if (spec.metric == TimelineMetric::dxgkrnl_render_dma_ns) {
            if (bucket->rank_request) {
                row["dma_start_evidence"] = "E" + std::to_string(bucket->rank_request);
            }
            if (bucket->rank_submission) {
                row["queue_submission_evidence"] = "E" + std::to_string(bucket->rank_submission);
            }
        }
        if (spec.metric == TimelineMetric::dxgkrnl_render_active_ns && bucket->first_evidence) {
            row["first_dma_start_evidence"] = "E" + std::to_string(bucket->first_evidence);
            row["last_dma_completion_evidence"] = "E" + std::to_string(bucket->last_evidence);
        }
        if (spec.metric == TimelineMetric::perf_stat_delta && bucket->rank_request) {
            row["previous_reading_evidence"] = "E" + std::to_string(bucket->rank_request);
        }
        evidence = spec.metric == TimelineMetric::perf_stat_delta || bucket->rank_evidence
                       ? bucket->rank_evidence : bucket->first_evidence;
    }
    row["evidence"] = evidence ? Json("E" + std::to_string(evidence)) : Json(nullptr);
    return row;
}

} // namespace

Result<void> populate_query_response(const CaptureSnapshot &snapshot, const fs::path &source,
                                     const std::string &handle, const std::string &path, const Json &args,
                                     const QuerySpec &spec, const QueryResult &plan, const MarkdownPage &page,
                                     std::stop_token stop, Json &structured) {
    structured = {
        {"artifact", path},
        {"revision", snapshot.revision()},
        {"matched_count", plan.matched_items},
        {"returned_count", page.returned},
        {"has_more", !page.next_cursor.empty()},
        {"undecidable_count", spec.view == View::diagnose ? Json(nullptr) :
            Json(plan.undecidable_events + plan.status_undecidable_events)},
        {"unresolved_identity_count", spec.view == View::diagnose ? Json(nullptr) : Json(plan.unresolved_context_events)},
        {"coverage",
         {
             {"events_lost", snapshot.metadata().events_lost},
             {"buffers_lost", snapshot.metadata().buffers_lost},
             {"stack_budget_exceeded",
              snapshot.metadata().stack_budget_exceeded},
         }},
    };
    if (snapshot.metadata().source == CaptureSource::perf) {
        structured["coverage"] = {
            {"reported_losses", snapshot.metadata().source_lost_samples},
            {"unsupported_records",
             snapshot.metadata().source_unsupported_records},
            {"stack_budget_exceeded",
             snapshot.metadata().stack_budget_exceeded},
        };
    }
    if (!page.next_cursor.empty()) {
        structured["next_cursor"] = page.next_cursor;
    }
    if (spec.filter.file_status || spec.filter.disk_status) {
        structured["status_undecidable_count"] = plan.status_undecidable_events;
    }
    if (spec.view == View::cpu_functions && spec.sort == QuerySort::period_desc) {
        structured["function_period_coverage"] = {
            {"selected_samples", std::to_string(plan.matched_samples)},
            {"known_periods", std::to_string(plan.known_period_samples)},
            {"period", plan.known_period_samples ? Json(std::to_string(plan.selected_period)) : Json(nullptr)}};
    }
    if (plan.findings && plan.findings->counter) {
        structured["counter_coverage"] = counter_coverage(*plan.findings->counter);
        structured["counter_coverage"]["observations"] = std::to_string(plan.findings->observations);
        structured["counter_coverage"]["candidates"] = std::to_string(plan.findings->candidates);
    }
    if (plan.findings && plan.findings->futex) {
        structured["futex_coverage"] = futex_coverage(*plan.findings->futex, plan.findings->observations);
        if (plan.longest_futex_wait) {
            structured["longest_futex_wait"] = futex_wait_summary(*plan.longest_futex_wait);
        }
    }
    if (const auto &coverage = plan.futex_timeline_coverage) {
        const auto measured = coverage->attempts - coverage->unpaired -
                              coverage->other_returns - coverage->unknown_returns;
        structured["futex_coverage"] = futex_coverage(*coverage, measured);
    }
    if (spec.view == View::timeline) {
        const auto metric = spec.metric.value_or(TimelineMetric::events);
        structured["timeline_unit"] = timeline_unit(snapshot, metric, spec.filter.perf_event);
    }
    if (plan.findings && spec.rule == FindingRule::usb_failures) {
        structured["usb_failure_coverage"] = usb_failure_coverage(snapshot.usb(), *plan.findings);
    }
    if (plan.findings && spec.rule == FindingRule::cpu_function_share) {
        structured["cpu_function_coverage"] = cpu_function_coverage(
            snapshot, *plan.findings, plan.leading_resolved_function);
    }
    if (const auto &summary = plan.offcpu_summary) {
        const auto weight = [](const OffcpuWeight &value) {
            return Json{{"intervals", value.intervals}, {"offcpu_ns", std::to_string(value.total_ns())},
                        {"blocked_ns", std::to_string(value.blocked_ns)},
                        {"ready_ns", std::to_string(value.ready_ns)}};
        };
        structured["offcpu_coverage"] = {{"observed", weight(summary->observed)},
                                        {"attributed", weight(summary->attributed)},
                                        {"missing_switch_out", summary->missing_switch_out},
                                        {"depth_limited", summary->depth_limited}};
    }
    if (const auto retained = scheduler_retained_through(snapshot, spec)) {
        structured["scheduler_retained_through_ns"] = std::to_string(*retained);
    }
    if (spec.view == View::scheduler_blocked || spec.metric == TimelineMetric::blocked_ns) {
        structured["blocked_coverage"] = blocked_capture_coverage(snapshot);
    }
    if (spec.metric == TimelineMetric::perf_stat_delta) {
        const auto id = spec.filter.perf_event.value_or(0);
        if (const auto *counter = snapshot.perf_metric(id)) {
            structured["timeline_counter"] = {
                {"perf_event", id}, {"name", counter->name}, {"unit", counter->stat_unit()}};
        }
    }
    if (spec.distinct_by) {
        structured["distinct_by"] = group_field_name(*spec.distinct_by);
    }
    if (!spec.histogram_bounds.empty()) {
        structured["histogram_bounds"] = decimal_strings(spec.histogram_bounds);
    }
    if (args.value("include_rows", false)) {
        auto rows = Json::array();
        for (const auto &item : std::span(plan.items).first(page.returned)) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            if (const auto *metric = std::get_if<PerfMetricRow>(&item)) {
                rows.push_back(perf_metric_row(*snapshot.perf_metric(metric->id), metric->id));
            } else {
                rows.push_back(projected_row(item, spec, plan));
            }
        }
        structured["rows"] = std::move(rows);
        if (spec.view != View::perf_metrics) {
            structured["projected_metrics"] = projection_names(spec.metrics);
            for (const auto component : projection_components(spec)) {
                if (component) {
                    structured["projected_metrics"].push_back(query_measure_name(*component));
                }
            }
        }
        if (std::ranges::find(spec.metrics, QueryMeasure::share) != spec.metrics.end()) {
            structured["share_by"] = coverage_measure_name(spec.coverage.measure());
        }
    }
    if (std::ranges::find(spec.group_by, GroupDimension::source_line, &GroupField::dimension) != spec.group_by.end()) {
        structured["source_line_coverage"] = {{"observed", std::to_string(plan.samples_with_source_lines)},
                                               {"selected", std::to_string(plan.matched_samples)}};
    }
    if (spec.view == View::usb_io || spec.view == View::file_io ||
        spec.view == View::disk_io) {
        structured["selected_operations"] = plan.selected_operations;
    }
    if (spec.view == View::file_io && snapshot.metadata().source == CaptureSource::perf) {
        const auto request_total = [](const FileRequestTotal &total) {
            return Json{{"bytes", total.known == 0 || total.wraps != 0
                                      ? Json(nullptr) : Json(std::to_string(total.bytes))},
                        {"known_operations", total.known}, {"overflow", total.wraps != 0}};
        };
        structured["requested_bytes"] = {
            {"read", request_total(plan.file_summary.requested_read)},
            {"write", request_total(plan.file_summary.requested_written)}};
    }
    if (!spec.group_by.empty() && spec.view != View::timeline) {
        structured["group_coverage"] = {
            {"selected_records", plan.grouped_records},
            {"represented_records", page.grouped_records},
            {"matched_groups", plan.group_coverage.matched_groups},
            {"returned_groups", page.returned},
        };
        if (reports_group_coverage(spec)) {
            auto &coverage = structured["group_coverage"];
            const auto &summary = plan.group_coverage;
            const auto through = summary.prefix_weight + page.grouped_weight;
            const auto share = [&](std::uint64_t weight) -> Json {
                return summary.weight == 0 ? Json(nullptr)
                    : Json(coverage_share(weight, summary.weight) / 100.0);
            };
            coverage["measure"] = coverage_measure_name(spec.coverage.measure());
            coverage["eligible_groups"] = plan.matched_items;
            coverage["omitted_groups"] = summary.matched_groups - page.returned;
            coverage["policy_excluded_groups"] = summary.matched_groups - plan.matched_items;
            coverage["known_values"] = summary.known_values;
            coverage["unknown_values"] = plan.grouped_records - summary.known_values;
            coverage["selected_weight"] = std::to_string(summary.weight);
            coverage["displayed_weight"] = std::to_string(page.grouped_weight);
            coverage["weight_through_page"] = std::to_string(through);
            coverage["displayed_share"] = share(page.grouped_weight);
            coverage["omitted_share"] = share(summary.weight - page.grouped_weight);
            coverage["share_unit"] = "percent";
            coverage["truncated"] = !page.next_cursor.empty();
            if (spec.coverage.min_percent_bps) {
                coverage["min_percent"] = *spec.coverage.min_percent_bps / 100.0;
            }
            if (spec.coverage.target_bps) {
                const auto target = coverage_threshold(summary.weight, *spec.coverage.target_bps);
                coverage["target"] = *spec.coverage.target_bps / 100.0;
                coverage["target_reached"] = summary.weight != 0 && through >= target;
                coverage["target_attainable"] =
                    summary.weight != 0 && summary.eligible_weight >= target;
            }
        }
    }
    return populate_query_followups(snapshot, source, handle, args, spec, plan, page, stop, structured);
}

} // namespace etl2md::mcp
