#include "../session.hpp"
#include "../responses/common.hpp"

#include "../../cli/options.hpp"
#include "../../query/capabilities.hpp"
#include "../../query/findings.hpp"
#include "../../query/grouping.hpp"
#include "../../query/projection.hpp"
#include "../../query/timeline.hpp"

#include <algorithm>

namespace etl2md::mcp {

Result<std::string> Session::describe(const std::string &handle, const CaptureSnapshot &snapshot,
                                      const Json &args, RequestControl &request, Json &structured) {
    const auto path = artifacts_.next();
    const auto &metadata = snapshot.metadata();
    structured = {{"artifact", path},
                  {"capture", handle},
                  {"revision", snapshot.revision()},
                  {"source", metadata.source == CaptureSource::perf ? "perf" : "etl"}};
    if (args.contains("metric") || args.contains("perf_event") || args.contains("rule") || args.contains("pid")) {
        std::optional<std::uint32_t> perf_event;
        if (args.contains("perf_event")) {
            perf_event = args.at("perf_event").get<std::uint32_t>();
        }
        std::optional<std::uint32_t> pid;
        if (args.contains("pid")) {
            pid = args.at("pid").get<std::uint32_t>();
        }
        const auto view = args.value("view", std::string{});
        const auto starter = [&]() -> Result<QuerySpec> {
            if (args.contains("rule")) {
                if (view != "findings" || args.contains("metric")) {
                    return std::unexpected("INVALID_ARGUMENT: describe rule requires view findings and no timeline metric");
                }
                const auto rule = parse_finding_rule(args.at("rule").get_ref<const std::string &>());
                if (!rule) {
                    return std::unexpected(rule.error());
                }
                return finding_starter(snapshot, *rule, perf_event, pid);
            }
            if (!args.contains("metric")) {
                if (pid) {
                    return std::unexpected("INVALID_ARGUMENT: describe pid requires a finding rule or a Windows memory metric");
                }
                if (!perf_event || view != "cpu.hotspots") {
                    return std::unexpected("INVALID_ARGUMENT: describe perf_event requires a timeline metric or view cpu.hotspots");
                }
                return perf_hotspot_starter(snapshot, *perf_event);
            }
            if (view != "timeline") {
                return std::unexpected("INVALID_ARGUMENT: describe metric requires view timeline");
            }
            const auto metric = parse_timeline_metric(args.at("metric").get_ref<const std::string &>());
            if (!metric) {
                return std::unexpected(metric.error());
            }
            return timeline_starter(snapshot, *metric, perf_event, pid);
        }();
        if (!starter) {
            return std::unexpected(starter.error());
        }
        const auto starter_view = view_name(starter->view);
        Json arguments = {{"capture", handle}, {"view", starter_view}, {"limit", starter->limit}};
        if (starter->rule) {
            const auto rule = *starter->rule;
            const auto name = finding_rule_name(rule);
            arguments["options"] = {{"rule", name}};
            structured["rule"] = name;
            structured["unit"] = finding_rule_unit(rule);
            if (finding_rss_metric(rule)) {
                structured["filters"] = rss_growth_filters;
            } else if (rule == FindingRule::futex_wait_latency) {
                structured["filters"] = futex_wait_filters;
            }
        }
        if (starter->metric) {
            const auto metric = *starter->metric;
            const auto name = timeline_metric_name(metric);
            arguments["options"] = {{"metric", name}};
            structured["metric"] = name;
            const auto measurement = timeline_measurement(metric);
            structured["unit"] = timeline_unit(snapshot, metric, starter->filter.perf_event);
            structured["aggregation_kind"] = measurement.kind;
            structured["time_anchor"] = measurement.time_anchor;
            structured["observed"] = measurement.observed;
            structured["value_type"] = "uint64";
            structured["sort_fields"] = timeline_sort_fields(metric);
            structured["group_by"] = timeline_group_fields(snapshot, metric);
            structured["metrics"] = projection_names(timeline_projection_fields(metric));
            if (timeline_has_histogram(metric)) {
                structured["histogram"] = {{"max_bounds", max_histogram_bounds}, {"upper_inclusive", true}};
            }
            if (!timeline_process_memory_field(metric).empty()) {
                structured["filters"] = {"from_ns", "to_ns", "pid"};
            }
            if (metric == TimelineMetric::futex_wait_ns) {
                structured["filters"] = futex_wait_filters;
            }
            if (metric == TimelineMetric::scheduler_busy_ns) {
                structured["filters"] = {"from_ns", "to_ns", "cpu", "pid", "tid", "process", "thread"};
            }
            auto filters = io_filter_fields(timeline_source_view(metric), metadata.source, true);
            if (!filters.empty()) {
                structured["filters"] = std::move(filters);
            }
        }
        if (!starter->metrics.empty()) {
            arguments["metrics"] = projection_names(starter->metrics);
        }
        if (!starter->sort_keys.empty()) {
            const auto sort = group_sort_field_name(starter->sort_keys.front().field);
            arguments["sort"] = Json::array({{{"field", sort}, {"order", "desc"}}});
        } else if (starter->sort != QuerySort::native) {
            arguments["sort"] = query_sort_name(starter->sort);
        }
        if (starter->filter.perf_event) {
            arguments["filter"] = {{"perf_event", *starter->filter.perf_event}};
        }
        if (starter->filter.pid) {
            arguments["filter"]["pid"] = *starter->filter.pid;
        }
        if (starter->filter.header_pid) {
            arguments["filter"]["header_pid"] = *starter->filter.header_pid;
        }
        if (!starter->group_by.empty()) {
            auto groups = Json::array();
            for (const auto &group : starter->group_by) {
                groups.push_back(group_field_name(group));
            }
            arguments["group_by"] = std::move(groups);
        }
        structured["view"] = starter_view;
        structured["available"] = true;
        structured["followups"] = Json::array({{{"tool", "query"}, {"arguments", std::move(arguments)}}});
        return publish(path, describe_query_starter(snapshot, *starter) +
                                 "Artifact: " + path + "\n", request);
    }
    if (metadata.source == CaptureSource::perf) {
        if (args.value("view", std::string{}) == "perf.metrics") {
            if (query_view_available(snapshot, View::perf_metrics)) {
                structured["followups"] = Json::array({{{"tool", "query"}, {"arguments", {
                    {"capture", handle}, {"view", "perf.metrics"}, {"limit", 5}}}}});
            }
            structured["perf_event_count"] = metadata.perf_metrics.size();
        } else {
            auto events = Json::array();
            for (const auto &metric : metadata.perf_metrics) {
                events.push_back(perf_metric_row(metric, events.size() + 1));
            }
            structured["perf_events"] = std::move(events);
        }
        structured["clock_origin_ns"] = std::to_string(metadata.clock_origin_ns);
        structured["reported_losses"] = metadata.source_lost_samples;
        structured["unsupported_records"] = metadata.source_unsupported_records;
    } else {
        structured["lost_events"] = metadata.events_lost;
        structured["lost_buffers"] = metadata.buffers_lost;
    }
    if (args.contains("view")) {
        const auto view =
            parse_view(args.at("view").get_ref<const std::string &>());
        if (!view) {
            return std::unexpected(view.error());
        }
        const auto capabilities = query_view_capabilities(snapshot, *view);
        structured["view"] = view_name(*view);
        structured["available"] = capabilities.available;
        structured["time_anchor"] = capabilities.time_anchor.empty()
                                        ? Json(nullptr) : Json(capabilities.time_anchor);
        structured["filters"] = capabilities.filters;
        structured["metrics"] = capabilities.metrics;
        structured["sort"] = capabilities.sorts;
        auto coverage = Json::object();
        for (const auto &[key, count] : capabilities.coverage) {
            coverage[std::string(key)] = std::to_string(count);
        }
        structured["coverage"] = std::move(coverage);
        structured["group_by"] = query_group_dimensions(snapshot, *view);
        if (!structured["group_by"].empty()) {
            structured["group_sort_fields"] = query_group_sort_fields(snapshot, *view);
            structured["group_metrics"] = projection_names(group_projection_fields(snapshot, *view));
            if (*view == View::events) {
                structured["distinct_by"] = event_distinct_fields();
            }
            auto measures = Json::array({"records"});
            if (*view == View::file_io || *view == View::disk_io || *view == View::usb_io) {
                measures.push_back("bytes");
            } else if (*view == View::cpu_hotspots &&
                       metadata.source == CaptureSource::perf) {
                measures.push_back("period");
            }
            structured["coverage_by"] = std::move(measures);
        }
        if (*view == View::timeline) {
            auto metrics = Json::object();
            auto groups = Json::object();
            auto projection = Json::object();
            auto measurements = Json::object();
            auto histogram_metrics = Json::array();
            auto required_groups = Json::object();
            auto required_filters = Json::object();
            for (const auto metric : timeline_metrics) {
                if (timeline_metric_available(snapshot, metric)) {
                    const auto measurement = timeline_measurement(metric);
                    measurements[std::string(timeline_metric_name(metric))] = {
                        {"unit", measurement.unit}, {"aggregation_kind", measurement.kind},
                        {"time_anchor", measurement.time_anchor}};
                    metrics[std::string(timeline_metric_name(metric))] =
                        timeline_sort_fields(metric);
                    groups[std::string(timeline_metric_name(metric))] =
                        timeline_group_fields(snapshot, metric);
                    projection[std::string(timeline_metric_name(metric))] =
                        projection_names(timeline_projection_fields(metric));
                    if (timeline_has_histogram(metric)) {
                        histogram_metrics.push_back(timeline_metric_name(metric));
                    }
                    if (timeline_rss_member(metric)) {
                        required_groups[std::string(timeline_metric_name(metric))] =
                            Json::array({"process", "property:mm_id"});
                    }
                    if (!timeline_process_memory_field(metric).empty()) {
                        required_filters[std::string(timeline_metric_name(metric))] = {"pid"};
                    }
                }
            }
            structured["timeline_sort_fields"] = std::move(metrics);
            structured["timeline_group_fields"] = std::move(groups);
            structured["timeline_projection_metrics"] = std::move(projection);
            structured["timeline_measurements"] = std::move(measurements);
            structured["timeline_histogram_metrics"] = std::move(histogram_metrics);
            if (!required_groups.empty()) {
                structured["timeline_required_group_by"] = std::move(required_groups);
            }
            if (timeline_metric_available(snapshot, TimelineMetric::perf_stat_delta)) {
                required_filters["perf.stat.delta"] = {"perf_event"};
            }
            if (!required_filters.empty()) {
                structured["timeline_required_filters"] = std::move(required_filters);
            }
            if (timeline_metric_available(snapshot, TimelineMetric::dxgi_present_interval_ns)) {
                structured["dxgi_present_coverage"] = present_capture_coverage(snapshot);
            }
            if (timeline_metric_available(snapshot, TimelineMetric::futex_wait_ns)) {
                structured["timeline_futex_filters"] = futex_wait_filters;
            }
            if (timeline_metric_available(snapshot, TimelineMetric::dxgkrnl_render_active_ns)) {
                structured["dxgkrnl_render_coverage"] = gpu_render_coverage(snapshot.gpu_render().coverage());
            }
            if (query_view_available(snapshot, View::disk_io)) {
                structured["timeline_disk_filters"] = io_filter_fields(View::disk_io, metadata.source, true);
            }
            if (timeline_metric_available(snapshot, TimelineMetric::usb_transfer_ns) ||
                timeline_metric_available(snapshot, TimelineMetric::usb_completion_interval_ns)) {
                structured["timeline_usb_filters"] = io_filter_fields(View::usb_io, metadata.source, true);
            }
            if (timeline_metric_available(snapshot, TimelineMetric::file_read_bytes) ||
                timeline_metric_available(snapshot, TimelineMetric::file_write_bytes) ||
                timeline_metric_available(snapshot, TimelineMetric::file_sync_ns)) {
                structured["timeline_file_filters"] = io_filter_fields(View::file_io, metadata.source, true);
            }
        }
        if (*view == View::findings || *view == View::diagnose) {
            auto rules = Json::array();
            for (const auto rule : finding_rules) {
                if (*view == View::diagnose && rule == FindingRule::dxgi_present_spike) {
                    continue;
                }
                if (finding_rule_available(snapshot, rule)) {
                    rules.push_back({{"rule", finding_rule_name(rule)},
                                     {"unit", finding_rule_unit(rule)},
                                     {"observations", finding_rule_basis(rule)}});
                    if (*view == View::diagnose || finding_is_present(rule)) {
                        rules.back()["filters"] = diagnosis_filters(metadata.source, rule);
                    } else if (finding_is_usb(rule)) {
                        auto fields = io_filter_fields(View::usb_io, metadata.source, true);
                        if (rule == FindingRule::usb_failures) {
                            std::erase(fields, "usb_status");
                        }
                        rules.back()["filters"] = std::move(fields);
                    } else if (rule == FindingRule::file_sync_latency) {
                        rules.back()["filters"] = io_filter_fields(View::file_io, metadata.source, true);
                    } else if (finding_rss_metric(rule)) {
                        rules.back()["filters"] = rss_growth_filters;
                    } else if (rule == FindingRule::futex_wait_latency) {
                        rules.back()["filters"] = futex_wait_filters;
                    }
                }
            }
            structured["finding_rules"] = std::move(rules);
        }
        auto text = describe_query_capabilities(snapshot, *view, capabilities);
        text += "Artifact: " + path + "\n";
        return publish(path, std::move(text), request);
    }
    structured["views"] = capture_view_names(snapshot);
    structured["retained_headers"] = std::to_string(snapshot.events().size());
    structured["unknown_timestamps"] = std::to_string(snapshot.unknown_timestamps());
    auto text = "# Capture capabilities\nArtifact: " + path +
                "\nRevision: " + std::string(snapshot.revision()) +
                "\nViews: " + capture_views(snapshot) +
                "\nDecoded CPU samples: " +
                std::to_string(snapshot.profile_samples()) + "/" +
                std::to_string(snapshot.profile_candidates()) +
                "\nSamples linked to a stack: " +
                std::to_string(snapshot.stacks().linked()) + "/" +
                std::to_string(snapshot.profile_samples()) + " (" +
                std::to_string(snapshot.stacks().fragments()) +
                " partial)\n"
                "Observed process instances: " +
                std::to_string(snapshot.identities()
                                   .lifetimes(EntityKind::process)
                                   .size()) +
                "\nObserved thread instances: " +
                std::to_string(snapshot.identities()
                                   .lifetimes(EntityKind::thread)
                                   .size()) +
                "\n";
    text += describe_perf_catalog(snapshot);
    std::string metrics;
    for (const auto metric : timeline_metrics) {
        if (timeline_metric_available(snapshot, metric)) {
            if (!metrics.empty()) {
                metrics += ", ";
            }
            metrics += timeline_metric_name(metric);
        }
    }
    if (!metrics.empty()) {
        text += "Timeline metrics (options.metric): " + metrics +
                ". Set options.bucket_ns to control resolution. "
                "options.bucket_alignment=selection starts buckets at the selected window.\n";
    }
    for (const auto rule : finding_rules) {
        if (finding_rule_available(snapshot, rule)) {
            text += "Finding rule (options.rule): ";
            text += finding_rule_name(rule);
            text += " | Threshold unit: ";
            text += finding_rule_unit(rule);
            text += ".\n";
        }
    }
    if (const auto &symbols = snapshot.symbols()) {
        text += "Local symbols: " +
                std::to_string(symbols->resolved.size()) + "/" +
                std::to_string(symbols->attempted) +
                " addresses resolved. Use filter.symbol to search "
                "resolved names.\n";
    } else {
        text += "Local symbols: disabled.\n";
    }
    if (snapshot.scheduler().records() != 0) {
        text += "CSwitch records: " +
                std::to_string(snapshot.scheduler().records()) +
                "; bounded scheduled intervals: " +
                std::to_string(snapshot.scheduler().intervals().size());
        if (snapshot.scheduler().limited()) {
            text += " (retention budget reached)";
        }
        text += ".\n";
    }
    if (snapshot.scheduler().has_ready_evidence()) {
        text += "ReadyThread records: " +
                std::to_string(snapshot.scheduler().ready_records()) +
                "; completed ready intervals: " +
                std::to_string(
                    snapshot.scheduler().ready_intervals().size()) +
                ".\n";
    }
    if (snapshot.profile_samples() != 0) {
        text += "Use cpu.hotspots for sampled addresses and "
                "cpu.functions for self samples grouped by function "
                "or address. Use inspect with an evidence E ID";
        text += snapshot.stacks().linked() == 0 ? ".\n"
                                                : " or a stack S ID.\n";
    }
    text += "Filters: provider GUID, event_id, opcode, level, "
            "header_pid, header_tid, sample_tid, cpu, process (P ID), "
            "thread (T ID), pid, tid, module (M ID), "
            "from_ns (inclusive), to_ns (exclusive). Relative times "
            "are decimal strings.\n"
            "Use inspect to discover retained TDH fields. Queries "
            "can project fields, compare values with where, or search "
            "them using text. Pass view to describe for supported "
            "options and coverage by view.\n";
    return publish(path, std::move(text), request);
}

} // namespace etl2md::mcp
