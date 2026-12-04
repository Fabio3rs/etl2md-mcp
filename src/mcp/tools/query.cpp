#include "inspect.hpp"
#include "../session.hpp"
#include "../request_control.hpp"
#include "../responses/query.hpp"
#include "../validation.hpp"

#include "../../cli/options.hpp"
#include "../../query/projection.hpp"
#include "../../query/timeline.hpp"

#include <algorithm>

namespace etl2md::mcp {

Result<std::string> Session::query_tool(std::string_view name, const std::string &handle,
                                       OpenCapture &opened, const Json &args,
                                       RequestControl &request, Json &structured) {
    const auto stop = request.token();
    const auto &snapshot = opened.snapshot;
    auto &pages = opened.pages;
    auto spec = QuerySpec{};
    if (args.contains("fields")) {
        spec.fields = args.at("fields").get<std::vector<std::string>>();
    }
    if (name == "export") {
        spec.max_bytes = max_page_bytes;
        spec.limit = 500;
    }
    if (name == "inspect") {
        if (const auto selected = select_inspection(
                spec, args.at("id").get_ref<const std::string &>());
            !selected) {
            return std::unexpected(selected.error());
        }
        if (args.value("include_event", false) && !spec.filter.sequence) {
            return std::unexpected("INVALID_ARGUMENT: include_event requires an E ID");
        }
        if (const auto time = args.find("time_ns"); time != args.end()) {
            const auto ns = decimal<std::uint64_t>(time->get_ref<const std::string &>());
            if (!spec.filter.sequence || !ns || *ns >= unknown_time - 1) {
                return std::unexpected("INVALID_ARGUMENT: time_ns requires a known event time and an E ID");
            }
            spec.filter.from_ns = *ns;
            spec.filter.to_ns = *ns + 1;
        }
    } else {
        const auto view =
            parse_view(args.at("view").get_ref<const std::string &>());
        if (!view) {
            return std::unexpected(view.error());
        }
        spec.view = *view;
    }
    spec.limit = args.value("limit", spec.limit);
    if (args.contains("sort")) {
        const auto &value = args.at("sort");
        if (value.is_array()) {
            for (const auto &item : value) {
                const auto key = parse_group_sort_key(
                    item.at("field").get_ref<const std::string &>(),
                    item.at("order").get_ref<const std::string &>());
                if (!key) {
                    return std::unexpected(key.error());
                }
                spec.sort_keys.push_back(*key);
            }
        } else {
            const auto sort = parse_query_sort(value.get_ref<const std::string &>());
            if (!sort) {
                return std::unexpected(sort.error());
            }
            spec.sort = *sort;
        }
    }
    if (args.contains("group_by")) {
        const auto &value = args.at("group_by");
        if (value.is_array()) {
            for (const auto &item : value) {
                auto field = parse_group_field(item.get_ref<const std::string &>());
                if (!field) {
                    return std::unexpected(field.error());
                }
                spec.group_by.push_back(std::move(*field));
            }
        } else {
            auto groups = parse_group_by(value.get_ref<const std::string &>());
            if (!groups) {
                return std::unexpected(groups.error());
            }
            spec.group_by = std::move(*groups);
        }
    }
    if (args.contains("metrics")) {
        for (const auto &item : args.at("metrics")) {
            const auto measure = parse_query_measure(item.get_ref<const std::string &>());
            if (!measure) {
                return std::unexpected(measure.error());
            }
            spec.metrics.push_back(*measure);
        }
    }
    const bool include_rows = args.value("include_rows", false);
    if (include_rows && spec.metrics.empty() && spec.view != View::perf_metrics) {
        return std::unexpected("INVALID_ARGUMENT: include_rows requires a metric projection");
    }
    spec.max_depth = args.value("max_depth", spec.max_depth);
    if (args.contains("options")) {
        const auto &options = args.at("options");
        spec.duration_stats = options.value("duration_stats", false);
        if (options.contains("coverage_by")) {
            const auto measure = parse_coverage_measure(
                options.at("coverage_by").get_ref<const std::string &>());
            if (!measure) {
                return std::unexpected(measure.error());
            }
            spec.coverage.by = *measure;
        }
        for (const auto name : {"min_percent", "target_coverage"}) {
            if (options.contains(name)) {
                const auto &value = options.at(name);
                const auto percent = parse_coverage_percent(
                    value.is_string() ? value.get<std::string>() : value.dump());
                if (!percent) {
                    return std::unexpected(percent.error());
                }
                (std::string_view(name) == "min_percent" ? spec.coverage.min_percent_bps
                                                        : spec.coverage.target_bps) = *percent;
            }
        }
        if (options.contains("bucket_ns")) {
            const auto width = decimal<std::uint64_t>(
                options.at("bucket_ns").get_ref<const std::string &>());
            if (!width) {
                return std::unexpected(width.error());
            }
            spec.bucket_ns = *width;
        }
        if (options.contains("bucket_alignment")) {
            const auto alignment = parse_timeline_alignment(
                options.at("bucket_alignment").get_ref<const std::string &>());
            if (!alignment) {
                return std::unexpected(alignment.error());
            }
            spec.bucket_alignment = *alignment;
        }
        if (const auto bounds = options.find("histogram_bounds"); bounds != options.end()) {
            auto parsed = parse_histogram_bounds(*bounds);
            if (!parsed) {
                return std::unexpected(parsed.error());
            }
            spec.histogram_bounds = std::move(*parsed);
        }
        if (options.contains("metric")) {
            const auto metric = parse_timeline_metric(
                options.at("metric").get_ref<const std::string &>());
            if (!metric) {
                return std::unexpected(metric.error());
            }
            spec.metric = *metric;
        }
        if (const auto field = options.find("distinct_by"); field != options.end()) {
            auto distinct = parse_group_field(field->get_ref<const std::string &>());
            if (!distinct) {
                return std::unexpected(distinct.error());
            }
            spec.distinct_by = std::move(*distinct);
        }
        if (options.contains("rule")) {
            const auto rule = parse_finding_rule(
                options.at("rule").get_ref<const std::string &>());
            if (!rule) {
                return std::unexpected(rule.error());
            }
            spec.rule = *rule;
        }
        for (const auto name : {"threshold", "min_samples"}) {
            if (options.contains(name)) {
                const auto value = decimal<std::uint64_t>(
                    options.at(name).get_ref<const std::string &>());
                if (!value) {
                    return std::unexpected(value.error());
                }
                (std::string_view(name) == "threshold" ? spec.threshold
                                                       : spec.min_samples) =
                    *value;
            }
        }
    }
    spec.max_bytes = args.value("max_bytes", spec.max_bytes);
    if (args.contains("max_tokens")) {
        spec.max_tokens = args.at("max_tokens").get<std::size_t>();
    }
    const auto session_cursor = handle + "." + artifacts_.folder + ":";
    spec.cursor = args.value("cursor", std::string{});
    if (!spec.cursor.empty()) {
        if (!spec.cursor.starts_with(session_cursor)) {
            return std::unexpected(
                "INVALID_CURSOR: cursor belongs to a different handle");
        }
        spec.cursor.erase(0, session_cursor.size());
    }
    if (args.contains("filter")) {
        if (const auto parsed =
                parse_rpc_filter(spec.filter, args.at("filter"));
            !parsed) {
            return std::unexpected(parsed.error());
        }
    }
    if (name == "export") {
        return export_capture(opened, spec, args.value("headers_only", false), request);
    }
    const auto path = artifacts_.next();
    if (name == "inspect" && args.value("request_stack", false)) {
        return inspect_stack(opened, handle, path, args, spec, request, structured);
    }
    auto plan = execute_query(snapshot, spec, stop, &pages);
    if (!plan) {
        return std::unexpected(std::move(plan.error()));
    }
    if (name == "inspect" && plan->matched_items == 0) {
        return std::unexpected(
            "EVENT_NOT_FOUND: evidence ID is absent from the capture");
    }
    plan->cursor_prefix = session_cursor + plan->cursor_prefix;
    auto page = render_markdown(snapshot, spec, *plan, path, stop);
    if (!page) {
        return std::unexpected(std::move(page.error()));
    }
    if (name == "inspect" && args.value("include_event", false) && page->returned != 0) {
        structured = {{"artifact", path}, {"revision", snapshot.revision()},
                      {"event", inspected_event(snapshot, std::get<Event>(plan->items.front()), spec.max_depth)}};
    }
    if (name == "query") {
        const auto response = populate_query_response(snapshot, opened.source, handle, path, args,
                                                      spec, *plan, *page, stop, structured);
        if (!response) {
            return std::unexpected(response.error());
        }
    }
    return publish(path, std::move(page->text), request);
}

} // namespace etl2md::mcp
