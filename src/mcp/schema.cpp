#include "schema.hpp"

#include "../query/projection.hpp"
#include "etl2md/query.hpp"

#include <limits>

namespace etl2md::mcp {

namespace {

Json integer(std::uint64_t maximum, std::uint64_t minimum = 0) {
    return {{"type", "integer"}, {"minimum", minimum}, {"maximum", maximum}};
}

Json schema(Json properties, Json required = Json::array()) {
    return {{"type", "object"},
            {"properties", std::move(properties)},
            {"required", std::move(required)},
            {"additionalProperties", false}};
}

Json tool(std::string_view name, std::string_view description, Json input) {
    return {{"name", name},
            {"description", description},
            {"inputSchema", std::move(input)}};
}

} // namespace

const Json &tools() {
    static const Json string = {
        {"type", "string"}, {"minLength", 1}, {"maxLength", 4096}};
    static const auto capture_path = [] {
        auto value = string;
        value["description"] = "Use .etli directly for offline analysis.";
        return value;
    }();
    static const auto verified_index_path = [] {
        auto value = string;
        value["description"] = "Verify this index against the raw capture in path.";
        return value;
    }();
    static const Json catalog_name = {
        {"type", "string"}, {"minLength", 1}, {"maxLength", 64}};
    static const Json decimal_string = {{"type", "string"},
                                        {"pattern", "^[0-9]{1,20}$"}};
    static const Json histogram_bounds = {{"type", "array"}, {"items", decimal_string},
        {"minItems", 1}, {"maxItems", max_histogram_bounds},
        {"description", "Increasing inclusive upper bounds in metric units."}};
    static const auto pid = integer(std::numeric_limits<std::uint32_t>::max());
    static const auto event_number =
        integer(std::numeric_limits<std::uint16_t>::max());
    static const auto byte = integer(255);
    static const auto token_budget = [] {
        auto value = integer(max_page_tokens, 1);
        value["description"] =
            "Approximate budget for the returned Markdown, separate from "
            "max_bytes and MCP metadata.";
        return value;
    }();
    static const Json field = {
        {"type", "string"}, {"minLength", 1}, {"maxLength", 512}};
    static const Json fields = {
        {"type", "array"}, {"items", field}, {"maxItems", 32}};
    static const auto predicate = schema(
        {
            {"field", field},
            {"op",
             {{"type", "string"},
              {"enum",
               {"eq", "ne", "lt", "le", "gt", "ge", "contains", "exists"}}}},
            {"value", {{"type", {"string", "number", "boolean"}}}},
        },
        {"field", "op"});
    static const Json where = {
        {"type", "array"}, {"items", predicate}, {"maxItems", 32}};
    static const auto filter = schema(
        {{"from_ns", decimal_string},
         {"to_ns", decimal_string},
         {"provider", string},
         {"header_pid", pid},
         {"header_tid", pid},
         {"sample_tid", pid},
         {"pid", pid},
         {"tid", pid},
         {"process", string},
         {"thread", string},
         {"stack", string},
         {"module", string},
         {"symbol", {{"type", "string"}, {"minLength", 1}, {"maxLength", 512}}},
         {"function_rva", integer(UINT32_MAX)},
         {"cpu", event_number},
         {"event_id", event_number},
         {"perf_event", integer(256, 1)},
         {"opcode", byte},
         {"level", byte},
         {"text", {{"type", "string"}, {"minLength", 1}, {"maxLength", 1024}}},
         {"path", {{"type", "string"}, {"minLength", 1}, {"maxLength", 1024}}},
         {"path_exact", {{"type", "string"}, {"minLength", 1}, {"maxLength", 4096}}},
         {"fd", integer(INT32_MAX)},
         {"operation", {{"type", "string"}, {"enum", {"read", "write", "sync"}}}},
         {"file_status", {{"type", "string"}, {"enum", {"success", "failed", "unknown"}}}},
         {"disk_device", integer(UINT32_MAX)},
         {"disk_operation", {{"type", "string"}, {"enum", {"read", "write", "flush"}}}},
         {"disk_status", {{"type", "string"}, {"enum", {"success", "failed", "unknown"}}}},
         {"usb_device", decimal_string},
         {"usb_pipe", decimal_string},
         {"usb_provider", {{"type", "string"}, {"enum", {"ucx", "usbport"}}}},
         {"usb_transfer",
          {{"type", "string"},
           {"enum",
            {"control", "control_ex", "bulk_or_interrupt", "isochronous"}}}},
         {"usb_status", {{"type", "string"}, {"enum", {"success", "failed"}}}},
         {"fields", fields},
         {"where", where}});
    static const auto export_filter = [] {
        auto result = filter;
        auto &properties = result.at("properties");
        for (const auto key : {"function_rva", "path", "path_exact", "fd", "operation", "disk_device", "disk_operation", "usb_device", "usb_pipe", "usb_provider",
                               "usb_transfer", "usb_status", "file_status", "disk_status"}) {
            properties.erase(key);
        }
        return result;
    }();
    static const auto compare_filter = [] {
        auto properties = Json::object();
        for (const auto key : {"from_ns", "to_ns", "provider", "cpu", "event_id",
                               "perf_event", "opcode", "level", "text", "fields", "where",
                               "usb_provider", "usb_transfer", "usb_status", "file_status", "disk_status"}) {
            properties[key] = filter.at("properties").at(key);
        }
        return schema(std::move(properties));
    }();
    static const auto capture_only = schema({{"capture", string}}, {"capture"});
    static const auto compare_metric = [] {
        auto names = Json::array();
        for (const auto metric : timeline_metrics) {
            names.push_back(timeline_metric_name(metric));
        }
        return Json{{"type", "string"}, {"enum", std::move(names)}};
    }();
    static const auto query_options = [] {
        const Json percent = {{"oneOf", Json::array({integer(100),
            {{"type", "string"}, {"minLength", 1}, {"maxLength", 7}}})}};
        return schema(
            {{"bucket_ns", decimal_string},
             {"bucket_alignment", {{"type", "string"}, {"enum", {"capture", "selection"}}}},
             {"histogram_bounds", histogram_bounds},
             {"metric", catalog_name},
             {"distinct_by", string},
             {"rule", catalog_name},
             {"threshold", decimal_string},
             {"min_samples", decimal_string},
             {"coverage_by", {{"type", "string"}, {"enum", {"records", "bytes", "period"}}}},
             {"min_percent", percent}, {"target_coverage", percent},
             {"duration_stats", {{"type", "boolean"}}}});
    }();
    static const auto query_sort_schema = [] {
        const auto key = schema(
            {{"field", catalog_name},
             {"order", {{"type", "string"}, {"enum", {"asc", "desc"}}}}},
            {"field", "order"});
        return Json{{"oneOf", Json::array({
            catalog_name,
            {{"type", "array"}, {"items", key}, {"minItems", 1}, {"maxItems", max_sort_keys}}})},
            {"description", "Use ordered field/order keys for groups or timeline. See describe for fields."}};
    }();
    static const Json list = Json::array({
        tool("open_capture",
             "Open an ETL, perf.data or standalone .etli inside the input root.",
             schema({{"path", capture_path},
                     {"index", verified_index_path},
                     {"storage",
                      {{"type", "string"}, {"enum", {"memory", "disk"}}}},
                     {"symbols",
                      {{"type", "string"}, {"enum", {"none", "local"}}}},
                     {"symbol_subdir", string}},
                    {"path"})),
        tool("describe", "List capture coverage and options by view. Select a timeline metric, finding rule or CPU perf event for a runnable query.",
             schema({{"capture", string}, {"view", string}, {"metric", string},
                     {"rule", string}, {"perf_event", integer(256, 1)}, {"pid", pid}}, {"capture"})),
        tool("inspect",
             "Look up an event, process, thread, module or stack by ID.",
             schema({{"capture", string},
                     {"id", string},
                     {"time_ns", decimal_string},
                     {"request_stack", {{"type", "boolean"},
                                        {"description", "Read a CPU sample, file request or switch-in stack from the original ETL."}}},
                     {"include_event", {{"type", "boolean"},
                                        {"description", "Include event identity, time and sample location for an E ID."}}},
                     {"fields", fields},
                     {"cursor", string},
                     {"limit", integer(500, 1)},
                     {"max_depth", integer(64, 1)},
                     {"max_bytes", integer(max_page_bytes, 1)},
                     {"max_tokens", token_budget}},
                    {"capture", "id"})),
        tool("query",
             "Filter, group or rank a trace. See describe for views, metrics and rules. "
             "Repeat with next cursor for another Markdown page.",
             schema({{"capture", string},
                     {"view", catalog_name},
                     {"filter", filter},
                     {"options", query_options},
                     {"sort", query_sort_schema},
                     {"metrics", {{"type", "array"}, {"minItems", 1}, {"maxItems", max_projected_metrics},
                                  {"items", catalog_name}}},
                     {"include_rows", {{"type", "boolean"},
                                       {"description", "Include structured rows for a metric projection."}}},
                     {"group_by",
                      {{"oneOf", Json::array({string,
                                             {{"type", "array"}, {"items", string},
                                              {"minItems", 1}, {"maxItems", 4}}})},
                       {"description", "Use describe for the view's group dimensions."}}},
                     {"fields", fields},
                     {"limit", integer(500, 1)},
                     {"max_depth", integer(64, 1)},
                     {"max_bytes", integer(max_page_bytes, 1)},
                     {"max_tokens", token_budget},
                     {"cursor", string}},
                    {"capture", "view"})),
        tool("export",
             "Export selected events and retained properties to Markdown "
             "parts. Return only the index.",
             schema({{"capture", string},
                     {"view", {{"type", "string"}, {"enum", {"events"}}}},
                     {"filter", export_filter},
                     {"fields", fields},
                     {"headers_only", {{"type", "boolean"}}},
                     {"max_bytes", integer(max_page_bytes, 1)}},
                    {"capture", "view"})),
        tool("close_capture",
             "Close a capture and free its in-memory snapshot.", capture_only),
        tool("compare", "Compare compatible metrics across two open captures.",
             schema({{"baseline", string},
                     {"candidate", string},
                     {"view",
                      {{"type", "string"},
                       {"enum", {"overview", "cpu.hotspots"}}}},
                     {"metric", compare_metric},
                     {"percentile", {{"type", "string"}, {"enum", {"p1", "p25", "p50", "p75", "p90", "p95", "p99", "p999"}},
                                     {"description", "Compare a nearest-rank percentile of duration or memory across each whole window."}}},
                     {"sort", {{"type", "string"}, {"enum", {"delta:asc", "delta:desc",
                                      "absolute_delta:asc", "absolute_delta:desc"}},
                               {"description", "Hotspot order by signed or absolute change."}}},
                     {"histogram_bounds", histogram_bounds},
                     {"window", {{"type", "string"}, {"enum", {"common", "independent"}}}},
                     {"baseline_from_ns", decimal_string}, {"baseline_to_ns", decimal_string},
                     {"candidate_from_ns", decimal_string}, {"candidate_to_ns", decimal_string},
                     {"filter", compare_filter},
                     {"baseline_process", string},
                     {"candidate_process", string},
                     {"baseline_thread", string},
                     {"candidate_thread", string},
                     {"baseline_tid", integer(unknown_os_id - 1, 1)},
                     {"candidate_tid", integer(unknown_os_id - 1, 1)},
                     {"baseline_pid", integer(unknown_os_id - 1, 1)},
                     {"candidate_pid", integer(unknown_os_id - 1, 1)},
                     {"baseline_path_exact", filter.at("properties").at("path_exact")},
                     {"candidate_path_exact", filter.at("properties").at("path_exact")},
                     {"baseline_fd", filter.at("properties").at("fd")},
                     {"candidate_fd", filter.at("properties").at("fd")},
                     {"baseline_disk_device", filter.at("properties").at("disk_device")},
                     {"candidate_disk_device", filter.at("properties").at("disk_device")},
                     {"baseline_usb_device", decimal_string},
                     {"candidate_usb_device", decimal_string},
                     {"baseline_usb_pipe", decimal_string},
                     {"candidate_usb_pipe", decimal_string},
                     {"baseline_header_pid", integer(unknown_os_id - 1, 1)},
                     {"candidate_header_pid", integer(unknown_os_id - 1, 1)},
                     {"baseline_swap_chain", decimal_string},
                     {"candidate_swap_chain", decimal_string},
                     {"baseline_gpu_context", decimal_string},
                     {"candidate_gpu_context", decimal_string},
                     {"baseline_mm_id", integer(UINT32_MAX, 1)},
                     {"candidate_mm_id", integer(UINT32_MAX, 1)},
                     {"baseline_perf_event", integer(256, 1)},
                     {"candidate_perf_event", integer(256, 1)},
                     {"baseline_work", decimal_string},
                     {"candidate_work", decimal_string},
                     {"workload", string},
                     {"include_rows", {{"type", "boolean"},
                                       {"description", "Include structured values for the displayed rows."}}},
                     {"match",
                      {{"type", "string"}, {"enum", {"build-rva", "symbol"}}}},
                     {"weight", {{"type", "string"}, {"enum", {"samples", "period"}},
                                 {"description", "Use recorded periods for perf cpu.hotspots. Defaults to sample counts."}}},
                     {"limit", integer(500, 1)},
                     {"max_bytes", integer(max_page_bytes, 1)},
                     {"max_tokens", token_budget},
                     {"cursor", string}},
                    {"baseline", "candidate", "view"})),
    });
    return list;
}

} // namespace etl2md::mcp
