#include "../cli/options.hpp"
#include "../core/open_capture.hpp"
#include "../core/process_memory.hpp"
#include "../query/capabilities.hpp"
#include "../query/compare_plan.hpp"
#include "../query/findings.hpp"
#include "../query/grouping.hpp"
#include "../query/projection.hpp"
#include "../query/timeline.hpp"
#include "etl2md/index.hpp"
#include "etl2md/version.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <stdexcept>
#include <thread>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace etl2md {
namespace {

namespace fs = std::filesystem;
using Json = nlohmann::json;
constexpr std::string_view protocol_version = "2025-11-25";
constexpr std::size_t max_request_bytes = 64uz * 1024;
constexpr std::size_t max_open_captures = 2;
constexpr std::size_t max_pages = 1024;
constexpr std::size_t max_artifact_bytes = 128uz * 1024 * 1024;
constexpr std::array dxgkrnl_render_fields{"hContext", "hQueuePacketContext", "SubmitSequence",
                                           "ulQueueSubmitSequence", "uliSubmissionId", "uliCompletionId", "InterruptType"};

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

void validate(const Json &value, const Json &spec) {
    if (spec.contains("oneOf")) {
        std::size_t matches = 0;
        for (const auto &choice : spec.at("oneOf")) {
            try {
                validate(value, choice);
                ++matches;
            } catch (const std::invalid_argument &) {
                // Continue checking the other schema alternatives.
            }
        }
        if (matches != 1) {
            throw std::invalid_argument("argument does not match a declared form");
        }
        return;
    }
    const auto &type = spec.at("type");
    if (type == "object") {
        if (!value.is_object()) {
            throw std::invalid_argument("expected an object");
        }
        for (const auto &key : spec.at("required")) {
            if (!value.contains(key.get<std::string>())) {
                throw std::invalid_argument("missing required argument " +
                                            key.get<std::string>());
            }
        }
        const auto &properties = spec.at("properties");
        for (const auto &[key, item] : value.items()) {
            if (!properties.contains(key)) {
                throw std::invalid_argument("unexpected argument");
            }
            validate(item, properties.at(key));
        }
    } else if (type == "array") {
        if (!value.is_array() ||
            value.size() < spec.value("minItems", std::size_t{0}) ||
            value.size() > spec.at("maxItems").get<std::size_t>()) {
            throw std::invalid_argument(
                "expected an array within the declared size");
        }
        for (const auto &item : value) {
            validate(item, spec.at("items"));
        }
    } else if (type.is_array()) {
        if (!value.is_string() && !value.is_number() && !value.is_boolean()) {
            throw std::invalid_argument("expected a scalar property operand");
        }
    } else if (type == "boolean") {
        if (!value.is_boolean()) {
            throw std::invalid_argument("expected a boolean");
        }
    } else if (type == "string") {
        if (!value.is_string()) {
            throw std::invalid_argument("expected a string");
        }
        const auto &text = value.get_ref<const std::string &>();
        if (text.size() < spec.value("minLength", std::size_t{1}) ||
            text.size() > spec.value("maxLength", std::size_t{4096}) ||
            text.find('\0') != std::string::npos) {
            throw std::invalid_argument("invalid string size or embedded null");
        }
        if (spec.contains("enum") &&
            std::ranges::find(spec.at("enum"), value) ==
                spec.at("enum").end()) {
            throw std::invalid_argument(
                "value is outside the supported options");
        }
        // Decimal strings get syntax and range checked when converted to filter
        // integers.
    } else if (!value.is_number_unsigned() || value < spec.at("minimum") ||
               value > spec.at("maximum")) {
        throw std::invalid_argument(
            "expected an integer within the declared range");
    }
}

Json tool_result(std::string text, bool error = false) {
    Json result = {{"isError", error}, {"content", Json::array()}};
    auto &block = result["content"].emplace_back();
    block["type"] = "text";
    block["text"] = std::move(text);
    return result;
}

Json rpc_error(const Json &id, int code, std::string_view message) {
    return {{"jsonrpc", "2.0"},
            {"id", id},
            {"error", {{"code", code}, {"message", message}}}};
}

bool normal_path(const fs::path &path) {
#ifdef _WIN32
    const auto name = path.root_name().native();
    if (!name.empty() && (name.size() != 2 || name.back() != L':' ||
                          !path.has_root_directory())) {
        return false;
    }
#endif
    for (const auto &part : path.relative_path()) {
        const auto item = part.u8string();
        if (item == u8".." || item.find(u8':') != std::u8string::npos) {
            return false;
        }
#ifdef _WIN32
        if ((!item.empty() && item != u8"." &&
             (item.back() == u8'.' || item.back() == u8' ')) ||
            item.find_first_of(u8"*?<>|") != std::u8string::npos) {
            return false;
        }
#endif
    }
    return true;
}

bool inside(const fs::path &root, const fs::path &path) {
    const auto mismatch = std::ranges::mismatch(root, path);
    return mismatch.in1 == root.end() && mismatch.in2 != path.end();
}

fs::path resolved_path(const fs::path &path, std::error_code &error) {
#ifdef _WIN32
    // The MinGW filesystem canonicalizer can retain junction components.
    const auto opened = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (opened == INVALID_HANDLE_VALUE) {
        error = {static_cast<int>(GetLastError()), std::system_category()};
        return {};
    }
    const std::unique_ptr<void, decltype(&CloseHandle)> handle(opened, CloseHandle);
    constexpr DWORD flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    const auto capacity = GetFinalPathNameByHandleW(handle.get(), nullptr, 0, flags);
    if (capacity == 0) {
        error = {static_cast<int>(GetLastError()), std::system_category()};
        return {};
    }
    std::wstring text(capacity, L'\0');
    const auto length = GetFinalPathNameByHandleW(handle.get(), text.data(), capacity, flags);
    if (length == 0) {
        error = {static_cast<int>(GetLastError()), std::system_category()};
        return {};
    }
    if (length >= capacity || length < 7 || !text.starts_with(L"\\\\?\\") || text[5] != L':' || text[6] != L'\\') {
        error = std::make_error_code(std::errc::invalid_argument);
        return {};
    }
    text.resize(length);
    error.clear();
    return fs::path(text.substr(4));
#else
    return fs::canonical(path, error);
#endif
}

Result<fs::path> resolve_input(const fs::path &root,
                               const fs::path &requested) {
    if (!normal_path(requested)) {
        return std::unexpected("INPUT_DENIED: invalid local path");
    }
    std::error_code ec;
    auto path = resolved_path(root / requested, ec);
    if (ec || !normal_path(path) || !inside(root, path) ||
        !fs::is_regular_file(path, ec)) {
        return std::unexpected("INPUT_DENIED: capture must be a regular file "
                               "inside the input root");
    }
    return path;
}

Result<void> parse_rpc_filter(EventFilter &filter, const Json &fields) {
    for (const auto &[name, value] : fields.items()) {
        if (name == "fields") {
            filter.search_fields = value.get<std::vector<std::string>>();
            continue;
        }
        if (name == "where") {
            for (const auto &clause : value) {
                std::optional<std::string> operand;
                if (clause.contains("value")) {
                    operand = clause.at("value").dump();
                }
                auto parsed = property_predicate(
                    clause.at("field").get_ref<const std::string &>(),
                    clause.at("op").get_ref<const std::string &>(), operand);
                if (!parsed) {
                    return std::unexpected(parsed.error());
                }
                filter.where.push_back(std::move(*parsed));
            }
            continue;
        }
        const auto text =
            value.is_string() ? value.get<std::string>() : value.dump();
        if (const auto parsed = set_filter(filter, name, text); !parsed) {
            return std::unexpected(parsed.error());
        }
    }
    return {};
}

class RequestControl {
  public:
    RequestControl(Json id, bool cancellable)
        : id_(std::move(id)), cancellable_(cancellable) {}

    [[nodiscard]] const Json &id() const { return id_; }
    [[nodiscard]] std::stop_token token() const { return stop_.get_token(); }
    [[nodiscard]] bool cancellable() const { return cancellable_; }

    void cancel() {
        const std::scoped_lock lock(mutex_);
        if (cancellable_ && !committed_) {
            stop_.request_stop();
        }
    }

    // A cancelled request may still be preparing a temporary file. The
    // commit decides whether it may publish or mutate the capture table.
    bool commit() {
        const std::scoped_lock lock(mutex_);
        if (stop_.stop_requested()) {
            return false;
        }
        committed_ = true;
        return true;
    }

  private:
    Json id_;
    bool cancellable_;
    std::mutex mutex_;
    std::stop_source stop_;
    bool committed_{};
};

struct Artifacts {
    fs::path root;
    std::string folder;
    std::size_t count{};
    std::size_t bytes{};

    std::string reserve_name(std::string_view prefix) const {
        if (count >= max_pages) {
            throw std::invalid_argument(
                "BUDGET_EXCEEDED: session artifact limit reached");
        }
        return folder + "/" + std::string(prefix) + std::to_string(count + 1);
    }

    std::string next() const { return reserve_name("page-") + ".md"; }

    Result<void> publish(const std::string &relative, std::string_view text,
                         RequestControl &request) {
        if (request.token().stop_requested()) {
            return std::unexpected("CANCELLED: publication cancelled");
        }
        if (text.size() > max_artifact_bytes - bytes) {
            return std::unexpected(
                "BUDGET_EXCEEDED: session artifact byte limit reached");
        }
        const auto path = root / relative;
        std::error_code ec;
        const auto parent = resolved_path(path.parent_path(), ec);
        if (ec || parent != root / folder || fs::exists(path, ec) || ec) {
            return std::unexpected(
                "OUTPUT_WRITE_FAILED: artifact destination changed");
        }
        const auto temp = parent / ("pending-" + std::to_string(count + 1));
        if (fs::symlink_status(temp, ec).type() != fs::file_type::not_found) {
            return std::unexpected(
                "OUTPUT_WRITE_FAILED: artifact staging path occupied");
        }
        auto written = write_markdown(temp, text);
        if (written && !request.commit()) {
            written = std::unexpected("CANCELLED: publication cancelled");
        }
        if (written) {
            fs::rename(temp, path, ec);
            if (!ec) {
                ++count;
                bytes += text.size();
                return {};
            }
            written = std::unexpected(
                "OUTPUT_WRITE_FAILED: could not publish Markdown");
        }
        fs::remove(temp, ec);
        return written;
    }
};

Result<Artifacts> make_artifacts(const fs::path &root) {
    std::random_device random;
    for (int attempt = 0; attempt < 8; ++attempt) {
        const auto name = "etl2md-" + std::to_string(random()) + "-" +
                          std::to_string(random());
        std::error_code ec;
        if (fs::create_directory(root / name, ec)) {
            return Artifacts{root, name};
        }
        if (ec) {
            break;
        }
    }
    return std::unexpected(
        "OUTPUT_WRITE_FAILED: could not create session directory");
}

struct OpenCapture {
    CaptureSnapshot snapshot;
    EventPageCache pages;
    fs::path source;
    std::uintmax_t source_size{};
    fs::file_time_type source_modified{};
    fs::path local_symbols;
};

std::vector<std::string_view> capture_view_names(const CaptureSnapshot &capture) {
    std::vector<std::string_view> views;
    for (const auto view : query_views) {
        if (query_view_available(capture, view)) {
            views.push_back(view_name(view));
        }
    }
    return views;
}

std::string capture_views(const CaptureSnapshot &capture) {
    std::string text;
    for (const auto name : capture_view_names(capture)) {
        if (!text.empty()) {
            text += ", ";
        }
        text += name;
    }
    return text;
}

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

Json gpu_render_coverage(const GpuRenderCoverage &coverage) {
    return {{"completions", std::to_string(coverage.completions)},
            {"paired", std::to_string(coverage.paired)},
            {"unattributed", std::to_string(coverage.unattributed)},
            {"undecoded", std::to_string(coverage.undecoded)},
            {"omitted", std::to_string(coverage.omitted)}};
}

Json counter_coverage(const CounterCoverage &counter) {
    return {{"without_delta", std::to_string(counter.no_delta)},
            {"clipped", std::to_string(counter.clipped)},
            {"incomplete_running", std::to_string(counter.incomplete_running)}};
}

Json futex_coverage(const FutexCoverage &coverage, std::uint64_t measured) {
    return {{"attempts", std::to_string(coverage.attempts)},
            {"successful_pairs", std::to_string(measured)},
            {"unknown_entries", std::to_string(coverage.unknown_entries)},
            {"other_returns", std::to_string(coverage.other_returns)},
            {"unknown_returns", std::to_string(coverage.unknown_returns)},
            {"unpaired", std::to_string(coverage.unpaired)}, {"pairing_censored", coverage.pairing_censored}};
}

Json futex_wait_summary(const FutexFinding &wait) {
    return {{"entry_ns", std::to_string(wait.first.ns)}, {"return_ns", std::to_string(wait.last.ns)},
            {"duration_ns", std::to_string(wait.last.ns - wait.first.ns)},
            {"header_pid", wait.pid}, {"header_tid", wait.tid}, {"address", std::to_string(wait.address)},
            {"scheduler_tid", wait.scheduler_tid ? Json(wait.scheduler_tid) : Json(nullptr)},
            {"entry_evidence", "E" + std::to_string(wait.first.sequence)},
            {"evidence", "E" + std::to_string(wait.last.sequence)}};
}

Json usb_failure_coverage(const UsbIndex &usb, const FindingsSummary &summary) {
    return {{"failed_completions", std::to_string(summary.usb_failed_completions)},
            {"decoded_completions", std::to_string(summary.observations)},
            {"capture_undecoded", std::to_string(usb.undecoded())},
            {"capture_omitted", std::to_string(usb.omitted())}};
}

Json cpu_function_coverage(const CaptureSnapshot &capture, const FindingsSummary &summary,
                           const std::optional<FunctionRow> &leader) {
    Json result = {{"selected_samples", std::to_string(summary.observations)},
                   {"symbolized_samples", std::to_string(summary.symbolized_samples)},
                   {"leader", nullptr}};
    if (leader) {
        const auto *symbol = leader->sample_symbol(capture);
        result["leader"] = {{"name", symbol ? Json(symbol->name) : Json(nullptr)},
                            {"module", "M" + std::to_string(leader->location.module)},
                            {"function_rva", leader->location.rva},
                            {"samples", std::to_string(leader->count)},
                            {"samples_with_source_lines", std::to_string(leader->samples_with_source_lines)},
                            {"evidence", "E" + std::to_string(leader->evidence)}};
    }
    return result;
}

Json decimal_strings(std::span<const std::uint64_t> values) {
    auto result = Json::array();
    for (const auto value : values) {
        result.push_back(std::to_string(value));
    }
    return result;
}

Result<std::vector<std::uint64_t>> parse_histogram_bounds(const Json &bounds) {
    std::vector<std::uint64_t> result;
    result.reserve(bounds.size());
    for (const auto &value : bounds) {
        const auto bound = decimal<std::uint64_t>(value.get_ref<const std::string &>());
        if (!bound) {
            return std::unexpected(bound.error());
        }
        result.push_back(*bound);
    }
    return result;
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

Json perf_recording(const PerfRecording *recording) {
    if (!recording) {
        return nullptr;
    }
    auto scope = Json::array();
    for (const auto &[flag, name] : PerfRecording::scope_flags) {
        if ((recording->scope & flag) != 0) {
            scope.push_back(name);
        }
    }
    return {{"mode", recording->frequency ? "frequency" : "period"},
            {"target", std::to_string(recording->target)}, {"scope_flags", std::move(scope)},
            {"config1", std::to_string(recording->config1)},
            {"config2", std::to_string(recording->config2)},
            {"config3", std::to_string(recording->config3)}};
}

Json perf_metric_row(const PerfMetric &metric, std::size_t id) {
    Json row = {
        {"perf_event", id},
        {"name", metric.name},
        {"type", metric.type},
        {"config", std::to_string(metric.config)},
        {"cpu_samples", metric.samples},
        {"recording", perf_recording(metric.recording ? &*metric.recording : nullptr)},
    };
    if (metric.has_period() && metric.samples != 0) {
        row["sampled_period_unit"] = metric.period_unit();
        row["sampled_period_source"] = metric.records_period() ? "sample" : "fixed_attribute";
    }
    if (is_perf_file_entry(metric)) {
        row["file_io_entry"] = true;
    }
    if (metric.timed_stat_deltas != 0) {
        row["timed_stat_deltas"] = std::to_string(metric.timed_stat_deltas);
        row["stat_delta_unit"] = metric.stat_unit();
    }
    return row;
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

Json projection_names(std::span<const QueryMeasure> measures) {
    auto names = Json::array();
    for (const auto measure : measures) {
        names.push_back(query_measure_name(measure));
    }
    return names;
}

std::optional<Json> scheduler_group_detail(const Json &args, const QuerySpec &spec,
                                           const SchedulerGroupScope &scope) {
    auto filter = args.value("filter", Json::object());
    if (scope.process) {
        filter["process"] = "P" + std::to_string(*scope.process);
    }
    if (scope.thread) {
        filter["thread"] = "T" + std::to_string(*scope.thread);
    }
    if (scope.tid) {
        filter["tid"] = *scope.tid;
    }
    if (scope.cpu) {
        filter["cpu"] = *scope.cpu;
    }
    if (scope.bucket_start) {
        const auto start = *scope.bucket_start;
        const auto end = start + std::min(*spec.bucket_ns, unknown_time - start);
        filter["from_ns"] = std::to_string(std::max(start, spec.filter.from_ns.value_or(start)));
        if (const auto to = std::min(end, spec.filter.to_ns.value_or(end)); to != unknown_time) {
            filter["to_ns"] = std::to_string(to);
        }
    }
    const auto constrain_cpu = [&](const char *field, const std::optional<std::uint16_t> &cpu) {
        if (cpu) {
            auto &where = filter["where"];
            const Json predicate = {{"field", field}, {"op", "eq"}, {"value", *cpu}};
            if (std::ranges::find(where, predicate) == where.end()) {
                where.push_back(predicate);
            }
        }
    };
    constrain_cpu("orig_cpu", scope.from_cpu);
    constrain_cpu(spec.view == View::scheduler_wakeups ? "target_cpu" : "dest_cpu", scope.to_cpu);
    if (filter.contains("where") && filter["where"].size() > 32) {
        return std::nullopt;
    }
    Json detail = {{"capture", args.at("capture")}, {"view", view_name(spec.view)},
                   {"filter", std::move(filter)}, {"sort", "time_asc"}, {"limit", 10},
                   {"max_bytes", spec.max_bytes}};
    if (spec.max_tokens) {
        detail["max_tokens"] = *spec.max_tokens;
    }
    return detail;
}

Json present_capture_coverage(const CaptureSnapshot &capture) {
    const auto &coverage = capture.presents().coverage();
    return {{"starts", std::to_string(coverage.starts)}, {"tests", std::to_string(coverage.tests)},
            {"unusable", std::to_string(coverage.unusable)}, {"omitted", std::to_string(coverage.omitted)},
            {"intervals", std::to_string(coverage.intervals)},
            {"unverified_intervals", std::to_string(coverage.unverified_intervals)}};
}

Json blocked_capture_coverage(const CaptureSnapshot &capture) {
    auto result = Json::object();
    for (const auto &[field, value] : query_view_capabilities(capture, View::scheduler_blocked).coverage) {
        result[field] = std::to_string(value);
    }
    return result;
}

struct ScheduledHotspotScope {
    Json filter;
    bool has_symbols;
};

std::optional<ScheduledHotspotScope> scheduled_hotspot_scope(const CaptureSnapshot &capture, const TimelineRow &bucket,
                                                             std::stop_token stop) {
    if (!bucket.longest_busy_interval || capture.profile_samples() == 0) {
        return std::nullopt;
    }
    const auto &interval = capture.scheduler().intervals()[*bucket.longest_busy_interval];
    if (interval.first.sequence != bucket.rank_request || interval.last.sequence != bucket.rank_evidence) {
        return std::nullopt;
    }
    // At the switch timestamp, a sample can precede the incoming thread.
    const auto from = std::max(bucket.start, interval.first.ns + 1);
    const auto to = std::min(bucket.end, interval.last.ns);
    const auto events = capture.events();
    const bool perf = capture.metadata().source == CaptureSource::perf;
    std::uint32_t sample_tid = interval.tid;
    std::optional<std::uint32_t> sample_pid;
    if (perf) {
        const auto switched = std::ranges::lower_bound(events, interval.last, {}, [](const Event &event) {
            return EventTime{event.time_ns, event.sequence};
        });
        if (switched == events.end() || switched->sequence != interval.last.sequence || switched->cpu != interval.cpu ||
            switched->header_tid == 0 || switched->header_tid == unknown_os_id ||
            switched->header_pid == 0 || switched->header_pid == unknown_os_id) {
            return std::nullopt;
        }
        // The switch-out emitter identifies the outgoing thread in the sample header's namespace.
        const auto properties = capture.properties(*switched);
        const auto emitter = std::ranges::find_if(properties, [&](const Property &property) {
            if (capture.property_name(property) != "common_pid") {
                return false;
            }
            const auto *signed_id = std::get_if<std::int64_t>(&property.value);
            const auto *unsigned_id = std::get_if<std::uint64_t>(&property.value);
            return (signed_id && *signed_id == interval.tid) || (unsigned_id && *unsigned_id == interval.tid);
        });
        if (emitter == properties.end()) {
            return std::nullopt;
        }
        sample_tid = switched->header_tid;
        sample_pid = switched->header_pid;
    }

    const auto indices = capture.profile_event_indices();
    const auto sample_time = [&](std::size_t index) { return events[index].time_ns; };
    struct Samples {
        std::size_t count{};
        bool has_symbols{};
    };
    std::map<std::uint32_t, Samples> counts;
    for (auto it = std::ranges::lower_bound(indices, from, {}, sample_time);
         it != indices.end() && sample_time(*it) < to; ++it) {
        if (stop.stop_requested()) {
            return std::nullopt;
        }
        const auto &sample = events[*it];
        if (sample.cpu == interval.cpu && sample.sample.thread_id == sample_tid &&
            (!sample_pid || sample.header_pid == *sample_pid) &&
            (!perf || capture.perf_metric(sample.source_event))) {
            auto &selection = counts[perf ? sample.source_event : 0];
            ++selection.count;
            if (const auto &symbols = capture.symbols(); symbols && !selection.has_symbols) {
                const auto ip = sample.sample.instruction_pointer;
                selection.has_symbols = symbols->at(capture.symbol_address(sample, ip)) != nullptr;
            }
        }
    }
    if (counts.empty()) {
        return std::nullopt;
    }
    Json filter = {{"cpu", interval.cpu}, {"sample_tid", sample_tid},
                   {"from_ns", std::to_string(from)}, {"to_ns", std::to_string(to)}};
    const auto leading = std::ranges::max_element(counts, {}, [](const auto &item) { return item.second.count; });
    if (sample_pid) {
        filter["header_pid"] = *sample_pid;
        filter["perf_event"] = leading->first;
    }
    return ScheduledHotspotScope{std::move(filter), leading->second.has_symbols};
}

void append_inspected_symbol(Json &value, const ResolvedSymbol &symbol) {
    value["function"] = symbol.name;
    if (!symbol.file.empty() && symbol.line != 0) {
        value["source"] = {{"file", symbol.file}, {"line", symbol.line}};
    }
}

Json inspected_event(const CaptureSnapshot &capture, const Event &event, std::size_t depth) {
    Json result = {{"id", "E" + std::to_string(event.sequence)},
                   {"event_id", event.event_id},
                   {"time_ns", event.time_ns == unknown_time ? Json(nullptr) : Json(std::to_string(event.time_ns))}};
    const auto context = capture.context(event);
    if (context.process != 0) {
        result["process"] = "P" + std::to_string(context.process);
    }
    if (context.thread != 0) {
        result["thread"] = "T" + std::to_string(context.thread);
    }
    if (const auto *link = capture.stacks().for_sample(event.sequence); link && link->stack != 0) {
        result["stack"] = "S" + std::to_string(link->stack);
    }
    if (capture.perf_metric(event.source_event)) {
        result["perf_event"] = event.source_event;
    }
    if (const auto *path = capture.switch_out_path(event.sequence)) {
        auto frames = Json::array();
        auto resolved = Json::array();
        const auto shown = std::min(depth, path->frames.size());
        for (std::size_t index = 0; index < shown; ++index) {
            const auto address = path->frames[index];
            frames.push_back(std::to_string(address));
            if (const auto &symbols = capture.symbols(); symbols && path->first_sample_ns != unknown_time) {
                const auto key = capture.symbol_address(*path, address);
                if (const auto *symbol = symbols->at(key)) {
                    Json value = {{"index", index}, {"module", "M" + std::to_string(key.module)},
                                  {"mapping_offset", std::to_string(key.rva)}};
                    append_inspected_symbol(value, *symbol);
                    if (!symbol->outer_file.empty() && symbol->outer_line != 0) {
                        if (value.contains("source")) {
                            value["inline_source"] = value.at("source");
                        }
                        value["source"] = {{"file", symbol->outer_file}, {"line", symbol->outer_line}};
                    }
                    resolved.push_back(std::move(value));
                }
            }
        }
        result["switch_out_callchain"] = {{"frames", std::move(frames)},
                                         {"total_frames", path->frames.size()}};
        if (!resolved.empty()) {
            result["switch_out_callchain"]["resolved_frames"] = std::move(resolved);
        }
    }
    if (event.profile_state != ProfileState::decoded) {
        return result;
    }

    const auto ip = event.sample.instruction_pointer;
    Json sample = {{"instruction_pointer", std::to_string(ip)}};
    if (const auto period = capture.perf_period(event)) {
        sample["period"] = std::to_string(*period);
    }
    const auto module_id = capture.module_for(event, ip);
    if (const auto *module = capture.modules().by_id(module_id)) {
        const auto &image = module->image;
        sample["module"] = {{"id", "M" + std::to_string(module_id)}, {"path", image.path},
                            {"mapping_offset", std::to_string(ip - image.base)}};
        if (!image.build_id.empty()) {
            sample["module"]["build_id"] = image.build_id;
        }
    }
    if (const auto &symbols = capture.symbols()) {
        const auto key = capture.symbol_address(event, ip);
        if (const auto *symbol = symbols->at(key)) {
            append_inspected_symbol(sample, *symbol);
        }
    }
    result["sample"] = std::move(sample);
    return result;
}

class Session {
  public:
    Session(fs::path input, Artifacts artifacts, fs::path symbols)
        : input_(std::move(input)), artifacts_(std::move(artifacts)),
          symbol_root_(std::move(symbols)) {}

    Json dispatch(const Json &message, RequestControl &request) {
        if (!message.is_object()) {
            return rpc_error(nullptr, -32600, "Invalid Request");
        }
        const auto id = message.value("id", Json(nullptr));
        const bool notification = !message.contains("id");
        if (message.value("jsonrpc", Json()) != "2.0" ||
            !message.contains("method") || !message.at("method").is_string() ||
            (!notification && !id.is_string() && !id.is_number_integer())) {
            return rpc_error(nullptr, -32600, "Invalid Request");
        }
        const auto &method =
            message.at("method").get_ref<const std::string &>();
        if (notification) {
            if (method == "notifications/initialized" && negotiated_) {
                initialized_ = true;
            }
            return nullptr;
        }
        const auto result = [&](Json value) -> Json {
            Json envelope = {{"jsonrpc", "2.0"}, {"id", id}};
            envelope["result"] = std::move(value);
            return envelope;
        };
        static const auto empty_object = Json::object();
        const auto params_it = message.find("params");
        const auto &params =
            params_it == message.end() ? empty_object : *params_it;
        if (!params.is_object()) {
            return rpc_error(id, -32602, "Invalid params");
        }
        if (method == "initialize") {
            if (negotiated_ || !params.contains("protocolVersion") ||
                !params.at("protocolVersion").is_string() ||
                !params.contains("clientInfo") ||
                !params.at("clientInfo").is_object() ||
                !params.contains("capabilities") ||
                !params.at("capabilities").is_object()) {
                return rpc_error(id, -32602, "Invalid initialize params");
            }
            negotiated_ = true;
            return result(
                {{"protocolVersion", protocol_version},
                 {"capabilities", {{"tools", Json::object()}}},
                 {"serverInfo", {{"name", "etl2md"}, {"version", version()}}}});
        }
        if (method == "ping") {
            return result(Json::object());
        }
        if (!initialized_) {
            return rpc_error(id, -32002, "Server has not been initialized");
        }
        if (method == "tools/list") {
            return result({{"tools", tools()}});
        }
        if (method == "tools/call") {
            const auto name = params.value("name", Json());
            const auto entry =
                std::ranges::find_if(tools(), [&](const Json &entry) {
                    return entry.at("name") == name;
                });
            if (entry == tools().end()) {
                return rpc_error(id, -32602, "Unknown tool");
            }
            const auto arguments = params.find("arguments");
            const auto &args =
                arguments == params.end() ? empty_object : *arguments;
            try {
                validate(args, entry->at("inputSchema"));
                Json structured;
                auto response = call(name.get_ref<const std::string &>(), args,
                                     request, structured);
                if (!response) {
                    return result(
                        tool_result(std::move(response.error()), true));
                }
                auto payload = tool_result(std::move(*response));
                if (!structured.is_null()) {
                    payload["structuredContent"] = std::move(structured);
                }
                return result(std::move(payload));
            } catch (const std::invalid_argument &error) {
                return result(tool_result(error.what(), true));
            } catch (const std::exception &) {
                return result(
                    tool_result("INTERNAL_ERROR: operation failed", true));
            }
        }
        return rpc_error(id, -32601, "Method not found");
    }

  private:
    Result<std::string> call(std::string_view name, const Json &args,
                             RequestControl &request, Json &structured) {
        const auto stop = request.token();
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: request cancelled");
        }
        if (name == "open_capture") {
            if (captures_.size() >= max_open_captures) {
                return std::unexpected(
                    "BUDGET_EXCEEDED: close a capture before opening another");
            }
            const auto path = resolve_input(
                input_,
                utf8_path(args.at("path").get_ref<const std::string &>()));
            if (!path) {
                return std::unexpected(path.error());
            }
            std::error_code source_error;
            const auto source_size = fs::file_size(*path, source_error);
            if (source_error) {
                return std::unexpected("INPUT_ERROR: cannot read capture size");
            }
            const auto source_modified = fs::last_write_time(*path, source_error);
            if (source_error) {
                return std::unexpected("INPUT_ERROR: cannot read capture timestamp");
            }
            const auto mode = args.value("symbols", symbol_root_.empty()
                                                        ? std::string("none")
                                                        : std::string("local"));
            if (mode == "local" && symbol_root_.empty()) {
                return std::unexpected(
                    "SYMBOL_INPUT: server has no local symbol root");
            }
            auto requested_symbols = symbol_root_;
            if (args.contains("symbol_subdir")) {
                const auto directory = utf8_path(
                    args.at("symbol_subdir").get_ref<const std::string &>());
                if (mode != "local" || directory.has_root_path() ||
                    !normal_path(directory)) {
                    return std::unexpected("SYMBOL_INPUT: expected a relative "
                                           "directory under the symbol root");
                }
                std::error_code ec;
                const auto root = resolved_path(symbol_root_, ec);
                if (ec) {
                    return std::unexpected(
                        "SYMBOL_INPUT: symbol root is unavailable");
                }
                requested_symbols = resolved_path(root / directory, ec);
                if (ec || !inside(root, requested_symbols) ||
                    !fs::is_directory(requested_symbols, ec)) {
                    return std::unexpected("SYMBOL_INPUT: symbol directory "
                                           "must be inside the symbol root");
                }
            }
            const auto storage = args.value("storage", std::string("memory"));
            const auto backing = storage == "disk" ? EventBacking::disk : EventBacking::memory;
            auto capture = [&]() -> Result<CaptureSnapshot> {
                if (!args.contains("index")) {
                    return open_capture_file(*path, backing, stop);
                }
                const auto index = resolve_input(
                    input_,
                    utf8_path(args.at("index").get_ref<const std::string &>()));
                if (!index) {
                    return std::unexpected(index.error());
                }
                return open_index(*index, *path, stop, backing);
            }();
            if (!capture) {
                return std::unexpected(std::move(capture.error()));
            }
            if (mode == "local" &&
                (args.contains("symbols") ||
                 capture->metadata().source == CaptureSource::etl)) {
                if (const auto loaded =
                        capture->load_local_symbols(requested_symbols, stop);
                    !loaded) {
                    return std::unexpected(loaded.error());
                }
            }
            auto handle = "C" + std::to_string(last_capture_ + 1);
            auto description = "Capture: " + handle + "\nRevision: " +
                               std::string(capture->revision()) +
                               "\nRetained event headers: " +
                               std::to_string(capture->events().size()) +
                               "\nViews: " + capture_views(*capture) + "\n";
            structured = {{"capture", handle}, {"revision", capture->revision()}, {"storage", storage},
                          {"source", capture->metadata().source == CaptureSource::perf ? "perf" : "etl"},
                          {"input_mode", args.contains("index") ? "verified_index"
                                         : is_capture_index(*path) ? "standalone_index" : "raw"}};
            if (!request.commit()) {
                return std::unexpected("CANCELLED: opening capture cancelled");
            }
            captures_.emplace(std::move(handle),
                              OpenCapture{std::move(*capture), {},
                                  utf8_path(args.at("path").get_ref<const std::string &>()), source_size, source_modified,
                                  mode == "local" ? requested_symbols : fs::path{}});
            ++last_capture_;
            return description;
        }

        if (name == "compare") {
            return compare(args, request, structured);
        }
        const auto &handle = args.at("capture").get_ref<const std::string &>();
        const auto capture = captures_.find(handle);
        if (capture == captures_.end()) {
            return std::unexpected(
                "CAPTURE_NOT_FOUND: capture is not open in this session");
        }
        if (name == "close_capture") {
            if (!request.commit()) {
                return std::unexpected("CANCELLED: closing capture cancelled");
            }
            captures_.erase(capture);
            return "Closed " + handle;
        }
        const auto &snapshot = capture->second.snapshot;
        auto &pages = capture->second.pages;
        if (name == "describe") {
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
            const auto relative = artifacts_.reserve_name("export-");
            const auto destination = artifacts_.root / relative;
            std::error_code ec;
            if (resolved_path(destination.parent_path(), ec) !=
                    artifacts_.root / artifacts_.folder ||
                ec) {
                return std::unexpected(
                    "OUTPUT_WRITE_FAILED: artifact destination changed");
            }
            auto bundle = export_events(
                snapshot, spec, destination, args.value("headers_only", false),
                relative, max_artifact_bytes - artifacts_.bytes, &pages, stop,
                [&] { return request.commit(); });
            if (!bundle) {
                return std::unexpected(std::move(bundle.error()));
            }
            ++artifacts_.count;
            artifacts_.bytes += bundle->bytes;
            return std::move(bundle->index);
        }
        const auto path = artifacts_.next();
        if (name == "inspect" && args.value("request_stack", false)) {
            const auto source = resolve_input(input_, capture->second.source);
            if (!source) {
                return std::unexpected(source.error());
            }
            std::error_code ec;
            const auto unchanged = [&] {
                return fs::file_size(*source, ec) == capture->second.source_size && !ec &&
                       fs::last_write_time(*source, ec) == capture->second.source_modified && !ec;
            };
            if (!unchanged()) {
                return std::unexpected("INPUT_CHANGED: reopen the source capture before inspecting stacks");
            }
            auto stack = inspect_request_stack(snapshot, *source, spec, path, stop, capture->second.local_symbols);
            if (!stack) {
                return std::unexpected(std::move(stack.error()));
            }
            if (!unchanged()) {
                return std::unexpected("INPUT_CHANGED: source changed during stack lookup");
            }
            auto followups = Json::array();
            const auto inspect = [&](std::string id) {
                followups.push_back({{"tool", "inspect"},
                                     {"arguments", {{"capture", handle}, {"id", std::move(id)}}}});
            };
            if (stack->suggested_module) {
                inspect("M" + std::to_string(stack->suggested_module));
            }
            const auto evidence = "E" + std::to_string(stack->stackwalk);
            inspect(evidence);
            structured = {{"artifact", path}, {"revision", snapshot.revision()}, {"id", args["id"]},
                          {"stackwalk", evidence}, {"frames", stack->frames}, {"returned_frames", stack->returned},
                          {"resolved_frames", stack->resolved}, {"source_frames", stack->source_frames}};
            for (const auto &[field, event] : {std::pair{"cache_definition", stack->definition},
                                              {"user_stackwalk", stack->user_stackwalk},
                                              {"user_cache_definition", stack->user_definition}}) {
                if (event) {
                    auto id = "E" + std::to_string(event);
                    inspect(id);
                    structured[field] = std::move(id);
                }
            }
            if (stack->fragment) {
                structured["fragment"] = true;
            }
            if (stack->switch_in) {
                structured["switch_in"] = args["id"];
            }
            structured["followups"] = std::move(followups);
            if (args.value("include_event", false)) {
                structured["event"] = inspected_event(snapshot, stack->event, spec.max_depth);
            }
            return publish(path, std::move(stack->text), request);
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
            structured = {
                {"artifact", path},
                {"revision", snapshot.revision()},
                {"matched_count", plan->matched_items},
                {"returned_count", page->returned},
                {"has_more", !page->next_cursor.empty()},
                {"undecidable_count", spec.view == View::diagnose ? Json(nullptr) :
                    Json(plan->undecidable_events + plan->status_undecidable_events)},
                {"unresolved_identity_count", spec.view == View::diagnose ? Json(nullptr) : Json(plan->unresolved_context_events)},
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
            if (!page->next_cursor.empty()) {
                structured["next_cursor"] = page->next_cursor;
            }
            if (spec.filter.file_status || spec.filter.disk_status) {
                structured["status_undecidable_count"] = plan->status_undecidable_events;
            }
            if (spec.view == View::cpu_functions && spec.sort == QuerySort::period_desc) {
                structured["function_period_coverage"] = {
                    {"selected_samples", std::to_string(plan->matched_samples)},
                    {"known_periods", std::to_string(plan->known_period_samples)},
                    {"period", plan->known_period_samples ? Json(std::to_string(plan->selected_period)) : Json(nullptr)}};
            }
            if (plan->findings && plan->findings->counter) {
                structured["counter_coverage"] = counter_coverage(*plan->findings->counter);
                structured["counter_coverage"]["observations"] = std::to_string(plan->findings->observations);
                structured["counter_coverage"]["candidates"] = std::to_string(plan->findings->candidates);
            }
            if (plan->findings && plan->findings->futex) {
                structured["futex_coverage"] = futex_coverage(*plan->findings->futex, plan->findings->observations);
                if (plan->longest_futex_wait) {
                    structured["longest_futex_wait"] = futex_wait_summary(*plan->longest_futex_wait);
                }
            }
            if (const auto &coverage = plan->futex_timeline_coverage) {
                const auto measured = coverage->attempts - coverage->unpaired -
                                      coverage->other_returns - coverage->unknown_returns;
                structured["futex_coverage"] = futex_coverage(*coverage, measured);
            }
            if (spec.view == View::timeline) {
                const auto metric = spec.metric.value_or(TimelineMetric::events);
                structured["timeline_unit"] = timeline_unit(snapshot, metric, spec.filter.perf_event);
            }
            if (plan->findings && spec.rule == FindingRule::usb_failures) {
                structured["usb_failure_coverage"] = usb_failure_coverage(snapshot.usb(), *plan->findings);
            }
            if (plan->findings && spec.rule == FindingRule::cpu_function_share) {
                structured["cpu_function_coverage"] = cpu_function_coverage(
                    snapshot, *plan->findings, plan->leading_resolved_function);
            }
            if (const auto &summary = plan->offcpu_summary) {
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
            if (include_rows) {
                auto rows = Json::array();
                for (const auto &item : std::span(plan->items).first(page->returned)) {
                    if (request.token().stop_requested()) {
                        return std::unexpected("CANCELLED: query cancelled");
                    }
                    if (const auto *metric = std::get_if<PerfMetricRow>(&item)) {
                        rows.push_back(perf_metric_row(*snapshot.perf_metric(metric->id), metric->id));
                    } else {
                        rows.push_back(projected_row(item, spec, *plan));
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
                structured["source_line_coverage"] = {{"observed", std::to_string(plan->samples_with_source_lines)},
                                                       {"selected", std::to_string(plan->matched_samples)}};
            }
            if (spec.view == View::usb_io || spec.view == View::file_io ||
                spec.view == View::disk_io) {
                structured["selected_operations"] = plan->selected_operations;
            }
            if (spec.view == View::file_io && snapshot.metadata().source == CaptureSource::perf) {
                const auto request_total = [](const FileRequestTotal &total) {
                    return Json{{"bytes", total.known == 0 || total.wraps != 0
                                              ? Json(nullptr) : Json(std::to_string(total.bytes))},
                                {"known_operations", total.known}, {"overflow", total.wraps != 0}};
                };
                structured["requested_bytes"] = {
                    {"read", request_total(plan->file_summary.requested_read)},
                    {"write", request_total(plan->file_summary.requested_written)}};
            }
            if (!spec.group_by.empty() && spec.view != View::timeline) {
                structured["group_coverage"] = {
                    {"selected_records", plan->grouped_records},
                    {"represented_records", page->grouped_records},
                    {"matched_groups", plan->group_coverage.matched_groups},
                    {"returned_groups", page->returned},
                };
                if (reports_group_coverage(spec)) {
                    auto &coverage = structured["group_coverage"];
                    const auto &summary = plan->group_coverage;
                    const auto through = summary.prefix_weight + page->grouped_weight;
                    const auto share = [&](std::uint64_t weight) -> Json {
                        return summary.weight == 0 ? Json(nullptr)
                            : Json(coverage_share(weight, summary.weight) / 100.0);
                    };
                    coverage["measure"] = coverage_measure_name(spec.coverage.measure());
                    coverage["eligible_groups"] = plan->matched_items;
                    coverage["omitted_groups"] = summary.matched_groups - page->returned;
                    coverage["policy_excluded_groups"] = summary.matched_groups - plan->matched_items;
                    coverage["known_values"] = summary.known_values;
                    coverage["unknown_values"] = plan->grouped_records - summary.known_values;
                    coverage["selected_weight"] = std::to_string(summary.weight);
                    coverage["displayed_weight"] = std::to_string(page->grouped_weight);
                    coverage["weight_through_page"] = std::to_string(through);
                    coverage["displayed_share"] = share(page->grouped_weight);
                    coverage["omitted_share"] = share(summary.weight - page->grouped_weight);
                    coverage["share_unit"] = "percent";
                    coverage["truncated"] = !page->next_cursor.empty();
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
            auto followups = Json::array();
            const auto rss_summary = [](const RssFinding &growth, TimelineMetric metric) {
                return Json{{"metric", timeline_metric_name(metric)}, {"process", "P" + std::to_string(growth.process)},
                            {"mm_id", growth.mm_id}, {"perf_event", growth.perf_event},
                            {"from_ns", std::to_string(growth.first.ns)},
                            {"peak_ns", std::to_string(growth.last.ns)},
                            {"low_bytes", std::to_string(growth.low_bytes)},
                            {"peak_bytes", std::to_string(growth.peak_bytes)},
                            {"growth_bytes", std::to_string(growth.growth_bytes())},
                            {"observations", std::to_string(growth.observations)},
                            {"low_evidence", "E" + std::to_string(growth.first.sequence)},
                            {"evidence", "E" + std::to_string(growth.last.sequence)}};
            };
            const auto present_summary = [](const PresentFinding &spike) {
                Json summary = {{"from_ns", std::to_string(spike.first.ns)},
                            {"to_ns", std::to_string(spike.last.ns)},
                            {"interval_ns", std::to_string(spike.last.ns - spike.first.ns)},
                            {"header_pid", spike.pid},
                            {"process", spike.process ? Json("P" + std::to_string(spike.process)) : Json(nullptr)},
                            {"swap_chain", std::to_string(spike.swap_chain)},
                            {"observations", std::to_string(spike.observations)},
                            {"previous_present_evidence", "E" + std::to_string(spike.first.sequence)},
                            {"evidence", "E" + std::to_string(spike.last.sequence)}};
                if (spike.median_ns) {
                    summary["median_ns"] = std::to_string(spike.median_ns);
                    summary["threshold_ns"] = spike.relative_threshold_ns
                        ? Json(std::to_string(*spike.relative_threshold_ns)) : Json(nullptr);
                }
                return summary;
            };
            const auto present_scope = [](const PresentFinding &spike) {
                Json filter = {{"from_ns", std::to_string(spike.first.ns)},
                               {"to_ns", std::to_string(spike.last.ns)}, {"header_pid", spike.pid}};
                if (spike.process) {
                    filter["process"] = "P" + std::to_string(spike.process);
                }
                return filter;
            };
            const auto add_gpu_overlap = [&](const PresentFinding &spike) {
                if (!timeline_metric_available(snapshot, TimelineMetric::dxgkrnl_render_active_ns)) {
                    return;
                }
                Json overlap = {{"capture", handle}, {"view", "timeline"}, {"filter", present_scope(spike)},
                                {"options", {{"metric", "dxgkrnl.dma.render.active.ns"},
                                             {"bucket_ns", std::to_string(spike.last.ns)}}},
                                {"metrics", {"sum", "active_percent"}}, {"limit", 1},
                                {"max_bytes", spec.max_bytes}};
                if (spec.max_tokens) {
                    overlap["max_tokens"] = *spec.max_tokens;
                }
                followups.push_back({{"tool", "query"}, {"arguments", std::move(overlap)}});
            };
            const auto add_function_lines = [&](SymbolAddress function, Json filter, bool by_period = false) {
                filter["module"] = "M" + std::to_string(function.module);
                filter["function_rva"] = function.rva;
                Json detail = {{"capture", handle}, {"view", "cpu.hotspots"}, {"filter", std::move(filter)},
                               {"group_by", {"source_line"}}, {"metrics", {"samples", "share"}},
                               {"sort", "count_desc"}, {"include_rows", true}, {"limit", 5}, {"max_bytes", spec.max_bytes}};
                if (by_period) {
                    detail["metrics"] = {"samples", "period", "share"};
                    detail["options"] = {{"coverage_by", "period"}};
                    detail["sort"] = "period_desc";
                }
                if (spec.max_tokens) {
                    detail["max_tokens"] = *spec.max_tokens;
                }
                followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)},
                                     {"description", "Rank the sampled source lines in this function."}});
            };
            if (plan->relative_present_peak) {
                structured["relative_present_peak"] = present_summary(*plan->relative_present_peak);
            }
            if (page->returned != 0) {
                auto next = query_followup(*plan);
                std::optional<std::array<std::uint64_t, 4>> dispersion_events;
                if (const auto *function = std::get_if<FunctionRow>(&plan->items.front());
                    function && function->samples_with_source_lines != 0) {
                    add_function_lines(function->location, args.value("filter", Json::object()),
                                       spec.sort == QuerySort::period_desc);
                }
                if (const auto *group = std::get_if<GroupRow>(&plan->items.front());
                    group && group->function && group->samples_with_source_lines != 0) {
                    const bool by_period = spec.sort == QuerySort::period_desc ||
                        (!spec.sort_keys.empty() && spec.sort_keys.front().field == GroupSortField::period);
                    add_function_lines(*group->function, args.value("filter", Json::object()), by_period);
                }
                if (const auto *metric_row = std::get_if<PerfMetricRow>(&plan->items.front())) {
                    const auto &metric = *snapshot.perf_metric(metric_row->id);
                    if (metric.samples != 0) {
                        followups.push_back({{"tool", "describe"}, {"arguments", {
                            {"capture", handle}, {"view", "cpu.hotspots"}, {"perf_event", metric_row->id}}}});
                    }
                    if (metric.timed_stat_deltas != 0) {
                        followups.push_back({{"tool", "describe"}, {"arguments", {
                            {"capture", handle}, {"view", "timeline"},
                            {"metric", "perf.stat.delta"}, {"perf_event", metric_row->id}}}});
                    }
                }
                if (spec.view == View::diagnose) {
                    auto diagnosis = Json::array();
                    for (std::size_t i = 0; i < page->returned; ++i) {
                        const auto &row = std::get<DiagnosisRow>(plan->items[i]);
                        const bool measured = row.state != DiagnosisState::missing &&
                                              row.state != DiagnosisState::metric_needed;
                        diagnosis.push_back({
                            {"rule", finding_rule_name(row.rule)},
                            {"state", diagnosis_state_name(row.state)},
                            {"unit", finding_rule_unit(row.rule)},
                            {"threshold", std::to_string(row.summary.threshold)},
                            {"minimum", std::to_string(row.summary.minimum)},
                            {"observations", measured ? Json(std::to_string(row.summary.observations)) : Json(nullptr)},
                            {"matches", measured ? Json(row.matches) : Json(nullptr)},
                            {"unresolved_identity_count", measured ? Json(row.unresolved_identity_count) : Json(nullptr)},
                            {"undecidable_count", measured ? Json(row.undecidable_count) : Json(nullptr)},
                            {"measurement", nullptr},
                            {"evidence", row.evidence ? Json("E" + std::to_string(row.evidence)) : Json(nullptr)}});
                        if (const auto *integer = std::get_if<std::uint64_t>(&row.measurement)) {
                            diagnosis.back()["measurement"] = std::to_string(*integer);
                        } else if (const auto *decimal = std::get_if<double>(&row.measurement)) {
                            diagnosis.back()["measurement"] = *decimal;
                        }
                        if (row.present_spike) {
                            const bool relative = row.rule == FindingRule::dxgi_relative_spike;
                            diagnosis.back()[relative ? "relative_present_peak" : "present_spike"] =
                                present_summary(*row.present_spike);
                            if (row.state == DiagnosisState::observation) {
                                add_gpu_overlap(*row.present_spike);
                            } else if (relative && row.summary.window.from < row.summary.window.to) {
                                const auto &peak = *row.present_spike;
                                auto filter = present_scope(peak);
                                filter["from_ns"] = std::to_string(row.summary.window.from);
                                if (row.summary.window.to != unknown_time) {
                                    filter["to_ns"] = std::to_string(row.summary.window.to);
                                } else {
                                    filter.erase("to_ns");
                                }
                                filter["where"] = Json::array({
                                    {{"field", "pIDXGISwapChain"}, {"op", "eq"}, {"value", peak.swap_chain}}});
                                Json detail = {{"capture", handle}, {"view", "timeline"}, {"filter", std::move(filter)},
                                    {"options", {{"metric", "dxgi.present.interval.ns"},
                                                 {"bucket_ns", std::to_string(std::min(row.summary.window.to, unknown_time - 1))}}},
                                    {"metrics", {"observed", "p50", "p99", "max"}}, {"limit", 1}, {"include_rows", true},
                                    {"sort", Json::array({{{"field", "max"}, {"order", "desc"}}})},
                                    {"max_bytes", spec.max_bytes}};
                                if (spec.max_tokens) {
                                    detail["max_tokens"] = *spec.max_tokens;
                                }
                                followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)}});
                            }
                        }
                        if (row.rss_growth) {
                            diagnosis.back()["rss_growth"] = rss_summary(*row.rss_growth, *finding_rss_metric(row.rule));
                        }
                        if (row.summary.counter) {
                            diagnosis.back()["counter_coverage"] = counter_coverage(*row.summary.counter);
                        }
                        if (row.summary.futex) {
                            diagnosis.back()["futex_coverage"] = futex_coverage(*row.summary.futex, row.summary.observations);
                            if (row.longest_futex_wait) {
                                diagnosis.back()["longest_futex_wait"] = futex_wait_summary(*row.longest_futex_wait);
                            }
                        }
                        if (row.rule == FindingRule::usb_failures) {
                            diagnosis.back()["usb_failure_coverage"] = usb_failure_coverage(snapshot.usb(), row.summary);
                        }
                        if (row.rule == FindingRule::cpu_function_share && row.state != DiagnosisState::metric_needed) {
                            diagnosis.back()["cpu_function_coverage"] = cpu_function_coverage(
                                snapshot, row.summary, row.leading_function);
                        }
                        if (row.state == DiagnosisState::missing ||
                            ((row.rule == FindingRule::usb_failures || row.rule == FindingRule::cpu_function_share ||
                              row.rule == FindingRule::dxgi_relative_spike || row.rule == FindingRule::futex_wait_latency) &&
                             row.matches == 0 && row.state != DiagnosisState::metric_needed)) {
                            continue;
                        }
                        if (row.state == DiagnosisState::metric_needed) {
                            if (row.rule == FindingRule::page_fault_burst) {
                                followups.push_back({{"tool", "query"}, {"arguments", {
                                    {"capture", handle}, {"view", "perf.metrics"},
                                    {"filter", {{"text", "page-faults"}}}, {"limit", 8}}}});
                            } else {
                                followups.push_back({{"tool", "describe"},
                                    {"arguments", {{"capture", handle}, {"view", "cpu.hotspots"}}}});
                            }
                            continue;
                        }
                        if (row.state == DiagnosisState::observation && row.leading_function &&
                            row.leading_function->samples_with_source_lines != 0) {
                            auto filter = args.value("filter", Json::object());
                            filter["from_ns"] = std::to_string(row.summary.window.from);
                            if (row.summary.window.to != unknown_time) {
                                filter["to_ns"] = std::to_string(row.summary.window.to);
                            }
                            add_function_lines(row.leading_function->location, std::move(filter));
                        }
                        auto details = args;
                        details.erase("cursor");
                        details["view"] = "findings";
                        details["limit"] = 3;
                        details["options"] = {{"rule", finding_rule_name(row.rule)}};
                        const bool cpu = finding_is_cpu(row.rule);
                        if (!cpu && details.contains("filter")) {
                            details["filter"].erase("perf_event");
                        }
                        followups.push_back({{"tool", "query"}, {"arguments", std::move(details)}});
                        if (row.rule == FindingRule::cpu_hotspot_share && row.summary.observations != 0) {
                            auto functions = args;
                            functions.erase("cursor");
                            functions.erase("options");
                            functions["view"] = "cpu.functions";
                            functions["limit"] = 3;
                            followups.push_back({{"tool", "query"},
                                                 {"arguments", std::move(functions)}});
                        }
                    }
                    structured["diagnosis"] = std::move(diagnosis);
                }
                if (const auto rule = spec.rule; spec.view == View::findings && rule) {
                    auto detail = args;
                    detail.erase("cursor");
                    detail.erase("options");
                    switch (*rule) {
                    case FindingRule::ready_p99:
                        detail["view"] = "scheduler.ready";
                        detail["sort"] = "duration_desc";
                        break;
                    case FindingRule::cpu_hotspot_share: detail["view"] = "cpu.hotspots"; break;
                    case FindingRule::cpu_function_share: detail["view"] = "cpu.functions"; break;
                    case FindingRule::file_sync_latency: {
                        const auto &sync = std::get<FileOperation>(plan->items.front());
                        detail["view"] = "file.io";
                        detail["filter"]["operation"] = "sync";
                        detail["filter"]["from_ns"] = std::to_string(sync.started.ns);
                        detail["filter"]["to_ns"] = std::to_string(sync.started.ns + 1);
                        detail["sort"] = "duration_desc";
                        break;
                    }
                    case FindingRule::disk_write_rate:
                    case FindingRule::file_write_rate: {
                        const auto &burst = std::get<TimelineRow>(plan->items.front());
                        detail["view"] = "timeline";
                        detail["filter"]["from_ns"] = std::to_string(burst.start);
                        if (burst.end != unknown_time) {
                            detail["filter"]["to_ns"] = std::to_string(burst.end);
                        }
                        detail["options"] = {
                            {"metric", *rule == FindingRule::disk_write_rate
                                           ? "disk.write.bytes" : "file.write.bytes"},
                            {"bucket_ns", std::to_string(std::max<std::uint64_t>(1, (burst.end - burst.start) / 10))}};
                        break;
                    }
                    case FindingRule::usb_latency:
                    case FindingRule::usb_failures: {
                        const auto &usb = std::get<UsbOperation>(plan->items.front());
                        detail["view"] = "usb.io";
                        if (*rule == FindingRule::usb_failures) {
                            detail["filter"]["usb_status"] = "failed";
                            auto ranking = detail;
                            ranking["group_by"] = {"pipe"};
                            ranking["metrics"] = {"count"};
                            ranking["sort"] = "count_desc";
                            ranking["limit"] = 5;
                            ranking["include_rows"] = true;
                            followups.push_back({{"tool", "query"}, {"arguments", std::move(ranking)},
                                                 {"description", "Rank the pipes by failed completions in the selected window."}});
                        }
                        detail["filter"]["from_ns"] = std::to_string(usb.completed.ns);
                        if (usb.completed.ns < unknown_time - 1) {
                            detail["filter"]["to_ns"] = std::to_string(usb.completed.ns + 1);
                        }
                        detail["filter"]["usb_device"] = std::to_string(usb.device);
                        detail["filter"]["usb_provider"] = usb_provider_name(usb.provider);
                        if (usb.pipe != 0) {
                            detail["filter"]["usb_pipe"] = std::to_string(usb.pipe);
                        }
                        detail["sort"] = "duration_desc";
                        break;
                    }
                    case FindingRule::dxgi_present_spike:
                    case FindingRule::dxgi_relative_spike: {
                        auto spikes = Json::array();
                        for (const auto &item : std::span(plan->items).first(page->returned)) {
                            spikes.push_back(present_summary(std::get<PresentFinding>(item)));
                        }
                        structured["present_spikes"] = std::move(spikes);
                        const auto &spike = std::get<PresentFinding>(plan->items.front());
                        add_gpu_overlap(spike);
                        detail["view"] = "timeline";
                        detail["filter"] = present_scope(spike);
                        detail["filter"]["to_ns"] = std::to_string(spike.last.ns + 1);
                        detail["filter"]["where"] = Json::array({
                            {{"field", "pIDXGISwapChain"}, {"op", "eq"}, {"value", spike.swap_chain}}});
                        detail["options"] = {{"metric", "dxgi.present.interval.ns"},
                                             {"bucket_ns", std::to_string(std::min(spike.last.ns + 1, unknown_time - 1))}};
                        detail["metrics"] = {"observed", "p99"};
                        detail["sort"] = Json::array({{{"field", "p99"}, {"order", "desc"}}});
                        break;
                    }
                    case FindingRule::page_fault_burst: {
                        const auto &burst = std::get<PageFaultFinding>(plan->items.front());
                        structured["page_fault_burst"] = {
                            {"perf_event", burst.perf_event}, {"from_ns", std::to_string(burst.first.ns)},
                            {"read_ns", std::to_string(burst.last.ns)}, {"faults", std::to_string(burst.faults)},
                            {"previous_reading_evidence", "E" + std::to_string(burst.first.sequence)},
                            {"evidence", "E" + std::to_string(burst.last.sequence)}};
                        detail["view"] = "timeline";
                        detail["filter"]["from_ns"] = std::to_string(burst.last.ns);
                        detail["filter"]["to_ns"] = std::to_string(burst.last.ns + 1);
                        detail["filter"]["perf_event"] = burst.perf_event;
                        detail["options"] = {{"metric", "perf.stat.delta"}, {"bucket_ns", "1"}};
                        detail["metrics"] = {"observed", "sum"};
                        break;
                    }
                    case FindingRule::futex_wait_latency: {
                        auto waits = Json::array();
                        for (const auto &item : std::span(plan->items).first(page->returned)) {
                            waits.push_back(futex_wait_summary(std::get<FutexFinding>(item)));
                        }
                        structured["futex_waits"] = std::move(waits);
                        const auto &wait = std::get<FutexFinding>(plan->items.front());
                        const bool scheduler = wait.scheduler_tid && query_view_available(snapshot, View::scheduler_blocked);
                        detail["view"] = scheduler ? "scheduler.blocked" : "events";
                        detail["filter"] = {{"from_ns", std::to_string(wait.first.ns)},
                                              {"to_ns", std::to_string(wait.last.ns + 1)}};
                        if (scheduler) {
                            detail["filter"]["tid"] = wait.scheduler_tid;
                            detail["sort"] = "duration_desc";
                        } else {
                            detail["filter"]["header_pid"] = wait.pid;
                            detail["filter"]["header_tid"] = wait.tid;
                        }
                        break;
                    }
                    case FindingRule::rss_anon_growth:
                    case FindingRule::rss_file_growth:
                    case FindingRule::rss_shared_growth: {
                        const auto &growth = std::get<RssFinding>(plan->items.front());
                        const auto metric = *finding_rss_metric(*rule);
                        structured["rss_growth"] = rss_summary(growth, metric);
                        detail["view"] = "timeline";
                        detail["filter"]["from_ns"] = std::to_string(growth.first.ns);
                        detail["filter"]["to_ns"] = std::to_string(growth.last.ns + 1);
                        detail["filter"]["process"] = "P" + std::to_string(growth.process);
                        detail["filter"]["perf_event"] = growth.perf_event;
                        detail["filter"]["where"] = Json::array({
                            {{"field", "mm_id"}, {"op", "eq"}, {"value", growth.mm_id}}});
                        detail["options"] = {{"metric", timeline_metric_name(metric)}};
                        detail["group_by"] = {"process", "property:mm_id"};
                        detail["metrics"] = {"observed", "min", "max"};
                        detail["sort"] = Json::array({{{"field", "max"}, {"order", "desc"}}});
                        break;
                    }
                    }
                    followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)}});
                    if (*rule == FindingRule::usb_latency) {
                        const auto &usb = std::get<UsbOperation>(plan->items.front());
                        if (usb.started.sequence != 0 &&
                            usb.started.ns < usb.completed.ns && usb.completed.ns != unknown_time) {
                            // A USB device or pipe does not identify the thread or file
                            // responsible for activity elsewhere in the same interval.
                            const Json window = {{"from_ns", std::to_string(usb.started.ns)},
                                                 {"to_ns", std::to_string(usb.completed.ns)}};
                            for (const auto &[view, description] : {
                                     std::pair{View::file_io, "Rank file requests issued while this USB transfer was in flight."},
                                     std::pair{View::disk_io, "Rank disk operations completed during this USB transfer."},
                                     std::pair{View::scheduler_ready, "Rank scheduler ready waits ending during this USB transfer."}}) {
                                if (!query_view_available(snapshot, view)) {
                                    continue;
                                }
                                Json context = {{"capture", handle}, {"view", view_name(view)},
                                                {"filter", window}, {"sort", "duration_desc"},
                                                {"limit", 3}, {"max_bytes", spec.max_bytes}};
                                if (spec.max_tokens) {
                                    context["max_tokens"] = *spec.max_tokens;
                                }
                                followups.push_back({{"tool", "query"}, {"arguments", std::move(context)},
                                                     {"description", description}});
                            }
                        }
                    }
                }
                const auto timeline_keys = spec.view == View::timeline ? timeline_sort_keys(spec)
                                                                       : std::vector<GroupSortKey>{};
                if (spec.view == View::timeline &&
                    (!spec.group_by.empty() || !timeline_keys.empty() || !spec.metrics.empty())) {
                    const auto &bucket = std::get<TimelineRow>(plan->items.front());
                    next.end_event = bucket.rank_evidence ? bucket.rank_evidence : bucket.first_evidence;
                    if (spec.metric == TimelineMetric::perf_stat_delta) {
                        next.start_event = bucket.rank_request;
                        next.end_event = bucket.rank_evidence;
                    }
                    if (spec.metric == TimelineMetric::scheduler_busy_ns) {
                        if (auto scope = scheduled_hotspot_scope(snapshot, bucket, stop)) {
                            Json arguments = {{"capture", handle}, {"filter", std::move(scope->filter)},
                                              {"view", "cpu.hotspots"}, {"limit", 5}, {"max_bytes", spec.max_bytes}};
                            if (spec.max_tokens) {
                                arguments["max_tokens"] = *spec.max_tokens;
                            }
                            if (scope->has_symbols) {
                                arguments["group_by"] = {"symbol"};
                                arguments["metrics"] = {"samples", "share"};
                                arguments["sort"] = "count_desc";
                                arguments["include_rows"] = true;
                            }
                            followups.push_back({{"tool", "query"}, {"arguments", std::move(arguments)},
                                {"description", "Rank CPU samples inside the leading scheduled interval."}});
                        }
                    }
                    const auto filterable_groups = static_cast<std::size_t>(bucket.group_cpu.has_value()) +
                        static_cast<std::size_t>(bucket.group_tid.has_value()) +
                        static_cast<std::size_t>(!bucket.group_path.empty()) +
                        static_cast<std::size_t>(!bucket.group_io_status.empty()) +
                        static_cast<std::size_t>(bucket.group_fd.has_value()) +
                        static_cast<std::size_t>(bucket.group_disk_device.has_value()) +
                        static_cast<std::size_t>(bucket.group_mm_id.has_value()) +
                        static_cast<std::size_t>(bucket.group_swap_chain.has_value()) +
                        static_cast<std::size_t>(bucket.group_gpu_context.has_value()) +
                        static_cast<std::size_t>(bucket.group_futex_address.has_value()) +
                        static_cast<std::size_t>(bucket.group_process != 0) +
                        static_cast<std::size_t>(bucket.group_thread != 0) +
                        bucket.usb_group.filterable_dimensions;
                    const auto metric = spec.metric.value_or(TimelineMetric::events);
                    const auto file_latency = timeline_file_latency(metric);
                    const auto disk_latency = timeline_disk_latency(metric);
                    const bool usb_latency = metric == TimelineMetric::usb_transfer_ns;
                    if (spec.metric && timeline_has_evidence_pair(*spec.metric)) {
                        next.start_event = bucket.rank_request;
                        next.intermediate_event = bucket.rank_submission;
                    }
                    if (spec.metric == TimelineMetric::dxgkrnl_render_active_ns) {
                        next.start_event = bucket.first_evidence;
                        next.end_event = bucket.last_evidence;
                    }
                    if (!timeline_keys.empty() && bucket.observed && bucket.min_evidence && bucket.max_evidence &&
                        (timeline_keys.front().field == GroupSortField::variance ||
                         timeline_keys.front().field == GroupSortField::stddev)) {
                        const auto extreme = [](std::uint64_t value, std::uint64_t first, std::uint64_t last) {
                            Json evidence = {{"value", std::to_string(value)}, {"event", "E" + std::to_string(last)}};
                            if (first && first != last) {
                                evidence["first_event"] = "E" + std::to_string(first);
                            }
                            return evidence;
                        };
                        structured["dispersion_extremes"] = {
                            {"min", extreme(bucket.minimum, bucket.min_request, bucket.min_evidence)},
                            {"max", extreme(bucket.maximum, bucket.max_request, bucket.max_evidence)}};
                        dispersion_events = {bucket.min_request, bucket.min_evidence,
                                             bucket.max_request, bucket.max_evidence};
                    }
                    const auto detail_view = file_latency ? View::file_io
                                           : usb_latency ? View::usb_io
                                           : disk_latency ? View::disk_io
                                           : bucket.cpu_covered_ns != 0 || metric == TimelineMetric::scheduler_busy_ns
                                                                                    ? View::scheduler_running
                                           : spec.metric == TimelineMetric::ready_ns ? View::scheduler_ready
                                           : spec.metric == TimelineMetric::blocked_ns ? View::scheduler_blocked
                                           : spec.metric == TimelineMetric::offcpu_ns ? View::offcpu_hotspots
                                                                                     : View::timeline;
                    const bool details = detail_view != View::timeline && bucket.observed != 0 &&
                                         query_view_available(snapshot, detail_view);
                    const auto group_predicate = [&]() -> Json {
                        if (bucket.group_mm_id) {
                            return {{"field", "mm_id"}, {"op", "eq"}, {"value", *bucket.group_mm_id}};
                        }
                        if (bucket.group_swap_chain) {
                            return {{"field", "pIDXGISwapChain"}, {"op", "eq"}, {"value", *bucket.group_swap_chain}};
                        }
                        if (bucket.group_gpu_context) {
                            return {{"field", "hContext"}, {"op", "eq"}, {"value", *bucket.group_gpu_context}};
                        }
                        if (bucket.group_futex_address) {
                            return {{"field", "uaddr"}, {"op", "eq"}, {"value", *bucket.group_futex_address}};
                        }
                        return nullptr;
                    }();
                    const auto *original_where = !group_predicate.is_null() &&
                        args.contains("filter") && args["filter"].contains("where")
                            ? &args["filter"]["where"] : nullptr;
                    const bool add_group_predicate = !group_predicate.is_null() &&
                        (!original_where || std::ranges::find(*original_where, group_predicate) == original_where->end());
                    if (filterable_groups == spec.group_by.size() && bucket.records != 0 &&
                        (!add_group_predicate || !original_where || original_where->size() < 32) &&
                        (bucket.end - bucket.start > 1 || details)) {
                        auto refine = args;
                        refine.erase("cursor");
                        refine["filter"]["from_ns"] = std::to_string(bucket.start);
                        if (bucket.end != unknown_time) {
                            refine["filter"]["to_ns"] = std::to_string(bucket.end);
                        }
                        if (bucket.group_cpu) {
                            refine["filter"]["cpu"] = *bucket.group_cpu;
                        }
                        if (bucket.group_tid) {
                            refine["filter"]["tid"] = *bucket.group_tid;
                        }
                        if (bucket.group_fd) {
                            refine["filter"]["fd"] = *bucket.group_fd;
                        }
                        if (!bucket.group_path.empty()) {
                            refine["filter"]["path_exact"] = bucket.group_path;
                        }
                        if (bucket.group_disk_device) {
                            refine["filter"]["disk_device"] = *bucket.group_disk_device;
                        }
                        if (!bucket.group_io_status.empty()) {
                            const auto field = timeline_source_view(metric) == View::file_io ? "file_status" : "disk_status";
                            refine["filter"][field] = bucket.group_io_status;
                        }
                        const auto &usb_group = bucket.usb_group;
                        if (usb_group.device != 0) {
                            refine["filter"]["usb_provider"] = usb_provider_name(usb_group.provider);
                            refine["filter"]["usb_device"] = std::to_string(usb_group.device);
                        }
                        if (usb_group.pipe != 0) {
                            refine["filter"]["usb_pipe"] = std::to_string(usb_group.pipe);
                        }
                        if (!usb_group.transfer.empty()) {
                            refine["filter"]["usb_transfer"] = usb_group.transfer;
                        }
                        if (usb_group.failed) {
                            refine["filter"]["usb_status"] = *usb_group.failed ? "failed" : "success";
                        }
                        if (add_group_predicate) {
                            refine["filter"]["where"].push_back(group_predicate);
                        }
                        if (bucket.group_process) {
                            refine["filter"]["process"] = "P" + std::to_string(bucket.group_process);
                        }
                        if (bucket.group_thread) {
                            refine["filter"]["thread"] = "T" + std::to_string(bucket.group_thread);
                        }
                        if (details) {
                            if (bucket.cpu_busy_ns != 0) {
                                Json ranking = {{"capture", handle}, {"view", "timeline"}, {"filter", refine["filter"]},
                                    {"options", {{"metric", "scheduler.busy.ns"}, {"bucket_alignment", "selection"},
                                                 {"bucket_ns", std::to_string(bucket.end - bucket.start)}}},
                                    {"group_by", {"tid"}}, {"metrics", {"observed", "sum"}}, {"include_rows", true},
                                    {"sort", Json::array({{{"field", "sum"}, {"order", "desc"}}})},
                                    {"limit", 5}, {"max_bytes", spec.max_bytes}};
                                if (spec.max_tokens) {
                                    ranking["max_tokens"] = *spec.max_tokens;
                                }
                                followups.push_back({{"tool", "query"}, {"arguments", std::move(ranking)},
                                    {"description", "Rank threads by non-idle scheduled time on this CPU and interval."}});
                            }
                            const auto detail_limit = dispersion_events ? std::min<std::uint64_t>(bucket.observed, 10)
                                                                        : std::min(spec.limit, std::size_t{10});
                            Json detail = {{"capture", handle}, {"view", view_name(detail_view)},
                                           {"filter", refine["filter"]}, {"limit", detail_limit},
                                           {"max_bytes", spec.max_bytes}};
                            if (detail_view != View::scheduler_running) {
                                detail["sort"] = "duration_desc";
                            }
                            if (file_latency) {
                                detail["filter"]["operation"] = file_operation_name(*file_latency);
                            } else if (disk_latency) {
                                detail["filter"]["disk_operation"] = disk_operation_name(*disk_latency);
                            }
                            if (spec.max_tokens) {
                                detail["max_tokens"] = *spec.max_tokens;
                            }
                            const bool file_sync_latency = file_latency == FileOperationKind::sync;
                            if ((usb_latency || file_sync_latency) && !timeline_keys.empty() &&
                                timeline_keys.front().order == SortOrder::desc) {
                                const auto field = timeline_keys.front().field;
                                std::uint64_t threshold = 0;
                                if (field == GroupSortField::at_or_above_threshold && bucket.at_or_above_threshold) {
                                    threshold = spec.threshold.value_or(0);
                                } else if (usb_latency && bucket.rank_request && bucket.rank_evidence) {
                                    const auto quantile = timeline_quantile(field);
                                    threshold = quantile ? bucket.quantiles[*quantile]
                                              : field == GroupSortField::max ? bucket.maximum : 0;
                                }
                                if (threshold != 0) {
                                    const auto rule = usb_latency ? FindingRule::usb_latency : FindingRule::file_sync_latency;
                                    auto finding = detail;
                                    finding["view"] = "findings";
                                    finding.erase("sort");
                                    finding["filter"] = refine["filter"];
                                    finding["options"] = {{"rule", finding_rule_name(rule)},
                                                           {"threshold", std::to_string(threshold)}};
                                    followups.push_back({{"tool", "query"}, {"arguments", std::move(finding)}});
                                }
                            }
                            followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)}});
                        }
                        if (metric == TimelineMetric::futex_wait_ns && !timeline_keys.empty() &&
                            timeline_keys.front().order == SortOrder::desc) {
                            const auto field = timeline_keys.front().field;
                            std::uint64_t threshold = 0;
                            if (const auto quantile = timeline_quantile(field)) {
                                threshold = bucket.quantiles[*quantile];
                            } else if (field == GroupSortField::max) {
                                threshold = bucket.maximum;
                            } else if (field == GroupSortField::at_or_above_threshold && bucket.at_or_above_threshold) {
                                threshold = spec.threshold.value_or(0);
                            }
                            if (threshold != 0) {
                                Json detail = {{"capture", handle}, {"view", "findings"}, {"filter", refine["filter"]},
                                    {"options", {{"rule", "futex.wait.latency.v1"},
                                                 {"threshold", std::to_string(threshold)}, {"min_samples", "1"}}},
                                    {"limit", 3}, {"max_bytes", spec.max_bytes}};
                                if (spec.max_tokens) {
                                    detail["max_tokens"] = *spec.max_tokens;
                                }
                                followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)}});
                            }
                        }
                        const bool single_io = details && bucket.records == 1 &&
                                               (file_latency || disk_latency || usb_latency);
                        if (!single_io && bucket.end - bucket.start > 1) {
                            refine["options"]["bucket_ns"] =
                                std::to_string(std::max<std::uint64_t>(1, (bucket.end - bucket.start) / 10));
                            followups.push_back({{"tool", "query"}, {"arguments", std::move(refine)}});
                        }
                    }
                }
                const auto evidence_ids = dispersion_events.value_or(
                    std::array{next.start_event, next.intermediate_event, next.end_event, std::uint64_t{0}});
                const auto source_extension = capture->second.source.extension().string();
                const bool source_stacks = snapshot.metadata().source == CaptureSource::etl &&
                    snapshot.metadata().raw_clock_hz &&
                    source_extension.size() == 4 && contains_text(source_extension, ".etl");
                const auto add_inline_stack = [&](std::uint64_t evidence, std::string_view description) {
                    Json inspect = {{"capture", handle}, {"id", "E" + std::to_string(evidence)},
                                    {"request_stack", true}, {"max_bytes", spec.max_bytes}};
                    if (spec.max_tokens) {
                        inspect["max_tokens"] = *spec.max_tokens;
                    }
                    followups.push_back({{"tool", "inspect"}, {"arguments", std::move(inspect)},
                                         {"description", description}});
                };
                if (source_stacks && (snapshot.metadata().stack_walks || snapshot.metadata().stack_references) &&
                    snapshot.metadata().stack_budget_exceeded && next.end_event &&
                    (spec.view == View::cpu_hotspots || spec.view == View::cpu_functions)) {
                    add_inline_stack(next.end_event, "Recover the CPU sample's stack from the original ETL.");
                }
                if (source_stacks && snapshot.metadata().stack_walks) {
                    if (const auto *ready = std::get_if<ReadyInterval>(&plan->items.front());
                        ready && ready->latency.last.sequence != 0) {
                        add_inline_stack(ready->latency.last.sequence,
                                         "Inspect the incoming thread's stack at switch-in.");
                    } else if (const auto *blocked = std::get_if<ScheduledInterval>(&plan->items.front());
                               blocked && spec.view == View::scheduler_blocked) {
                        const auto intervals = snapshot.scheduler().ready_intervals();
                        const auto first = std::ranges::lower_bound(intervals, blocked->last, {},
                            [](const ReadyInterval &row) { return row.latency.last; });
                        const auto resumed = std::ranges::find_if(std::ranges::subrange(first, intervals.end()),
                            [&](const ReadyInterval &row) { return row.latency.tid == blocked->tid; });
                        if (resumed != intervals.end() && resumed->latency.first == blocked->last &&
                            resumed->blocked_since == blocked->first && resumed->latency.last.sequence != 0) {
                            const auto &ready = resumed->latency;
                            structured["resumption"] = {{"switch_in", "E" + std::to_string(ready.last.sequence)},
                                {"ready_ns", std::to_string(ready.last.ns - ready.first.ns)}};
                            add_inline_stack(ready.last.sequence, "Inspect the thread's stack when it returned to the CPU.");
                        }
                    }
                }
                const auto *usb = std::get_if<UsbOperation>(&plan->items.front());
                for (std::size_t i = 0; i < evidence_ids.size(); ++i) {
                    const auto event = evidence_ids[i];
                    const auto earlier = std::span(evidence_ids).first(i);
                    if (event != 0 && std::ranges::find(earlier, event) == earlier.end()) {
                        Json inspect = {{"capture", handle}, {"id", "E" + std::to_string(event)}};
                        if (usb) {
                            const bool completion = event == usb->completed.sequence;
                            inspect["fields"] = usb_evidence_fields(*usb, completion);
                            const auto time = completion ? usb->completed.ns : usb->started.ns;
                            if (time < unknown_time - 1) {
                                inspect["time_ns"] = std::to_string(time);
                            }
                        } else if (spec.metric == TimelineMetric::perf_stat_delta || spec.rule == FindingRule::page_fault_burst) {
                            inspect["fields"] = {"perf.stat.delta", "perf.stat.interval_ns",
                                                 "perf.stat.previous_event"};
                            if (spec.rule == FindingRule::page_fault_burst) {
                                inspect["fields"].push_back("perf.stat.value");
                            }
                        } else if (spec.metric && spec.filter.pid &&
                                   !timeline_process_memory_field(*spec.metric).empty()) {
                            inspect["fields"] = {process_memory_property(*spec.filter.pid,
                                                                          timeline_process_memory_field(*spec.metric))};
                        } else if ((spec.metric && timeline_rss_member(*spec.metric)) ||
                                   (spec.rule && finding_rss_metric(*spec.rule))) {
                            inspect["fields"] = {"size", "member", "mm_id", "curr"};
                        } else if (spec.metric == TimelineMetric::dxgi_present_interval_ns ||
                                   (spec.rule && finding_is_present(*spec.rule))) {
                            inspect["fields"] = {"pIDXGISwapChain", "Flags"};
                        } else if (spec.metric && timeline_is_gpu_render(*spec.metric)) {
                            inspect["fields"] = dxgkrnl_render_fields;
                        }
                        followups.push_back({{"tool", "inspect"}, {"arguments", std::move(inspect)}});
                    }
                }
                if (plan->scheduler_group_scope) {
                    if (auto detail = scheduler_group_detail(args, spec, *plan->scheduler_group_scope)) {
                        followups.push_back({{"tool", "query"}, {"arguments", std::move(*detail)},
                                             {"description", "List scheduler events for this group."}});
                    }
                }
                const auto *file = std::get_if<FileOperation>(&plan->items.front());
                if (file && snapshot.metadata().source == CaptureSource::perf && file->descriptor &&
                    file->context.process != 0 && file->started.ns != 0) {
                    const auto &catalog = snapshot.metadata().perf_metrics;
                    for (const auto name : {"syscalls:sys_exit_openat", "syscalls:sys_exit_openat2",
                                            "syscalls:sys_enter_close"}) {
                        const auto metric = std::ranges::find_if(catalog, [&](const auto &entry) {
                            return entry.type == 2 && entry.name == name;
                        });
                        if (metric == catalog.end()) {
                            continue;
                        }
                        const bool close = metric->name == "syscalls:sys_enter_close";
                        const auto field = close ? "fd" : "ret";
                        Json filter = {
                            {"process", "P" + std::to_string(file->context.process)},
                            {"perf_event", metric - catalog.begin() + 1},
                            {"to_ns", std::to_string(file->started.ns)},
                            {"where", Json::array({{{"field", field}, {"op", "eq"}, {"value", *file->descriptor}}})}};
                        Json arguments = {{"capture", handle}, {"view", "events"},
                            {"filter", std::move(filter)}, {"fields", {field}}, {"limit", 5},
                            {"sort", "time_desc"}, {"max_bytes", spec.max_bytes}};
                        if (spec.max_tokens) {
                            arguments["max_tokens"] = *spec.max_tokens;
                        }
                        followups.push_back({{"tool", "query"}, {"arguments", std::move(arguments)},
                            {"description", close ? "List earlier close requests for this descriptor."
                                                  : "List earlier open returns for this descriptor."}});
                    }
                }
                if (file && source_stacks && snapshot.metadata().stack_walks && file->started.sequence &&
                    file->tid != unknown_os_id && file->tid != 0) {
                    add_inline_stack(file->started.sequence, "Look for an inline stack for this file request.");
                }
                if (file && file->context.thread != 0 && file->completed.ns != unknown_time &&
                    file->started.ns < file->completed.ns) {
                    const auto intervals = snapshot.scheduler().blocked_intervals();
                    const auto wakeup = [](const ScheduledInterval &row) { return row.last.ns; };
                    const auto first = std::ranges::lower_bound(intervals, file->started.ns, {}, wakeup);
                    const auto last = std::ranges::lower_bound(first, intervals.end(), file->completed.ns, {}, wakeup);
                    if (std::ranges::any_of(std::ranges::subrange(first, last), [&](const auto &row) {
                            return row.context.thread == file->context.thread && row.first.ns >= file->started.ns;
                        })) {
                        Json filter = {{"thread", "T" + std::to_string(file->context.thread)},
                                       {"from_ns", std::to_string(file->started.ns)},
                                       {"to_ns", std::to_string(file->completed.ns)}};
                        followups.push_back({{"tool", "query"}, {"arguments", {{"capture", handle},
                            {"view", "scheduler.blocked"}, {"filter", std::move(filter)}, {"limit", 10},
                            {"max_bytes", spec.max_bytes}}}});
                    }
                }
                if (file && file->kind == FileOperationKind::sync && file->completed.ns != unknown_time &&
                    file->started.ns < file->completed.ns &&
                    timeline_metric_available(snapshot, TimelineMetric::usb_completion_interval_ns)) {
                    const auto operations = snapshot.usb().operations();
                    const auto completion = [](const UsbOperation &row) { return row.completed.ns; };
                    const auto first = std::ranges::lower_bound(operations, file->started.ns, {}, completion);
                    const auto last = std::ranges::lower_bound(first, operations.end(), file->completed.ns, {}, completion);
                    if (std::ranges::any_of(std::ranges::subrange(first, last), [](const UsbOperation &row) {
                            return row.device != 0 && row.pipe != 0;
                        })) {
                        const auto width = file->completed.ns - file->started.ns;
                        const auto capture_limit = capture_end(snapshot);
                        const bool adjacent = width <= file->started.ns && file->completed.ns <= capture_limit &&
                                              width <= capture_limit - file->completed.ns;
                        const auto from = adjacent ? file->started.ns - width : file->started.ns;
                        const auto to = adjacent ? file->completed.ns + width : file->completed.ns;
                        Json arguments = {{"capture", handle}, {"view", "timeline"},
                            {"filter", {{"from_ns", std::to_string(from)}, {"to_ns", std::to_string(to)}}},
                            {"options", {{"metric", "usb.completion.overlap.ns"},
                                         {"bucket_ns", std::to_string(width)}, {"bucket_alignment", "selection"}}},
                            {"group_by", {"pipe"}}, {"metrics", {"observed", "sum", "max"}},
                            {"sort", Json::array({{{"field", "time"}, {"order", "asc"}},
                                                  {{"field", "max"}, {"order", "desc"}}})},
                            {"limit", adjacent ? 12 : 4}, {"include_rows", true}, {"max_bytes", spec.max_bytes}};
                        if (spec.max_tokens) {
                            arguments["max_tokens"] = *spec.max_tokens;
                        }
                        followups.push_back({{"tool", "query"}, {"arguments", std::move(arguments)},
                                             {"description", adjacent
                                                ? "Compare USB completion gaps before, during and after this file sync."
                                                : "Measure USB completion gaps during this file sync."}});
                    }
                }
                const auto cpu = related_cpu_query(snapshot, spec.filter, next);
                if (cpu) {
                    Json filter = {{"thread", "T" + std::to_string(next.thread)},
                                   {"from_ns", std::to_string(cpu->from_ns)},
                                   {"to_ns", std::to_string(cpu->to_ns)}};
                    if (spec.filter.cpu) {
                        filter["cpu"] = *spec.filter.cpu;
                    }
                    Json arguments = {{"capture", handle}, {"view", "cpu.hotspots"},
                                      {"limit", 10}, {"filter", std::move(filter)}};
                    if (cpu->group_by_metric) {
                        arguments["group_by"] = Json::array({"metric"});
                        arguments["sort"] = "count_desc";
                    }
                    followups.push_back({{"tool", "query"}, {"arguments", std::move(arguments)}});
                }
            }
            structured["followups"] = std::move(followups);
        }
        return publish(path, std::move(page->text), request);
    }

    Result<std::string> compare(const Json &args, RequestControl &request, Json &structured) {
        const auto &baseline =
            args.at("baseline").get_ref<const std::string &>();
        const auto &candidate =
            args.at("candidate").get_ref<const std::string &>();
        const auto first = captures_.find(baseline);
        const auto last = captures_.find(candidate);
        if (first == captures_.end() || last == captures_.end()) {
            return std::unexpected("CAPTURE_NOT_FOUND: comparison requires two "
                                   "open capture handles");
        }
        CompareSpec spec;
        const auto view =
            parse_view(args.at("view").get_ref<const std::string &>());
        if (!view) {
            return std::unexpected(view.error());
        }
        spec.view = *view;
        spec.match_symbols = args.value("match", std::string{}) == "symbol";
        spec.weight_by_period = args.value("weight", std::string{}) == "period";
        if (const auto metric = args.find("metric"); metric != args.end()) {
            const auto parsed = parse_timeline_metric(metric->get_ref<const std::string &>());
            if (!parsed) {
                return std::unexpected(parsed.error());
            }
            spec.metric = *parsed;
        }
        if (const auto field = args.find("percentile"); field != args.end()) {
            const auto percentile = parse_compare_percentile(field->get_ref<const std::string &>());
            if (!percentile) {
                return std::unexpected(percentile.error());
            }
            spec.percentile = *percentile;
        }
        if (const auto field = args.find("sort"); field != args.end()) {
            const auto sort = parse_compare_sort(field->get_ref<const std::string &>());
            if (!sort) {
                return std::unexpected(sort.error());
            }
            spec.sort = *sort;
        }
        if (const auto bounds = args.find("histogram_bounds"); bounds != args.end()) {
            auto parsed = parse_histogram_bounds(*bounds);
            if (!parsed) {
                return std::unexpected(parsed.error());
            }
            spec.histogram_bounds = std::move(*parsed);
        }
        if (args.value("window", std::string{}) == "independent") {
            spec.window = CompareWindow::independent;
        }
        spec.workload = args.value("workload", std::string{});
        spec.limit = args.value("limit", spec.limit);
        spec.max_bytes = args.value("max_bytes", spec.max_bytes);
        if (args.contains("max_tokens")) {
            spec.max_tokens = args.at("max_tokens").get<std::size_t>();
        }
        if (args.contains("filter")) {
            if (const auto parsed =
                    parse_rpc_filter(spec.filter, args.at("filter"));
                !parsed) {
                return std::unexpected(parsed.error());
            }
        }
        const std::pair<const char *, std::optional<std::uint64_t> *> decimal_selectors[] = {
            {"baseline_from_ns", &spec.baseline_from_ns}, {"baseline_to_ns", &spec.baseline_to_ns},
            {"candidate_from_ns", &spec.candidate_from_ns}, {"candidate_to_ns", &spec.candidate_to_ns},
            {"baseline_work", &spec.baseline_work},
            {"candidate_work", &spec.candidate_work},
            {"baseline_usb_device", &spec.baseline_usb_device}, {"candidate_usb_device", &spec.candidate_usb_device},
            {"baseline_usb_pipe", &spec.baseline_usb_pipe}, {"candidate_usb_pipe", &spec.candidate_usb_pipe},
            {"baseline_swap_chain", &spec.baseline_swap_chain}, {"candidate_swap_chain", &spec.candidate_swap_chain},
            {"baseline_gpu_context", &spec.baseline_gpu_context}, {"candidate_gpu_context", &spec.candidate_gpu_context}};
        for (const auto &[name, destination] : decimal_selectors) {
            if (args.contains(name)) {
                const auto value = decimal<std::uint64_t>(
                    args.at(name).get_ref<const std::string &>());
                if (!value) {
                    return std::unexpected(value.error());
                }
                *destination = *value;
            }
        }
        const std::pair<const char *, std::optional<std::uint32_t> *> scopes[] =
            {{"baseline_process", &spec.baseline_process},
             {"candidate_process", &spec.candidate_process},
             {"baseline_thread", &spec.baseline_thread},
             {"candidate_thread", &spec.candidate_thread}};
        for (const auto &[name, destination] : scopes) {
            if (args.contains(name)) {
                const bool process =
                    std::string_view(name).ends_with("process");
                EventFilter parsed;
                const auto accepted =
                    set_filter(parsed, process ? "process" : "thread",
                               args.at(name).get_ref<const std::string &>());
                if (!accepted) {
                    return std::unexpected(accepted.error());
                }
                *destination = process ? parsed.process : parsed.thread;
            }
        }
        const std::pair<const char *, std::optional<std::string> *> path_selectors[] = {
            {"baseline_path_exact", &spec.baseline_path_exact}, {"candidate_path_exact", &spec.candidate_path_exact}};
        for (const auto &[name, destination] : path_selectors) {
            if (const auto field = args.find(name); field != args.end()) {
                *destination = field->get<std::string>();
            }
        }
        const std::pair<const char *, std::optional<std::uint32_t> *> numeric_selectors[] = {
            {"baseline_tid", &spec.baseline_tid}, {"candidate_tid", &spec.candidate_tid},
            {"baseline_pid", &spec.baseline_pid}, {"candidate_pid", &spec.candidate_pid},
            {"baseline_fd", &spec.baseline_fd}, {"candidate_fd", &spec.candidate_fd},
            {"baseline_disk_device", &spec.baseline_disk_device}, {"candidate_disk_device", &spec.candidate_disk_device},
            {"baseline_header_pid", &spec.baseline_header_pid}, {"candidate_header_pid", &spec.candidate_header_pid},
            {"baseline_mm_id", &spec.baseline_mm_id}, {"candidate_mm_id", &spec.candidate_mm_id},
            {"baseline_perf_event", &spec.baseline_perf_event},
            {"candidate_perf_event", &spec.candidate_perf_event}};
        for (const auto &[name, destination] : numeric_selectors) {
            if (const auto field = args.find(name); field != args.end()) {
                *destination = field->get<std::uint32_t>();
            }
        }
        const auto scope =
            baseline + "." + candidate + "." + artifacts_.folder + ":";
        spec.cursor = args.value("cursor", std::string{});
        if (!spec.cursor.empty()) {
            if (!spec.cursor.starts_with(scope)) {
                return std::unexpected(
                    "INVALID_CURSOR: cursor belongs to another capture pair");
            }
            spec.cursor.erase(0, scope.size());
        }
        const auto path = artifacts_.next();
        const auto &left = first->second.snapshot;
        const auto &right = last->second.snapshot;
        const auto plan = prepare_compare(left, right, spec, request.token());
        if (!plan) {
            return std::unexpected(plan.error());
        }
        auto page = render_compare_markdown(left, right, spec, *plan, path, request.token(), scope);
        if (!page) {
            return std::unexpected(page.error());
        }
        structured = {{"artifact", path},
                      {"view", view_name(spec.view)},
                      {"window", spec.window == CompareWindow::common ? "common" : "independent"},
                      {"matched_count", plan->rows.size()},
                      {"returned_count", page->returned},
                      {"has_more", !page->next_cursor.empty()},
                      {"baseline", comparison_side(left, baseline, plan->baseline_from, plan->baseline_to,
                                                   plan->baseline_end, spec.baseline_work)},
                      {"candidate", comparison_side(right, candidate, plan->candidate_from, plan->candidate_to,
                                                    plan->candidate_end, spec.candidate_work)}};
        if (!page->next_cursor.empty()) {
            structured["next_cursor"] = page->next_cursor;
        }
        if (spec.sort) {
            structured["sort"] = compare_sort_name(*spec.sort);
        }
        if (!spec.workload.empty()) {
            structured["workload"] = spec.workload;
        }
        if (!plan->perf_event.empty()) {
            structured["perf_event"] = plan->perf_event;
            structured["baseline"]["perf_recording"] = perf_recording(plan->baseline_recording);
            structured["candidate"]["perf_recording"] = perf_recording(plan->candidate_recording);
            structured["perf_configuration_verified"] =
                plan->baseline_recording && plan->candidate_recording;
        }
        if (!plan->period_unit.empty()) {
            structured["weight"] = "period";
            structured["period_unit"] = plan->period_unit;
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
            if (!plan->period_unit.empty()) {
                side["total_period"] = std::to_string(coverage.total_period);
            }
        };
        add_scope("baseline", spec.baseline_process, spec.baseline_thread, plan->baseline);
        add_scope("candidate", spec.candidate_process, spec.candidate_thread, plan->candidate);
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
        if (spec.baseline_mm_id || !plan->stat_unit.empty()) {
            structured["baseline"]["perf_event"] =
                plan->baseline_metric_event ? Json(*plan->baseline_metric_event) : Json(nullptr);
            structured["candidate"]["perf_event"] =
                plan->candidate_metric_event ? Json(*plan->candidate_metric_event) : Json(nullptr);
        }
        if (!plan->stat_unit.empty()) {
            structured["baseline"]["counter_series"] = std::to_string(plan->baseline_counter_series);
            structured["candidate"]["counter_series"] = std::to_string(plan->candidate_counter_series);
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
        const auto rows = std::span(plan->rows).subspan(plan->offset, page->returned);
        if (args.value("include_rows", false)) {
            auto values = Json::array();
            for (const auto &row : rows) {
                if (request.token().stop_requested()) {
                    return std::unexpected("CANCELLED: comparison cancelled");
                }
                values.push_back(comparison_row(row, spec, *plan));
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
                        } else if (!plan->stat_unit.empty()) {
                            action["arguments"]["fields"] = {"perf.stat.delta", "perf.stat.interval_ns",
                                "perf.stat.delta_enabled_ns", "perf.stat.delta_running_ns",
                                "perf.stat.previous_event", "perf.stat.id", "perf.stat.cpu", "perf.stat.thread_index"};
                        }
                        add_followup(std::move(action));
                        if (!spec.percentile && !disk_detail && !spec.baseline_gpu_context && plan->stat_unit.empty()) {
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
        return publish(path, std::move(page->text), request);
    }

    Result<std::string> publish(const std::string &path, std::string text,
                                RequestControl &request) {
        if (const auto written = artifacts_.publish(path, text, request);
            !written) {
            return std::unexpected(written.error());
        }
        return text;
    }

    fs::path input_;
    Artifacts artifacts_;
    fs::path symbol_root_;
    std::map<std::string, OpenCapture> captures_;
    std::size_t last_capture_{};
    bool negotiated_{};
    bool initialized_{};
};

bool read_line(std::string &line, bool &oversized) {
    line.clear();
    oversized = false;
    for (int ch = std::cin.get(); ch != std::char_traits<char>::eof();
         ch = std::cin.get()) {
        if (ch == '\n') {
            return true;
        }
        if (line.size() < max_request_bytes) {
            line += static_cast<char>(ch);
        } else {
            oversized = true;
        }
    }
    return !line.empty();
}

struct PendingRequest {
    Json message;
    std::shared_ptr<RequestControl> control;
};

class RequestQueue {
  public:
    enum class Admission { accepted, duplicate, full, closed };

    Admission push(PendingRequest request) {
        const std::scoped_lock lock(mutex_);
        const auto &id = request.control->id();
        if (closed_) {
            return Admission::closed;
        }
        if (!id.is_null() &&
            ((active_ && active_->id() == id) ||
             std::ranges::any_of(pending_, [&](const auto &entry) {
                 return entry.control->id() == id;
             }))) {
            return Admission::duplicate;
        }
        if (pending_.size() == max_pending) {
            return Admission::full;
        }
        pending_.push_back(std::move(request));
        ready_.notify_one();
        return Admission::accepted;
    }

    void cancel(const Json &id) {
        const std::scoped_lock lock(mutex_);
        if (active_ && active_->id() == id) {
            active_->cancel();
            return;
        }
        const auto entry =
            std::ranges::find_if(pending_, [&](const auto &item) {
                return item.control->cancellable() && item.control->id() == id;
            });
        if (entry != pending_.end()) {
            pending_.erase(entry);
        }
    }

    std::optional<PendingRequest> take() {
        std::unique_lock lock(mutex_);
        ready_.wait(lock, [&] { return closed_ || !pending_.empty(); });
        if (pending_.empty()) {
            return std::nullopt;
        }
        auto request = std::move(pending_.front());
        pending_.pop_front();
        active_ = request.control;
        return request;
    }

    void finish() {
        const std::scoped_lock lock(mutex_);
        active_.reset();
    }

    void close() {
        const std::scoped_lock lock(mutex_);
        closed_ = true;
        ready_.notify_one();
    }

    void abandon() {
        const std::scoped_lock lock(mutex_);
        closed_ = true;
        pending_.clear();
        if (active_) {
            active_->cancel();
        }
        ready_.notify_one();
    }

  private:
    static constexpr std::size_t max_pending = 32;
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<PendingRequest> pending_;
    std::shared_ptr<RequestControl> active_;
    bool closed_{};
};

bool request_id(const Json &id) {
    return id.is_string() || id.is_number_integer();
}

bool route_cancellation(const Json &message, RequestQueue &queue) {
    if (!message.is_object() || message.contains("id") ||
        message.value("jsonrpc", Json()) != "2.0" ||
        message.value("method", Json()) != "notifications/cancelled") {
        return false;
    }
    const auto params = message.find("params");
    if (params != message.end() && params->is_object()) {
        const auto id = params->find("requestId");
        const auto reason = params->find("reason");
        if (id != params->end() && request_id(*id) &&
            (reason == params->end() || reason->is_string())) {
            queue.cancel(*id);
        }
    }
    return true;
}

} // namespace

int run_mcp(const fs::path &input_root, const fs::path &output_root,
            const fs::path &symbol_root) {
    if (!normal_path(input_root) || !normal_path(output_root) ||
        (!symbol_root.empty() && !normal_path(symbol_root))) {
        std::cerr << "etl2md: MCP roots must be local directory paths\n";
        return 1;
    }
    std::error_code input_error, output_error;
    const auto input = resolved_path(input_root, input_error);
    const auto output = resolved_path(output_root, output_error);
    if (input_error || output_error || !normal_path(input) || !normal_path(output) ||
        !fs::is_directory(input) || !fs::is_directory(output)) {
        std::cerr << "etl2md: MCP roots must be existing local directories\n";
        return 1;
    }
    auto artifacts = make_artifacts(output);
    if (!artifacts) {
        std::cerr << "etl2md: " << artifacts.error() << '\n';
        return 1;
    }
    Session session(input, std::move(*artifacts), symbol_root);
    std::ios::sync_with_stdio(false);
    std::cin.tie(nullptr);
    RequestQueue queue;
    std::mutex output_mutex;
    std::atomic_bool output_failed{};
    const auto send = [&](const Json &reply) {
        if (!reply.is_null()) {
            std::string line;
            try {
                line = reply.dump();
            } catch (const Json::exception &) {
                line = rpc_error(reply.value("id", Json()), -32603,
                                 "Could not encode response")
                           .dump();
            }
            const std::scoped_lock lock(output_mutex);
            if (!output_failed) {
                std::cout << line << '\n' << std::flush;
                output_failed = !std::cout;
            }
        }
    };
    std::jthread worker([&](std::stop_token quit) {
        const std::stop_callback cleanup(quit, [&] { queue.abandon(); });
        while (!output_failed) {
            auto work = queue.take();
            if (!work) {
                return;
            }
            auto &control = *work->control;
            Json reply;
            try {
                if (!control.token().stop_requested()) {
                    reply = session.dispatch(work->message, control);
                }
            } catch (const std::exception &) {
                reply = rpc_error(control.id(), -32603, "Internal error");
            }
            const bool completed = control.commit();
            queue.finish();
            if (completed) {
                send(reply);
            }
        }
        queue.abandon();
    });
    std::string line;
    bool oversized = false;
    while (!output_failed && read_line(line, oversized)) {
        try {
            if (oversized) {
                send(rpc_error(nullptr, -32700,
                               "Request exceeds the 64 KiB transport limit"));
                continue;
            }
            auto message =
                Json::parse(line, [](int depth, Json::parse_event_t, Json &) {
                    if (depth > 32) {
                        throw std::invalid_argument(
                            "JSON nesting exceeds the depth limit");
                    }
                    return true;
                });
            if (route_cancellation(message, queue)) {
                continue;
            }
            auto id =
                message.is_object() ? message.value("id", Json()) : Json();
            if (!request_id(id)) {
                id = nullptr;
            }
            const bool cancellable =
                !id.is_null() && message.value("jsonrpc", Json()) == "2.0" &&
                message.value("method", Json()) == "tools/call";
            auto control = std::make_shared<RequestControl>(id, cancellable);
            const auto admission =
                queue.push({std::move(message), std::move(control)});
            if (admission == RequestQueue::Admission::duplicate) {
                send(rpc_error(id, -32600, "Request ID already in flight"));
            } else if (admission == RequestQueue::Admission::full &&
                       !id.is_null()) {
                send(rpc_error(id, -32000, "Request queue is full"));
            }
        } catch (const std::exception &) {
            send(rpc_error(nullptr, -32700, "Parse error"));
        }
    }
    queue.close();
    worker.join();
    return std::cin.bad() || output_failed ? 1 : 0;
}

} // namespace etl2md
