#include "../cli/options.hpp"
#include "etl2md/compare.hpp"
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

namespace etl2md {
namespace {

namespace fs = std::filesystem;
using Json = nlohmann::json;
constexpr std::string_view protocol_version = "2025-11-25";
constexpr std::size_t max_request_bytes = 64uz * 1024;
constexpr std::size_t max_open_captures = 2;
constexpr std::size_t max_pages = 1024;
constexpr std::size_t max_artifact_bytes = 128uz * 1024 * 1024;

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
    static const Json decimal_string = {{"type", "string"},
                                        {"pattern", "^[0-9]{1,20}$"}};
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
         {"cpu", event_number},
         {"event_id", event_number},
         {"opcode", byte},
         {"level", byte},
         {"text", {{"type", "string"}, {"minLength", 1}, {"maxLength", 1024}}},
         {"path", {{"type", "string"}, {"minLength", 1}, {"maxLength", 1024}}},
         {"operation", {{"type", "string"}, {"enum", {"read", "write"}}}},
         {"usb_device", decimal_string},
         {"usb_pipe", decimal_string},
         {"usb_transfer",
          {{"type", "string"},
           {"enum",
            {"control", "control_ex", "bulk_or_interrupt", "isochronous"}}}},
         {"usb_status", {{"type", "string"}, {"enum", {"success", "failed"}}}},
         {"fields", fields},
         {"where", where}});
    static const auto capture_only = schema({{"capture", string}}, {"capture"});
    static const auto query_options = [] {
        auto names = Json::array();
        for (const auto metric : timeline_metrics) {
            names.push_back(timeline_metric_name(metric));
        }
        auto rules = Json::array();
        for (const auto rule : finding_rules) {
            rules.push_back(finding_rule_name(rule));
        }
        return schema(
            {{"bucket_ns", decimal_string},
             {"metric", {{"type", "string"}, {"enum", std::move(names)}}},
             {"rule", {{"type", "string"}, {"enum", std::move(rules)}}},
             {"threshold", decimal_string},
             {"min_samples", decimal_string}});
    }();
    static const Json list = Json::array({
        tool("open_capture",
             "Open a finalized ETL or indexed capture inside the input root.",
             schema({{"path", string},
                     {"index", string},
                     {"storage",
                      {{"type", "string"}, {"enum", {"memory", "disk"}}}},
                     {"symbols",
                      {{"type", "string"}, {"enum", {"none", "local"}}}},
                     {"symbol_subdir", string}},
                    {"path"})),
        tool("describe", "List capture coverage and supported options by view.",
             schema({{"capture", string}, {"view", string}}, {"capture"})),
        tool("inspect",
             "Look up an event, process, thread, module or stack by ID.",
             schema({{"capture", string},
                     {"id", string},
                     {"fields", fields},
                     {"cursor", string},
                     {"limit", integer(500, 1)},
                     {"max_bytes", integer(max_page_bytes, 1)},
                     {"max_tokens", token_budget}},
                    {"capture", "id"})),
        tool(
            "query",
            "Return and save a Markdown page. Repeat the query with next "
            "cursor to continue.",
            schema(
                {{"capture", string},
                 {"view",
                  {{"type", "string"},
                   {"enum",
                    {"overview", "providers", "processes", "threads", "modules",
                     "events", "cpu.hotspots", "cpu.functions", "cpu.calltree",
                     "scheduler.running", "scheduler.ready", "disk.io",
                     "file.io", "usb.io", "timeline", "findings", "stack"}}}},
                 {"filter", filter},
                 {"options", query_options},
                 {"sort",
                  {{"type", "string"},
                   {"enum",
                    {"native", "time_asc", "duration_desc", "bytes_desc"}}}},
                 {"group_by",
                  {{"type", "string"},
                   {"enum", {"none", "device", "pipe", "path", "thread"}}}},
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
                     {"filter", filter},
                     {"fields", fields},
                     {"headers_only", {{"type", "boolean"}}},
                     {"max_bytes", integer(max_page_bytes, 1)}},
                    {"capture", "view"})),
        tool("close_capture",
             "Close a capture and free its in-memory snapshot.", capture_only),
        tool("compare", "Compare two open captures and save a Markdown page.",
             schema({{"baseline", string},
                     {"candidate", string},
                     {"view",
                      {{"type", "string"},
                       {"enum", {"overview", "cpu.hotspots"}}}},
                     {"filter", filter},
                     {"baseline_process", string},
                     {"candidate_process", string},
                     {"baseline_thread", string},
                     {"candidate_thread", string},
                     {"baseline_work", decimal_string},
                     {"candidate_work", decimal_string},
                     {"workload", string},
                     {"match",
                      {{"type", "string"}, {"enum", {"build-rva", "symbol"}}}},
                     {"limit", integer(500, 1)},
                     {"max_bytes", integer(max_page_bytes, 1)},
                     {"max_tokens", token_budget},
                     {"cursor", string}},
                    {"baseline", "candidate", "view"})),
    });
    return list;
}

void validate(const Json &value, const Json &spec) {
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

Result<fs::path> resolve_input(const fs::path &root,
                               const fs::path &requested) {
    if (!normal_path(requested)) {
        return std::unexpected("INPUT_DENIED: invalid local path");
    }
    std::error_code ec;
    auto path = fs::canonical(root / requested, ec);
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
        const auto parent = fs::canonical(path.parent_path(), ec);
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
};

std::string capture_views(const CaptureSnapshot &capture) {
    std::string views =
        "overview, providers, processes, threads, modules, events";
    if (capture.profile_samples() != 0) {
        views += ", cpu.hotspots, cpu.functions";
    }
    if (capture.stacks().linked() != 0) {
        views += ", cpu.calltree, stack";
    }
    if (!capture.scheduler().intervals().empty()) {
        views += ", scheduler.running";
    }
    if (capture.scheduler().has_ready_evidence()) {
        views += ", scheduler.ready";
    }
    if (!capture.disk().operations().empty()) {
        views += ", disk.io";
    }
    if (!capture.files().operations().empty()) {
        views += ", file.io";
    }
    if (!capture.usb().operations().empty()) {
        views += ", usb.io";
    }
    if (std::ranges::any_of(timeline_metrics, [&](auto metric) {
            return timeline_metric_available(capture, metric);
        })) {
        views += ", timeline";
    }
    if (std::ranges::any_of(finding_rules, [&](auto rule) {
            return finding_rule_available(capture, rule);
        })) {
        views += ", findings";
    }
    return views;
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
                const auto root = fs::canonical(symbol_root_, ec);
                if (ec) {
                    return std::unexpected(
                        "SYMBOL_INPUT: symbol root is unavailable");
                }
                requested_symbols = fs::canonical(root / directory, ec);
                if (ec || !inside(root, requested_symbols) ||
                    !fs::is_directory(requested_symbols, ec)) {
                    return std::unexpected("SYMBOL_INPUT: symbol directory "
                                           "must be inside the symbol root");
                }
            }
            auto capture = [&]() -> Result<CaptureSnapshot> {
                const auto backing =
                    args.value("storage", std::string("memory")) == "disk"
                        ? EventBacking::disk
                        : EventBacking::memory;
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
            if (mode == "local") {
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
            if (!request.commit()) {
                return std::unexpected("CANCELLED: opening capture cancelled");
            }
            captures_.emplace(std::move(handle),
                              OpenCapture{std::move(*capture), {}});
            ++last_capture_;
            return description;
        }

        if (name == "compare") {
            return compare(args, request);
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
            if (args.contains("view")) {
                const auto view =
                    parse_view(args.at("view").get_ref<const std::string &>());
                if (!view) {
                    return std::unexpected(view.error());
                }
                auto text = describe_query_view(snapshot, *view);
                text += "Artifact: " + path + "\n";
                return publish(path, std::move(text), request);
            }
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
                        ". Set options.bucket_ns to control resolution.\n";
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
            const auto sort = parse_query_sort(
                args.at("sort").get_ref<const std::string &>());
            if (!sort) {
                return std::unexpected(sort.error());
            }
            spec.sort = *sort;
        }
        if (args.contains("group_by")) {
            const auto group = parse_io_group(
                args.at("group_by").get_ref<const std::string &>());
            if (!group) {
                return std::unexpected(group.error());
            }
            spec.group_by = *group;
        }
        spec.max_depth = args.value("max_depth", spec.max_depth);
        if (args.contains("options")) {
            const auto &options = args.at("options");
            if (options.contains("bucket_ns")) {
                const auto width = decimal<std::uint64_t>(
                    options.at("bucket_ns").get_ref<const std::string &>());
                if (!width) {
                    return std::unexpected(width.error());
                }
                spec.bucket_ns = *width;
            }
            if (options.contains("metric")) {
                const auto metric = parse_timeline_metric(
                    options.at("metric").get_ref<const std::string &>());
                if (!metric) {
                    return std::unexpected(metric.error());
                }
                spec.metric = *metric;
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
            if (fs::canonical(destination.parent_path(), ec) !=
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
        if (name == "query") {
            structured = {
                {"artifact", path},
                {"revision", snapshot.revision()},
                {"matched_count", plan->matched_items},
                {"returned_count", page->returned},
                {"has_more", !page->next_cursor.empty()},
                {"undecidable_count", plan->undecidable_events},
                {"unresolved_identity_count", plan->unresolved_context_events},
                {"coverage",
                 {
                     {"events_lost", snapshot.metadata().events_lost},
                     {"buffers_lost", snapshot.metadata().buffers_lost},
                     {"stack_budget_exceeded",
                      snapshot.metadata().stack_budget_exceeded},
                 }},
            };
            if (!page->next_cursor.empty()) {
                structured["next_cursor"] = page->next_cursor;
            }
            if (spec.view == View::usb_io || spec.view == View::file_io ||
                spec.view == View::disk_io) {
                structured["selected_operations"] = plan->selected_operations;
            }
            auto followups = Json::array();
            if (page->returned != 0) {
                const auto next = query_followup(*plan);
                for (const auto event : {next.start_event, next.end_event}) {
                    if (event != 0) {
                        followups.push_back(
                            {{"tool", "inspect"},
                             {"arguments",
                              {
                                  {"capture", handle},
                                  {"id", "E" + std::to_string(event)},
                              }}});
                    }
                }
                if (next.thread != 0 && snapshot.profile_samples() != 0) {
                    followups.push_back(
                        {{"tool", "query"},
                         {"arguments",
                          {
                              {"capture", handle},
                              {"view", "cpu.hotspots"},
                              {"filter",
                               {
                                   {"thread",
                                    "T" + std::to_string(next.thread)},
                                   {"from_ns", std::to_string(next.from_ns)},
                                   {"to_ns", std::to_string(next.to_ns)},
                               }},
                          }}});
                }
            }
            structured["followups"] = std::move(followups);
        }
        return publish(path, std::move(page->text), request);
    }

    Result<std::string> compare(const Json &args, RequestControl &request) {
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
        const std::pair<const char *, std::optional<std::uint64_t> *> work[] = {
            {"baseline_work", &spec.baseline_work},
            {"candidate_work", &spec.candidate_work}};
        for (const auto &[name, destination] : work) {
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
        auto page =
            compare_markdown(first->second.snapshot, last->second.snapshot,
                             spec, path, request.token(), scope);
        if (!page) {
            return std::unexpected(page.error());
        }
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
    const auto input = fs::canonical(input_root);
    const auto output = fs::canonical(output_root);
    if (!normal_path(input) || !normal_path(output) ||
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
