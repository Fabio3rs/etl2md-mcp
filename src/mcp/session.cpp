#include "session.hpp"
#include "request_control.hpp"
#include "schema.hpp"
#include "validation.hpp"

#include "etl2md/version.hpp"

#include <algorithm>
#include <stdexcept>

namespace etl2md::mcp {

namespace {

constexpr std::string_view protocol_version = "2025-11-25";

} // namespace

Session::Session(fs::path input, Artifacts artifacts, fs::path symbols)
    : input_(std::move(input)), artifacts_(std::move(artifacts)), symbol_root_(std::move(symbols)) {}

Json Session::dispatch(const Json &message, RequestControl &request) {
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

Result<std::string> Session::call(std::string_view name, const Json &args,
                         RequestControl &request, Json &structured) {
    const auto stop = request.token();
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: request cancelled");
    }
    if (name == "open_capture") {
        return open_capture(args, request, structured);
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
    if (name == "describe") {
        return describe(handle, capture->second.snapshot, args, request, structured);
    }
    return query_tool(name, handle, capture->second, args, request, structured);
}

Result<std::string> Session::publish(const std::string &path, std::string text,
                            RequestControl &request) {
    if (const auto written = artifacts_.publish(path, text, request);
        !written) {
        return std::unexpected(written.error());
    }
    return text;
}

} // namespace etl2md::mcp
