#include "protocol.hpp"

namespace etl2md::mcp {

Json tool_result(std::string text, bool error) {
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

bool request_id(const Json &id) {
    return id.is_string() || id.is_number_integer();
}

} // namespace etl2md::mcp
