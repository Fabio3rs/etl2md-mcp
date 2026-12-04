#pragma once

#include <nlohmann/json.hpp>

namespace etl2md::mcp {

using Json = nlohmann::json;

Json tool_result(std::string text, bool error = false);
Json rpc_error(const Json &id, int code, std::string_view message);
bool request_id(const Json &id);

} // namespace etl2md::mcp
