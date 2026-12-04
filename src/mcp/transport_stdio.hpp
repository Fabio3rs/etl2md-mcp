#pragma once

#include "protocol.hpp"

namespace etl2md::mcp {

class RequestQueue;

bool read_line(std::string &line, bool &oversized);
bool route_cancellation(const Json &message, RequestQueue &queue);

} // namespace etl2md::mcp
