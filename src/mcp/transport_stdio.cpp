#include "transport_stdio.hpp"
#include "request_queue.hpp"

#include <iostream>

namespace etl2md::mcp {

namespace {
constexpr std::size_t max_request_bytes = 64uz * 1024;
} // namespace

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

} // namespace etl2md::mcp
