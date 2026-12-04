#include "request_queue.hpp"
#include "session.hpp"
#include "transport_stdio.hpp"

#include <atomic>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace etl2md {

using mcp::Json;
using mcp::RequestControl;
using mcp::RequestQueue;
using mcp::Session;
using mcp::inside;
using mcp::make_artifacts;
using mcp::normal_path;
using mcp::read_line;
using mcp::request_id;
using mcp::resolved_path;
using mcp::route_cancellation;
using mcp::rpc_error;
namespace fs = std::filesystem;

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
