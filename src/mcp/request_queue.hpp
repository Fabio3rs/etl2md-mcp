#pragma once

#include "request_control.hpp"

#include <condition_variable>
#include <deque>
#include <memory>
#include <optional>

namespace etl2md::mcp {

struct PendingRequest {
    Json message;
    std::shared_ptr<RequestControl> control;
};

class RequestQueue {
  public:
    enum class Admission { accepted, duplicate, full, closed };

    Admission push(PendingRequest request);

    void cancel(const Json &id);

    std::optional<PendingRequest> take();

    void finish();

    void close();

    void abandon();

  private:
    static constexpr std::size_t max_pending = 32;
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<PendingRequest> pending_;
    std::shared_ptr<RequestControl> active_;
    bool closed_{};
};

} // namespace etl2md::mcp
