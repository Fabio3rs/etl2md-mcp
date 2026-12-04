#pragma once

#include "protocol.hpp"

#include <mutex>
#include <stop_token>

namespace etl2md::mcp {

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

} // namespace etl2md::mcp
