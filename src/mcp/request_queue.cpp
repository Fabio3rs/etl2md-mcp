#include "request_queue.hpp"

#include <algorithm>

namespace etl2md::mcp {

RequestQueue::Admission RequestQueue::push(PendingRequest request) {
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

void RequestQueue::cancel(const Json &id) {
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

std::optional<PendingRequest> RequestQueue::take() {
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

void RequestQueue::finish() {
    const std::scoped_lock lock(mutex_);
    active_.reset();
}

void RequestQueue::close() {
    const std::scoped_lock lock(mutex_);
    closed_ = true;
    ready_.notify_one();
}

void RequestQueue::abandon() {
    const std::scoped_lock lock(mutex_);
    closed_ = true;
    pending_.clear();
    if (active_) {
        active_->cancel();
    }
    ready_.notify_one();
}

} // namespace etl2md::mcp
