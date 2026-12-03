#pragma once

#include <algorithm>
#include <cstddef>
#include <memory>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace etl2md {

enum class EventBacking { memory, disk };
inline constexpr std::size_t disk_event_bytes = 1024U * 1024U * 1024U;

class DiskBuffer {
  public:
    DiskBuffer();
    ~DiskBuffer();
    DiskBuffer(DiskBuffer &&) noexcept;
    DiskBuffer &operator=(DiskBuffer &&) noexcept;

    [[nodiscard]] std::byte *data() const;
    [[nodiscard]] std::size_t capacity() const;
    [[nodiscard]] std::size_t size() const;
    void reserve(std::size_t bytes);
    void set_size(std::size_t bytes);

  private:
    struct Impl;
    std::unique_ptr<Impl> mapping_;
};

template <typename T> class RecordStore {
    static_assert(std::is_trivially_copyable_v<T>);

  public:
    RecordStore() = default;
    explicit RecordStore(std::vector<T> memory) : storage_(std::move(memory)) {}
    explicit RecordStore(EventBacking backing) {
        if (backing == EventBacking::disk) {
            storage_.template emplace<DiskBuffer>();
        }
    }
    [[nodiscard]] EventBacking backing() const {
        return std::holds_alternative<DiskBuffer>(storage_)
                   ? EventBacking::disk
                   : EventBacking::memory;
    }

    [[nodiscard]] std::size_t size() const {
        if (const auto *disk = std::get_if<DiskBuffer>(&storage_)) {
            return disk->size() / sizeof(T);
        }
        return std::get<std::vector<T>>(storage_).size();
    }
    [[nodiscard]] std::size_t capacity() const {
        if (const auto *disk = std::get_if<DiskBuffer>(&storage_)) {
            return disk->capacity() / sizeof(T);
        }
        return std::get<std::vector<T>>(storage_).capacity();
    }
    [[nodiscard]] std::span<T> view() {
        if (const auto *disk = std::get_if<DiskBuffer>(&storage_)) {
            return {reinterpret_cast<T *>(disk->data()), size()};
        }
        return std::get<std::vector<T>>(storage_);
    }
    [[nodiscard]] std::span<const T> view() const {
        if (const auto *disk = std::get_if<DiskBuffer>(&storage_)) {
            return {reinterpret_cast<const T *>(disk->data()), size()};
        }
        return std::get<std::vector<T>>(storage_);
    }

    void reserve(std::size_t entries) {
        if (auto *disk = std::get_if<DiskBuffer>(&storage_)) {
            if (entries > disk_event_bytes / sizeof(T)) {
                throw std::length_error("BUDGET_EXCEEDED: mapped record limit");
            }
            disk->reserve(entries * sizeof(T));
        } else {
            std::get<std::vector<T>>(storage_).reserve(entries);
        }
    }
    void resize(std::size_t entries) {
        if (auto *disk = std::get_if<DiskBuffer>(&storage_)) {
            const auto old = size();
            reserve(entries);
            disk->set_size(entries * sizeof(T));
            if (entries > old) {
                std::uninitialized_value_construct_n(view().data() + old,
                                                     entries - old);
            }
        } else {
            std::get<std::vector<T>>(storage_).resize(entries);
        }
    }
    void push_back(const T &item) {
        if (auto *disk = std::get_if<DiskBuffer>(&storage_)) {
            const auto at = size();
            if (at == capacity()) {
                const auto limit = disk_event_bytes / sizeof(T);
                reserve(at == 0 ? 4096 : at + std::min(at, limit - at));
                if (at == capacity()) {
                    throw std::length_error(
                        "BUDGET_EXCEEDED: mapped record limit");
                }
            }
            std::construct_at(reinterpret_cast<T *>(disk->data()) + at, item);
            disk->set_size((at + 1) * sizeof(T));
        } else {
            std::get<std::vector<T>>(storage_).push_back(item);
        }
    }

  private:
    std::variant<std::vector<T>, DiskBuffer> storage_;
};

} // namespace etl2md
