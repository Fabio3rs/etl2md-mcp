#pragma once

#include "etl2md/lifetime.hpp"

#include <stop_token>

namespace etl2md {

struct Event;
class CaptureSnapshot;

enum class DiskOperationKind : std::uint8_t { read, write, flush };

[[nodiscard]] constexpr std::string_view disk_operation_name(DiskOperationKind kind) {
    switch (kind) {
    case DiskOperationKind::read: return "read";
    case DiskOperationKind::write: return "write";
    case DiskOperationKind::flush: return "flush";
    }
    return {};
}

struct DiskRecord {
    EventTime time{};
    std::uint64_t irp{};
    std::uint32_t disk{unknown_os_id};
    std::uint32_t bytes{};
    std::uint32_t tid{unknown_os_id};
    std::uint16_t cpu{};
    std::uint8_t opcode{};
};

struct DiskInput {
    std::uint64_t seen{};
    std::vector<DiskRecord> records;
};

inline constexpr std::size_t disk_analysis_budget = 8U * 1024U * 1024U;
inline constexpr std::size_t disk_record_cost = 4 * sizeof(DiskRecord);
inline constexpr std::size_t disk_initial_capacity = 256;

[[nodiscard]] DiskRecord decode_disk_record(const Event &event,
                                            std::span<const std::byte> payload,
                                            unsigned pointer_bytes);

struct DiskOperation {
    EventTime completed{};
    EventTime started{};
    EventContext context{};
    std::uint32_t disk{};
    std::uint32_t bytes{};
    std::uint32_t tid{unknown_os_id};
    std::uint32_t pid{unknown_os_id};
    std::uint16_t cpu{};
    DiskOperationKind kind{};
    bool has_transfer{true};
    std::int32_t completion_error{INT32_MIN};
    [[nodiscard]] bool has_completion_status() const {
        return completion_error != INT32_MIN;
    }
};

class DiskIndex {
  public:
    DiskIndex() = default;
    DiskIndex(const CaptureSnapshot &capture, const DiskInput &input,
              std::size_t candidates, std::stop_token stop);
    DiskIndex(const CaptureSnapshot &perf, std::stop_token stop);
    [[nodiscard]] static bool is_candidate(const Event &event);
    [[nodiscard]] std::span<const DiskOperation> operations() const {
        return operations_;
    }
    [[nodiscard]] bool has_duration(DiskOperationKind kind) const {
        return (timed_kinds_ & (1U << static_cast<unsigned>(kind))) != 0;
    }
    [[nodiscard]] std::size_t candidates() const { return candidates_; }
    [[nodiscard]] std::size_t undecoded() const { return undecoded_; }
    [[nodiscard]] std::size_t omitted() const { return omitted_; }
    [[nodiscard]] bool limited() const { return limited_; }

  private:
    std::vector<DiskOperation> operations_;
    std::size_t candidates_{};
    std::size_t undecoded_{};
    std::size_t omitted_{};
    unsigned timed_kinds_{};
    bool limited_{};
};

} // namespace etl2md
