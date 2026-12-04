#pragma once

#include "etl2md/lifetime.hpp"
#include "etl2md/record_store.hpp"

#include <optional>
#include <stop_token>

namespace etl2md {

struct SwitchThreads {
    std::uint32_t incoming{unknown_os_id};
    std::uint32_t outgoing{unknown_os_id};
    std::uint8_t outgoing_state{255};
    std::uint8_t wait_reason{255};
    [[nodiscard]] bool valid() const {
        return incoming != unknown_os_id && outgoing != unknown_os_id;
    }
    [[nodiscard]] bool leaves_ready() const {
        return valid() && outgoing != 0 && outgoing != incoming &&
               outgoing_state == 1;
    }
};

struct ScheduleSwitch {
    EventTime time;
    SwitchThreads threads;
    std::uint16_t cpu{};
};

struct ReadyNotice {
    EventTime time;
    std::uint32_t tid{unknown_os_id};
    std::uint8_t flags{};
    [[nodiscard]] bool usable() const {
        return tid != unknown_os_id && tid != 0 && time.ns != unknown_time &&
               (flags & 0x06) == 0;
    }
};

struct SchedulerInput {
    std::uint64_t seen{};
    std::vector<ScheduleSwitch> switches;
    std::uint64_t ready_seen{};
    std::vector<ReadyNotice> ready;
    std::size_t ready_budget{16U * 1024U * 1024U};
    bool order_by_time{};
    [[nodiscard]] bool has_ready_evidence() const;
};

struct ScheduledInterval {
    EventTime first;
    EventTime last;
    EventContext context;
    std::uint32_t pid{unknown_os_id};
    std::uint32_t tid{unknown_os_id};
    std::uint16_t cpu{};
};

struct ReadyInterval {
    ScheduledInterval latency;
    EventTime blocked_since;
    std::uint8_t wait_reason{255};
    bool ready_from_switch{};
};

// Ingestion caps switch vector growth. Two switch buffers can coexist
// during a reallocation, before the interval vector is built.
static_assert(sizeof(ScheduleSwitch) <= sizeof(ScheduledInterval));
inline constexpr std::size_t scheduler_record_cost =
    sizeof(ScheduleSwitch) + sizeof(ScheduledInterval);
// Include the correlation state for each distinct observed ReadyThread TID.
inline constexpr std::size_t ready_thread_state_cost = 80;
inline constexpr std::size_t ready_record_cost =
    sizeof(ReadyNotice) + sizeof(ReadyInterval) + ready_thread_state_cost;

[[nodiscard]] SwitchThreads decode_cswitch(std::span<const std::byte> payload,
                                           unsigned version);
[[nodiscard]] ReadyNotice
decode_ready_thread(std::span<const std::byte> payload, unsigned version,
                    EventTime time);

class SchedulerIndex {
  public:
    SchedulerIndex() = default;
    SchedulerIndex(const SchedulerInput &input, const LifetimeIndex &identities,
                   std::stop_token stop, EventBacking backing = EventBacking::memory);

    [[nodiscard]] std::span<const ScheduledInterval> intervals() const {
        return intervals_;
    }
    [[nodiscard]] std::uint64_t longest_interval_ns() const {
        return longest_interval_ns_;
    }
    [[nodiscard]] std::uint64_t records() const { return records_; }
    [[nodiscard]] std::size_t retained() const { return retained_; }
    [[nodiscard]] std::size_t malformed() const { return malformed_; }
    [[nodiscard]] std::size_t gaps() const { return gaps_; }
    [[nodiscard]] std::size_t observed_cpus() const { return observed_cpus_; }
    [[nodiscard]] bool limited() const { return records_ > retained_; }
    [[nodiscard]] std::optional<std::uint64_t> retained_through(bool needs_wakeups) const;
    [[nodiscard]] std::span<const ReadyInterval> ready_intervals() const {
        return ready_intervals_;
    }
    [[nodiscard]] std::uint64_t ready_records() const { return ready_records_; }
    [[nodiscard]] std::size_t ready_retained() const { return ready_retained_; }
    [[nodiscard]] std::size_t ready_ignored() const { return ready_ignored_; }
    [[nodiscard]] std::size_t ready_censored() const { return ready_censored_; }
    [[nodiscard]] std::span<const ScheduledInterval> blocked_intervals() const {
        return blocked_intervals_.view();
    }
    [[nodiscard]] bool has_ready_evidence() const {
        return ready_records_ != 0 || ready_switch_records_ != 0;
    }
    [[nodiscard]] std::size_t ready_switch_records() const {
        return ready_switch_records_;
    }
    [[nodiscard]] std::size_t ready_from_switch() const {
        return ready_from_switch_;
    }
    [[nodiscard]] std::size_t ready_switch_skipped() const {
        return ready_switch_skipped_;
    }

  private:
    void correlate_ready(const SchedulerInput &input,
                         const LifetimeIndex &identities, std::stop_token stop);
    std::vector<ScheduledInterval> intervals_;
    std::vector<ReadyInterval> ready_intervals_;
    RecordStore<ScheduledInterval> blocked_intervals_;
    std::uint64_t longest_interval_ns_{};
    std::uint64_t last_retained_switch_ns_{}, last_retained_wakeup_ns_{};
    std::uint64_t records_{};
    std::size_t retained_{};
    std::size_t malformed_{};
    std::size_t gaps_{};
    std::size_t observed_cpus_{};
    std::uint64_t ready_records_{};
    std::size_t ready_retained_{};
    std::size_t ready_ignored_{};
    std::size_t ready_censored_{};
    std::size_t ready_switch_records_{};
    std::size_t ready_from_switch_{};
    std::size_t ready_switch_skipped_{};
};

} // namespace etl2md
