#include "etl2md/scheduler.hpp"

#include <algorithm>
#include <map>
#include <stdexcept>

namespace etl2md {
namespace {

std::uint32_t read_tid(std::span<const std::byte, 4> bytes) {
    std::uint32_t value = 0;
    for (unsigned i = 0; i < bytes.size(); ++i) {
        value |= std::to_integer<std::uint32_t>(bytes[i]) << (8 * i);
    }
    return value;
}

struct ThreadReadyState {
    const ReadyNotice *pending{};
    EventTime switch_out;
    std::uint8_t wait_reason{255};
    bool ambiguous{};
    bool left_ready{};
    std::uint16_t switch_out_cpu{};
};

} // namespace

SwitchThreads decode_cswitch(std::span<const std::byte> payload,
                             unsigned version) {
    // v4 changes byte 13 from wait mode to thread flags. The fields below
    // have the same offsets in both 24-byte layouts.
    if ((version != 2 && version != 4) || payload.size() != 24) {
        return {};
    }
    return {read_tid(payload.first<4>()), read_tid(payload.subspan<4, 4>()),
            std::to_integer<std::uint8_t>(payload[14]),
            std::to_integer<std::uint8_t>(payload[12])};
}

ReadyNotice decode_ready_thread(std::span<const std::byte> payload,
                                unsigned version, EventTime time) {
    if (version != 2 || payload.size() != 8) {
        return {.time = time};
    }
    return {time, read_tid(payload.first<4>()),
            std::to_integer<std::uint8_t>(payload[6])};
}

bool SchedulerInput::has_ready_evidence() const {
    return ready_seen != 0 ||
           std::ranges::any_of(switches, [](const ScheduleSwitch &entry) {
               return entry.threads.leaves_ready();
           });
}

SchedulerIndex::SchedulerIndex(const SchedulerInput &input,
                               const LifetimeIndex &identities,
                               std::stop_token stop, EventBacking backing)
    : blocked_intervals_(backing), records_(input.seen), retained_(input.switches.size()) {
    std::map<std::uint16_t, ScheduleSwitch> previous;
    intervals_.reserve(input.switches.size());
    for (const auto &next : input.switches) {
        if (stop.stop_requested()) {
            throw std::runtime_error(
                "CANCELLED: scheduler correlation cancelled");
        }
        if (next.time.ns != unknown_time) {
            last_retained_switch_ns_ = std::max(last_retained_switch_ns_, next.time.ns);
        }
        const bool valid = next.threads.valid() && next.time.ns != unknown_time;
        malformed_ += !valid;
        auto [entry, inserted] = previous.try_emplace(next.cpu, next);
        if (inserted) {
            continue;
        }
        const auto first = entry->second;
        entry->second = next;
        if (!valid || !first.threads.valid() || first.time.ns == unknown_time ||
            first.time > next.time ||
            first.threads.incoming != next.threads.outgoing) {
            ++gaps_;
            continue;
        }
        if (first.time.ns == next.time.ns) {
            continue;
        }
        const auto tid = next.threads.outgoing;
        const auto thread =
            tid == 0 ? 0 : identities.at(EntityKind::thread, tid, first.time);
        if (tid != 0 &&
            thread != identities.at(EntityKind::thread, tid, next.time)) {
            ++gaps_;
            continue;
        }
        const auto *owner = identities.by_id(EntityKind::thread, thread);
        longest_interval_ns_ =
            std::max(longest_interval_ns_, next.time.ns - first.time.ns);
        intervals_.push_back(
            {first.time,
             next.time,
             {owner ? owner->owner_instance : 0, thread},
             owner ? owner->owner_pid : (tid == 0 ? 0 : unknown_os_id),
             tid,
             next.cpu});
    }
    observed_cpus_ = previous.size();
    std::ranges::sort(intervals_, {}, &ScheduledInterval::first);
    if (input.has_ready_evidence()) {
        correlate_ready(input, identities, stop);
    }
}

std::optional<std::uint64_t> SchedulerIndex::retained_through(bool needs_wakeups) const {
    if (!needs_wakeups) {
        return limited() ? std::optional(last_retained_switch_ns_) : std::nullopt;
    }
    if (!limited() && ready_records_ == ready_retained_) {
        return std::nullopt;
    }
    // A truncated wakeup stream can stop correlation before the last switch.
    return ready_records_ > ready_retained_
        ? std::min(last_retained_switch_ns_, last_retained_wakeup_ns_)
        : last_retained_switch_ns_;
}

void SchedulerIndex::correlate_ready(const SchedulerInput &input,
                                     const LifetimeIndex &identities,
                                     std::stop_token stop) {
    ready_records_ = input.ready_seen;
    ready_retained_ = input.ready.size();
    std::map<std::uint32_t, ThreadReadyState> threads;
    for (const auto &notice : input.ready) {
        if (notice.time.ns != unknown_time) {
            last_retained_wakeup_ns_ = std::max(last_retained_wakeup_ns_, notice.time.ns);
        }
        if (notice.usable()) {
            threads.try_emplace(notice.tid);
        }
    }
    const auto notice_capacity =
        std::min(input.ready_budget / ready_record_cost,
                 std::max(std::size_t{256}, 2 * ready_retained_));
    const auto explicit_cost = notice_capacity * sizeof(ReadyNotice) +
                               ready_retained_ * sizeof(ReadyInterval) +
                               threads.size() * ready_thread_state_cost;
    std::size_t waiting_switches = 0;
    for (const auto &entry : input.switches) {
        ready_switch_records_ += entry.threads.leaves_ready();
        waiting_switches += entry.threads.valid() && entry.threads.outgoing_state == 5;
    }
    const auto switch_capacity = std::min(
        ready_switch_records_,
        (input.ready_budget - std::min(input.ready_budget, explicit_cost)) /
            (sizeof(ReadyInterval) + ready_thread_state_cost));
    ready_intervals_.reserve(ready_retained_ + switch_capacity);
    // A pair consumes one retained switch-out and one retained wakeup.
    blocked_intervals_.reserve(std::min(ready_retained_, waiting_switches));
    std::size_t switches_admitted = 0;
    auto ready = input.ready.begin();
    std::optional<EventTime> last_invalid_switch;
    const auto before = [&](EventTime left, EventTime right) {
        return input.order_by_time ? left < right
                                   : left.sequence < right.sequence;
    };
    const auto after_last_gap = [&](EventTime time) {
        return !last_invalid_switch || before(*last_invalid_switch, time);
    };
    const auto read_notice = [&](const ReadyNotice &notice, bool switches_observed) {
        if (!notice.usable()) {
            ++ready_ignored_;
            if (const auto found = threads.find(notice.tid);
                found != threads.end()) {
                found->second = {};
            }
            return;
        }
        ++ready_censored_;
        auto &state = threads.at(notice.tid);
        if (state.pending && after_last_gap(state.pending->time)) {
            state.ambiguous = true;
        } else {
            if (switches_observed && !state.left_ready &&
                state.switch_out.ns != unknown_time && after_last_gap(state.switch_out) &&
                state.switch_out <= notice.time) {
                const auto thread = identities.at(EntityKind::thread, notice.tid, notice.time);
                if (thread == identities.at(EntityKind::thread, notice.tid, state.switch_out)) {
                    const auto *owner = identities.by_id(EntityKind::thread, thread);
                    blocked_intervals_.push_back({state.switch_out, notice.time,
                        {owner ? owner->owner_instance : 0, thread},
                        owner ? owner->owner_pid : unknown_os_id, notice.tid,
                        state.switch_out_cpu});
                }
            }
            state.pending = &notice;
            state.ambiguous = false;
        }
    };
    const auto checkpoint = [&] {
        if (stop.stop_requested()) {
            throw std::runtime_error(
                "CANCELLED: scheduler correlation cancelled");
        }
    };
    for (const auto &dispatch : input.switches) {
        checkpoint();
        while (ready != input.ready.end() &&
               before(ready->time, dispatch.time)) {
            read_notice(*ready++, true);
        }
        if (ready_records_ > ready_retained_ &&
            (input.ready.empty() ||
             before(input.ready.back().time, dispatch.time))) {
            break;
        }
        if (!dispatch.threads.valid() || dispatch.time.ns == unknown_time) {
            last_invalid_switch = dispatch.time;
            continue;
        }
        auto outgoing = threads.find(dispatch.threads.outgoing);
        const bool left_ready = dispatch.threads.leaves_ready();
        const bool admit = left_ready && switches_admitted < switch_capacity;
        if (admit) {
            ++switches_admitted;
            outgoing = threads.try_emplace(dispatch.threads.outgoing).first;
        } else if (left_ready) {
            ++ready_switch_skipped_;
        }
        if (outgoing != threads.end()) {
            outgoing->second = {};
            if (admit || dispatch.threads.outgoing_state == 5) {
                outgoing->second.switch_out = dispatch.time;
                outgoing->second.left_ready = admit;
                outgoing->second.wait_reason = dispatch.threads.wait_reason;
                outgoing->second.switch_out_cpu = dispatch.cpu;
            }
        }
        const auto tid = dispatch.threads.incoming;
        const auto incoming = threads.find(tid);
        if (incoming == threads.end()) {
            continue;
        }
        const auto state = incoming->second;
        incoming->second = {};
        const bool from_switch = state.pending == nullptr && state.left_ready;
        const auto ready_time = state.pending ? state.pending->time
                                : from_switch ? state.switch_out
                                              : EventTime{};
        if (ready_time.ns == unknown_time || state.ambiguous ||
            !after_last_gap(ready_time) || ready_time > dispatch.time) {
            continue;
        }
        const auto thread =
            identities.at(EntityKind::thread, tid, dispatch.time);
        if (thread != identities.at(EntityKind::thread, tid, ready_time)) {
            continue;
        }
        const auto *owner = identities.by_id(EntityKind::thread, thread);
        const bool blocked =
            !state.left_ready && state.switch_out.ns != unknown_time &&
            after_last_gap(state.switch_out) &&
            state.switch_out <= ready_time &&
            thread == identities.at(EntityKind::thread, tid, state.switch_out);
        ready_intervals_.push_back(
            {{ready_time,
              dispatch.time,
              {owner ? owner->owner_instance : 0, thread},
              owner ? owner->owner_pid : unknown_os_id,
              tid,
              dispatch.cpu},
             blocked ? state.switch_out : EventTime{},
             blocked ? state.wait_reason : std::uint8_t{255},
             from_switch});
        ready_from_switch_ += from_switch;
        ready_censored_ -= !from_switch;
    }
    while (ready != input.ready.end()) {
        checkpoint();
        read_notice(*ready++, records_ == retained_ && ready_records_ == ready_retained_);
    }
    std::ranges::sort(ready_intervals_, {},
                      [](const auto &entry) { return entry.latency.last; });
    std::ranges::sort(blocked_intervals_.view(), {}, &ScheduledInterval::last);
}

} // namespace etl2md
