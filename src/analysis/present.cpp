#include "etl2md/capture.hpp"

#include <map>
#include <set>
#include <stdexcept>

namespace etl2md {
namespace {

constexpr ProviderId dxgi{0xca, 0x11, 0xc0, 0x36, 0x01, 0x02, 0x4a, 0x2d,
                          0xa6, 0xad, 0xf0, 0x3c, 0xfe, 0xd5, 0xd3, 0xc9};
constexpr std::size_t max_starts = 1'000'000;
constexpr std::uint64_t dxgi_present_test = 1;

} // namespace

bool PresentIndex::is_candidate(const Event &event) {
    return event.provider == dxgi && event.event_id == 42 && event.opcode == 1;
}

PresentIndex::PresentIndex(const CaptureSnapshot &capture, std::stop_token stop) {
    const auto &identities = capture.identities();
    std::set<std::uint32_t> known_pids;
    for (const auto &process : identities.lifetimes(EntityKind::process)) {
        known_pids.insert(process.os_id);
    }
    // Events are time ordered. A start whose properties are missing breaks all
    // chains for its PID because its swap chain cannot be ruled out.
    using Key = std::pair<std::uint32_t, std::uint64_t>;
    struct Previous {
        EventTime time;
        std::uint32_t process;
    };
    std::map<Key, Previous> previous;
    const auto events = capture.events();
    for (std::size_t i = 0; i < events.size(); ++i) {
        if (i % 4096 == 0 && stop.stop_requested()) {
            throw std::runtime_error("CANCELLED: DXGI Present indexing cancelled");
        }
        const auto &event = events[i];
        if (!is_candidate(event)) {
            continue;
        }
        if (++coverage_.starts > max_starts) {
            ++coverage_.omitted;
            continue;
        }
        std::optional<std::uint64_t> chain, flags;
        for (const auto &property : capture.properties(event)) {
            if (const auto *value = std::get_if<std::uint64_t>(&property.value)) {
                const auto name = capture.property_name(property);
                if (name == "pIDXGISwapChain") {
                    chain = *value;
                } else if (name == "Flags") {
                    flags = *value;
                }
            }
        }
        if (flags && (*flags & dxgi_present_test)) {
            ++coverage_.tests;
            continue;
        }
        const auto pid = event.header_pid;
        if (event.time_ns == unknown_time || pid == unknown_os_id || pid == 0) {
            ++coverage_.unusable;
            continue;
        }
        auto &current = starts_.emplace_back(PresentStart{event.time_ns, i});
        if (!flags || !chain || *chain == 0) {
            ++coverage_.unusable;
            auto first = previous.lower_bound({pid, 0});
            while (first != previous.end() && first->first.first == pid) {
                first = previous.erase(first);
            }
            continue;
        }
        const EventTime time{event.time_ns, event.sequence};
        const auto process = identities.at(EntityKind::process, pid, time);
        current.swap_chain = *chain;
        current.process = process;
        const Key key{pid, *chain};
        const auto [older, inserted] = previous.try_emplace(key, Previous{time, process});
        if (!inserted) {
            const auto last = older->second;
            older->second = {time, process};
            // With observed lifetimes for this PID, wait for both endpoints
            // to resolve to the same instance before attributing an interval.
            if (last.process == process && (process != 0 || !known_pids.contains(pid)) &&
                time.ns > last.time.ns) {
                current.previous_sequence = last.time.sequence;
                current.interval_ns = time.ns - last.time.ns;
                ++coverage_.intervals;
                coverage_.unverified_intervals += process == 0;
            }
        }
    }
}

} // namespace etl2md
