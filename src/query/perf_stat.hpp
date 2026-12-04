#pragma once

#include "etl2md/capture.hpp"

namespace etl2md {

struct TimedStatReading {
    std::optional<std::uint64_t> delta;
    std::optional<std::uint64_t> id;
    std::optional<std::int32_t> cpu;
    std::optional<std::uint32_t> thread_index;
    std::uint64_t interval{}, enabled{}, running{}, previous{};
};

inline TimedStatReading timed_stat_reading(const CaptureSnapshot &capture, const Event &event) {
    TimedStatReading reading;
    for (const auto &property : capture.properties(event)) {
        const auto name = capture.property_name(property);
        if (name == "perf.stat.cpu") {
            if (const auto *cpu = std::get_if<std::int64_t>(&property.value); cpu && *cpu >= -1 && *cpu <= INT32_MAX) {
                reading.cpu = static_cast<std::int32_t>(*cpu);
            }
            continue;
        }
        const auto *number = std::get_if<std::uint64_t>(&property.value);
        if (!number) {
            continue;
        }
        if (name == "perf.stat.id") {
            reading.id = *number;
        } else if (name == "perf.stat.thread_index" && *number <= UINT32_MAX) {
            reading.thread_index = static_cast<std::uint32_t>(*number);
        } else if (name == "perf.stat.delta") {
            reading.delta = *number;
        } else if (name == "perf.stat.interval_ns") {
            reading.interval = *number;
        } else if (name == "perf.stat.delta_enabled_ns") {
            reading.enabled = *number;
        } else if (name == "perf.stat.delta_running_ns") {
            reading.running = *number;
        } else if (name == "perf.stat.previous_event") {
            reading.previous = *number;
        }
    }
    return reading;
}

} // namespace etl2md
