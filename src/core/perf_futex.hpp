#pragma once

#include "etl2md/capture.hpp"

namespace etl2md {

enum class FutexTracepoint { other, entry, exit };

inline FutexTracepoint futex_tracepoint(const PerfMetric &metric) {
    if (metric.type == 2 && metric.name == "syscalls:sys_enter_futex") {
        return FutexTracepoint::entry;
    }
    if (metric.type == 2 && metric.name == "syscalls:sys_exit_futex") {
        return FutexTracepoint::exit;
    }
    return FutexTracepoint::other;
}

inline bool futex_lifetime_boundary(const Event &event) {
    return event.event_id == 4 || event.event_id == 7; // PERF_RECORD_EXIT or PERF_RECORD_FORK.
}

} // namespace etl2md
