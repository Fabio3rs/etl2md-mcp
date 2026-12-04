#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

[[nodiscard]] inline EventTime offcpu_start(const ReadyInterval &row) {
    return row.ready_from_switch ? row.latency.first : row.blocked_since;
}

[[nodiscard]] bool offcpu_available(const CaptureSnapshot &capture);
[[nodiscard]] Result<void> populate_offcpu(const CaptureSnapshot &capture,
                                           const QuerySpec &spec, QueryResult &result,
                                           std::stop_token stop);

} // namespace etl2md
