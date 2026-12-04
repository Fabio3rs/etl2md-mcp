#pragma once

#include "etl2md/query.hpp"

#include <array>
#include <string_view>
#include <vector>

namespace etl2md {

inline constexpr std::array<std::string_view, 6> rss_growth_filters{
    "from_ns", "to_ns", "process", "pid", "header_pid", "perf_event"};
inline constexpr std::array<std::string_view, 10> futex_wait_filters{
    "from_ns", "to_ns", "process", "pid", "thread", "tid", "header_pid", "header_tid", "cpu", "where"};

[[nodiscard]] std::vector<std::string_view> diagnosis_filters(CaptureSource source,
                                                               FindingRule rule);
[[nodiscard]] Result<void> populate_findings(const CaptureSnapshot &capture,
                                             const QuerySpec &spec,
                                             QueryResult &result,
                                             std::stop_token stop);
[[nodiscard]] Result<void> populate_diagnosis(const CaptureSnapshot &capture,
                                              const QuerySpec &spec,
                                              QueryResult &result,
                                              std::stop_token stop);
[[nodiscard]] Result<std::vector<FutexFinding>> timeline_futex_waits(
    const CaptureSnapshot &capture, const EventFilter &filter, QueryResult &result, std::stop_token stop);

} // namespace etl2md
