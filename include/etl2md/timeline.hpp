#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace etl2md {

enum class TimelineMetric {
    events,
    cpu_samples,
    scheduled_ns,
    ready_ns,
    disk_read_bytes,
    disk_write_bytes,
    file_read_bytes,
    file_write_bytes
};

inline constexpr std::array timeline_metrics{
    TimelineMetric::events,          TimelineMetric::cpu_samples,
    TimelineMetric::scheduled_ns,    TimelineMetric::ready_ns,
    TimelineMetric::disk_read_bytes, TimelineMetric::disk_write_bytes,
    TimelineMetric::file_read_bytes, TimelineMetric::file_write_bytes};

struct TimelineRow {
    std::uint64_t start{};
    std::uint64_t end{};
    std::uint64_t records{};
    std::uint64_t observed{};
    std::uint64_t sum{};
    std::uint64_t minimum{};
    std::uint64_t maximum{};
    std::uint64_t first_evidence{};
    std::uint64_t last_evidence{};
    bool overflow{};
};

struct TimelineSelection {
    std::uint64_t from{};
    std::uint64_t to{};
    std::uint64_t width{};
};

class CaptureSnapshot;
[[nodiscard]] std::string_view timeline_metric_name(TimelineMetric metric);
[[nodiscard]] bool timeline_metric_available(const CaptureSnapshot &capture,
                                             TimelineMetric metric);

} // namespace etl2md
