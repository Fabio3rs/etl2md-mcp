#pragma once

#include "etl2md/timeline.hpp"

namespace etl2md {

enum class FindingRule { ready_p99, cpu_hotspot_share, disk_write_rate };

inline constexpr std::array finding_rules{FindingRule::ready_p99,
                                          FindingRule::cpu_hotspot_share,
                                          FindingRule::disk_write_rate};

struct FindingsSummary {
    TimelineSelection window;
    std::uint64_t threshold{};
    std::uint64_t minimum{};
    std::uint64_t observations{};
    std::uint64_t hotspot_samples{};
    std::size_t candidates{};
    std::size_t below_minimum{};
};

[[nodiscard]] std::string_view finding_rule_name(FindingRule rule);
[[nodiscard]] std::string_view finding_rule_unit(FindingRule rule);
[[nodiscard]] bool finding_rule_available(const CaptureSnapshot &capture,
                                          FindingRule rule);

} // namespace etl2md
