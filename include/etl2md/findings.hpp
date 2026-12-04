#pragma once

#include "etl2md/timeline.hpp"

namespace etl2md {

enum class FindingRule {
    ready_p99, cpu_hotspot_share, disk_write_rate, file_write_rate, usb_latency,
    dxgi_present_spike, rss_anon_growth, file_sync_latency, rss_file_growth, rss_shared_growth,
    page_fault_burst, usb_failures, cpu_function_share, dxgi_relative_spike, futex_wait_latency
};

[[nodiscard]] constexpr bool finding_is_present(FindingRule rule) {
    return rule == FindingRule::dxgi_present_spike || rule == FindingRule::dxgi_relative_spike;
}

[[nodiscard]] constexpr bool finding_is_cpu(FindingRule rule) {
    return rule == FindingRule::cpu_hotspot_share || rule == FindingRule::cpu_function_share;
}

[[nodiscard]] constexpr bool finding_is_usb(FindingRule rule) {
    return rule == FindingRule::usb_latency || rule == FindingRule::usb_failures;
}
enum class DiagnosisState {
    observation, threshold_not_met, insufficient, missing, metric_needed
};

inline constexpr std::array finding_rules{FindingRule::ready_p99,
                                          FindingRule::cpu_hotspot_share,
                                          FindingRule::disk_write_rate,
                                          FindingRule::file_write_rate,
                                          FindingRule::usb_latency,
                                          FindingRule::dxgi_present_spike,
                                          FindingRule::rss_anon_growth,
                                          FindingRule::rss_file_growth,
                                          FindingRule::rss_shared_growth,
                                          FindingRule::page_fault_burst,
                                          FindingRule::file_sync_latency,
                                          FindingRule::usb_failures,
                                          FindingRule::cpu_function_share,
                                          FindingRule::dxgi_relative_spike,
                                          FindingRule::futex_wait_latency};

struct CounterCoverage {
    std::uint64_t no_delta{}, clipped{}, incomplete_running{};
};

struct FutexCoverage {
    std::uint64_t attempts{}, unknown_entries{}, other_returns{}, unknown_returns{}, unpaired{};
    bool pairing_censored{};
};

struct FindingsSummary {
    TimelineSelection window;
    std::uint64_t threshold{};
    std::uint64_t minimum{};
    std::uint64_t observations{};
    std::uint64_t hotspot_samples{};
    std::uint64_t symbolized_samples{};
    std::uint64_t usb_failed_completions{};
    std::size_t candidates{};
    std::size_t below_minimum{};
    std::optional<CounterCoverage> counter{};
    std::optional<FutexCoverage> futex{};
};

[[nodiscard]] std::string_view finding_rule_name(FindingRule rule);
[[nodiscard]] std::string_view finding_rule_unit(FindingRule rule);
[[nodiscard]] std::optional<TimelineMetric> finding_rss_metric(FindingRule rule);
[[nodiscard]] bool finding_rule_available(const CaptureSnapshot &capture,
                                          FindingRule rule);
[[nodiscard]] std::string_view finding_rule_basis(FindingRule rule);
[[nodiscard]] std::string_view finding_rule_limitation(FindingRule rule);
[[nodiscard]] std::string_view diagnosis_state_name(DiagnosisState state);

} // namespace etl2md
