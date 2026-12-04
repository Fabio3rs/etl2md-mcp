#pragma once

#include "etl2md/compare.hpp"

namespace etl2md {

struct CounterMeasurement {
    CounterCoverage coverage;
    std::uint64_t elapsed_series_ns{}, running_series_ns{};
};

struct CompareValue {
    std::optional<std::uint64_t> number;
    std::uint64_t first{};
    std::uint64_t last{};
    std::uint32_t stack{};
    std::uint64_t measured{};
    std::uint64_t observations{};
    std::string build{};
    std::uint64_t unresolved{}, undecidable{};
    std::optional<std::uint64_t> scheduler_retained_through{};
    std::optional<CounterMeasurement> counter{};
    std::optional<FutexCoverage> futex{};
    std::optional<FutexWaitWindow> ranked_futex_wait{};
    std::uint64_t submission{};
    std::vector<std::uint64_t> histogram_counts{};
    std::uint64_t status_undecidable{};
};

struct CompareRow {
    std::string name;
    CompareValue baseline, candidate;
    bool additive{true};
    std::optional<TimelineMetric> metric{};
};

struct CompareCoverage {
    std::uint64_t samples{}, mapped{}, ambiguous{}, unresolved{}, undecidable{};
    std::uint64_t total_period{};
};

struct ComparePlan {
    std::vector<CompareRow> rows;
    CompareCoverage baseline, candidate;
    std::uint64_t baseline_from{}, baseline_to{}, baseline_end{};
    std::uint64_t candidate_from{}, candidate_to{}, candidate_end{};
    std::size_t offset{};
    std::string cursor_prefix;
    std::string_view perf_event;
    std::string_view period_unit;
    std::string_view stat_unit;
    std::optional<std::uint32_t> baseline_metric_event, candidate_metric_event;
    std::size_t baseline_counter_series{}, candidate_counter_series{};
    const PerfRecording *baseline_recording{}, *candidate_recording{};
};

struct CompareDelta {
    std::uint64_t magnitude;
    bool negative;
};

struct CompareNormalized {
    std::optional<double> baseline, candidate, delta, delta_percent;
};

struct CompareNumbers {
    std::optional<CompareDelta> delta;
    std::optional<double> delta_percent, ratio;
    std::string_view status{"unavailable"};
    std::optional<CompareNormalized> per_second, per_work;
    std::optional<CompareNormalized> per_counter_running_second;
    std::optional<CompareNormalized> period_share;
    std::optional<CompareNormalized> gpu_active_share;
};

[[nodiscard]] std::string_view compare_unit(const CompareRow &row, const ComparePlan &plan);
[[nodiscard]] CompareNumbers compare_numbers(const CompareRow &row, const CompareSpec &spec,
                                              const ComparePlan &plan);

[[nodiscard]] Result<ComparePlan>
prepare_compare(const CaptureSnapshot &baseline,
                const CaptureSnapshot &candidate, const CompareSpec &spec,
                std::stop_token stop);

[[nodiscard]] Result<MarkdownPage>
render_compare_markdown(const CaptureSnapshot &baseline, const CaptureSnapshot &candidate,
                        const CompareSpec &spec, const ComparePlan &plan,
                        std::string_view artifact, std::stop_token stop,
                        std::string_view cursor_scope);

} // namespace etl2md
