#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

inline constexpr std::size_t max_projected_metrics = 12;
enum class MetricAbsent { unobserved, overflow };
using ProjectedMetric = std::variant<MetricAbsent, std::uint64_t, double>;

[[nodiscard]] std::string_view query_measure_name(QueryMeasure measure);
[[nodiscard]] Result<QueryMeasure> parse_query_measure(std::string_view name);
[[nodiscard]] Result<std::vector<QueryMeasure>> parse_query_measures(std::string_view names);
[[nodiscard]] std::vector<QueryMeasure>
group_projection_fields(const CaptureSnapshot &capture, View view);
[[nodiscard]] std::vector<QueryMeasure> timeline_projection_fields(TimelineMetric metric);
[[nodiscard]] Result<void> validate_projection(const CaptureSnapshot &capture, const QuerySpec &spec);
[[nodiscard]] std::optional<std::size_t> projected_quantile(QueryMeasure measure);
[[nodiscard]] std::array<std::optional<QueryMeasure>, 2> projection_components(const QuerySpec &spec);
[[nodiscard]] bool reports_group_coverage(const QuerySpec &spec);
[[nodiscard]] std::optional<GroupSortField> projected_evidence_field(std::span<const QueryMeasure> metrics);
[[nodiscard]] std::string projection_label(QueryMeasure measure, const QuerySpec &spec);
[[nodiscard]] ProjectedMetric projected_value(QueryMeasure measure, const GroupRow &row,
                                              const QuerySpec &spec, const QueryResult &result);
[[nodiscard]] ProjectedMetric projected_value(QueryMeasure measure, const TimelineRow &row,
                                              const QuerySpec &spec);

} // namespace etl2md
