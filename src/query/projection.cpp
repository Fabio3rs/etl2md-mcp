#include "projection.hpp"

#include <algorithm>
#include <cmath>

namespace etl2md {
namespace {

using enum QueryMeasure;
constexpr auto names = std::to_array<std::string_view>({
    "count", "samples", "share", "bytes", "known_bytes", "period", "known_periods",
    "failures", "known_status", "known_durations", "observed", "min", "max", "sum", "mean",
    "variance", "stddev", "p1", "p25", "p50", "p75", "p90", "p95", "p99",
    "p999", "rate", "above_threshold", "active_percent", "at_or_above_threshold",
    "busy_percent", "coverage_percent", "distinct_count", "known_count", "missing_count"});
constexpr auto unobserved = MetricAbsent::unobserved;
constexpr auto overflow = MetricAbsent::overflow;

ProjectedMetric observed_integer(bool known, std::uint64_t value) {
    return known ? ProjectedMetric(value) : ProjectedMetric(unobserved);
}

} // namespace

std::string_view query_measure_name(QueryMeasure measure) {
    const auto index = static_cast<std::size_t>(measure);
    return index < names.size() ? names[index] : std::string_view{};
}

Result<QueryMeasure> parse_query_measure(std::string_view name) {
    const auto match = std::ranges::find(names, name);
    if (match == names.end()) {
        return std::unexpected("INVALID_ARGUMENT: unknown projected metric; see describe");
    }
    return static_cast<QueryMeasure>(match - names.begin());
}

Result<std::vector<QueryMeasure>> parse_query_measures(std::string_view text) {
    std::vector<QueryMeasure> result;
    for (;;) {
        if (result.size() == max_projected_metrics) {
            return std::unexpected("INVALID_ARGUMENT: at most 12 projected metrics");
        }
        const auto comma = text.find(',');
        const auto measure = parse_query_measure(text.substr(0, comma));
        if (!measure) {
            return std::unexpected(measure.error());
        }
        result.push_back(*measure);
        if (comma == std::string_view::npos) {
            return result;
        }
        text.remove_prefix(comma + 1);
    }
}

std::vector<QueryMeasure> group_projection_fields(const CaptureSnapshot &capture, View view) {
    const bool perf = capture.metadata().source == CaptureSource::perf;
    if (view == View::events) {
        return {count, share, distinct_count, known_count, missing_count};
    }
    if (view == View::scheduler_migrations || view == View::scheduler_wakeups) {
        return {count, share};
    }
    if (view == View::cpu_hotspots) {
        return perf ? std::vector{count, samples, share, period, known_periods}
                    : std::vector{count, samples, share};
    }
    if (view == View::usb_io || view == View::file_io || view == View::disk_io) {
        std::vector fields{count, share, bytes, known_bytes, failures, known_status};
        if (view != View::disk_io || !perf) {
            fields.insert(fields.end(), {known_durations, min, max, sum, mean, variance,
                                         stddev, p1, p25, p50, p75, p90, p95, p99, p999});
        }
        return fields;
    }
    return {};
}

std::vector<QueryMeasure> timeline_projection_fields(TimelineMetric metric) {
    std::vector fields{count, observed};
    if (!timeline_is_memory_gauge(metric)) {
        fields.push_back(sum);
    }
    if (metric == TimelineMetric::cpu_samples) {
        fields.push_back(samples);
    }
    if (timeline_has_rate(metric)) {
        fields.push_back(rate);
    }
    if (metric == TimelineMetric::dxgkrnl_render_active_ns) {
        fields.push_back(active_percent);
    }
    if (metric == TimelineMetric::scheduled_ns) {
        fields.insert(fields.end(), {busy_percent, coverage_percent});
    }
    if (metric != TimelineMetric::events && metric != TimelineMetric::cpu_samples) {
        fields.insert(fields.end(), {min, max, mean, variance, stddev,
                                     p1, p25, p50, p75, p90, p95, p99, p999, above_threshold, at_or_above_threshold});
        if (timeline_has_rate(metric)) {
            fields.push_back(bytes);
        }
        if (timeline_has_status(metric)) {
            fields.insert(fields.end(), {failures, known_status});
        }
    }
    return fields;
}

Result<void> validate_projection(const CaptureSnapshot &capture, const QuerySpec &spec) {
    if (spec.metrics.empty()) {
        return {};
    }
    if (spec.metrics.size() > max_projected_metrics) {
        return std::unexpected("INVALID_ARGUMENT: at most 12 projected metrics");
    }
    const auto available = spec.view == View::timeline
        ? timeline_projection_fields(spec.metric.value_or(TimelineMetric::events))
        : spec.group_by.empty() ? std::vector<QueryMeasure>{} : group_projection_fields(capture, spec.view);
    if (available.empty()) {
        return std::unexpected("INVALID_ARGUMENT: metric projection requires timeline or a supported grouped view");
    }
    std::array<bool, names.size()> seen{};
    for (const auto measure : spec.metrics) {
        if ((measure == distinct_count || measure == known_count || measure == missing_count) && !spec.distinct_by) {
            return std::unexpected("INVALID_ARGUMENT: distinct statistics require distinct_by");
        }
        if (std::ranges::find(available, measure) == available.end()) {
            return std::unexpected("INVALID_ARGUMENT: projected metric unavailable for this view; see describe");
        }
        const auto i = static_cast<std::size_t>(measure);
        if (seen[i]) {
            return std::unexpected("INVALID_ARGUMENT: duplicate projected metric");
        }
        seen[i] = true;
    }
    return {};
}

std::optional<std::size_t> projected_quantile(QueryMeasure measure) {
    if (measure < p1 || measure > p999) {
        return std::nullopt;
    }
    return static_cast<std::size_t>(measure) - static_cast<std::size_t>(p1);
}

std::array<std::optional<QueryMeasure>, 2> projection_components(const QuerySpec &spec) {
    const auto includes = [&](QueryMeasure measure) {
        return std::ranges::find(spec.metrics, measure) != spec.metrics.end();
    };
    std::optional<QueryMeasure> share_weight;
    if (includes(share)) {
        const auto basis = spec.coverage.measure();
        const auto weight = basis == CoverageMeasure::bytes ? bytes : basis == CoverageMeasure::period ? period : count;
        if (!includes(weight) && !(weight == count && includes(samples))) {
            share_weight = weight;
        }
    }
    const bool is_rate = includes(rate);
    const bool has_distribution = std::ranges::any_of(spec.metrics, [](QueryMeasure measure) {
        return measure == mean || measure == variance || measure == stddev ||
               measure == above_threshold || measure == at_or_above_threshold ||
               projected_quantile(measure).has_value();
    });
    const auto denominator = spec.view == View::timeline ? observed : known_durations;
    const auto metric = spec.metric.value_or(TimelineMetric::events);
    const bool record_rate = is_rate && (metric == TimelineMetric::events || metric == TimelineMetric::cpu_samples);
    const bool show_count = (has_distribution || !spec.histogram_bounds.empty() ||
                             (is_rate && !record_rate)) && !includes(denominator);
    const auto total = record_rate ? count : sum;
    const bool show_total = (is_rate || includes(active_percent)) && !includes(sum) &&
        (record_rate ? !includes(count) && !includes(samples) && !includes(observed) : !includes(bytes));
    if (includes(busy_percent) && !includes(coverage_percent)) {
        return {coverage_percent, show_count ? std::optional(denominator) : std::nullopt};
    }
    return {show_total ? std::optional(total) : share_weight,
            show_count ? std::optional(denominator) : std::nullopt};
}

bool reports_group_coverage(const QuerySpec &spec) {
    return spec.coverage.enabled() || std::ranges::find(spec.metrics, share) != spec.metrics.end();
}

std::optional<GroupSortField> projected_evidence_field(std::span<const QueryMeasure> metrics) {
    for (const auto measure : metrics) {
        if (measure == min) {
            return GroupSortField::min;
        }
        if (measure == max) {
            return GroupSortField::max;
        }
        if (measure == busy_percent) {
            return GroupSortField::busy_percent;
        }
        if (const auto index = projected_quantile(measure)) {
            return static_cast<GroupSortField>(
                static_cast<std::size_t>(GroupSortField::p1) + *index);
        }
    }
    return std::nullopt;
}

std::string projection_label(QueryMeasure measure, const QuerySpec &spec) {
    const auto metric = spec.metric.value_or(TimelineMetric::events);
    const auto measurement_unit = spec.view == View::timeline ? timeline_measurement(metric).unit : "ns";
    const bool duration = measurement_unit == "ns";
    const bool byte_metric = measurement_unit == "bytes";
    const bool pages = measurement_unit == "pages";
    const std::string_view unit = duration ? " (ns)" : byte_metric ? " (bytes)" : pages ? " (pages)" : "";
    switch (measure) {
    case count: return "Records";
    case samples: return "Samples";
    case share: return "Share (%)";
    case bytes: return "Transferred bytes";
    case known_bytes: return "Known bytes";
    case period: return "Period sum";
    case known_periods: return "Known periods";
    case failures: return "Failures";
    case known_status: return "Known status";
    case known_durations: return "Known durations";
    case distinct_count: return "Distinct values";
    case known_count: return "Known values";
    case missing_count: return "Missing values";
    case observed: return "Observed";
    case variance: return duration ? "Variance (ns²)" : byte_metric ? "Variance (bytes²)"
                                  : pages ? "Variance (pages²)" : "Variance";
    case stddev: return "Stddev" + std::string(unit);
    case rate: return byte_metric ? "Rate (bytes/s)" : "Rate (/s)";
    case active_percent: return "Observed active (%)";
    case busy_percent: return "Observed busy (%)";
    case coverage_percent: return "Scheduler coverage (%)";
    case above_threshold: return "Above " + std::to_string(spec.threshold.value_or(0)) + std::string(unit);
    case at_or_above_threshold: return "At least " + std::to_string(spec.threshold.value_or(0)) + std::string(unit);
    default: return std::string(query_measure_name(measure)) + std::string(unit);
    }
}

ProjectedMetric projected_value(QueryMeasure measure, const GroupRow &row,
                                const QuerySpec &spec, const QueryResult &result) {
    switch (measure) {
    case count:
    case samples: return static_cast<std::uint64_t>(row.count);
    case distinct_count: return static_cast<std::uint64_t>(row.distinct_count);
    case known_count: return static_cast<std::uint64_t>(row.distinct_known);
    case missing_count: return static_cast<std::uint64_t>(row.count - row.distinct_known);
    case share: {
        const auto total = result.group_coverage.weight;
        const auto basis = spec.coverage.measure();
        if (total == 0 || (basis == CoverageMeasure::bytes && row.known_bytes == 0) ||
            (basis == CoverageMeasure::period && row.known_periods == 0)) {
            return unobserved;
        }
        return static_cast<double>(group_weight(row, basis)) * 100.0 /
               static_cast<double>(total);
    }
    case bytes: return observed_integer(row.known_bytes != 0, row.bytes);
    case known_bytes: return static_cast<std::uint64_t>(row.known_bytes);
    case period: return observed_integer(row.known_periods != 0, row.period);
    case known_periods: return static_cast<std::uint64_t>(row.known_periods);
    case failures: return observed_integer(row.known_status != 0, row.failed);
    case known_status: return static_cast<std::uint64_t>(row.known_status);
    case known_durations: return static_cast<std::uint64_t>(row.durations);
    case max: return observed_integer(row.durations != 0, row.maximum);
    case p50: return observed_integer(row.durations != 0, row.p50);
    case p95: return observed_integer(row.durations != 0, row.p95);
    case p99: return observed_integer(row.durations != 0, row.p99);
    default: break;
    }
    if (const auto &stats = row.duration_stats) {
        switch (measure) {
        case min: return stats->minimum;
        case sum: return stats->sum ? ProjectedMetric(*stats->sum) : ProjectedMetric(overflow);
        case mean: return stats->mean;
        case variance: return stats->variance;
        case stddev: return std::sqrt(stats->variance);
        case p1: return stats->p1;
        case p25: return stats->p25;
        case p75: return stats->p75;
        case p90: return stats->p90;
        case p999: return stats->p999;
        default: break;
        }
    }
    return unobserved;
}

ProjectedMetric projected_value(QueryMeasure measure, const TimelineRow &row,
                                const QuerySpec &spec) {
    if (row.outside_scheduler_retention) {
        return unobserved;
    }
    if (const auto quantile = projected_quantile(measure)) {
        return observed_integer(row.observed != 0, row.quantiles[*quantile]);
    }
    const auto metric = spec.metric.value_or(TimelineMetric::events);
    const bool has_sum = row.observed != 0 ||
        ((timeline_has_rate(metric) || metric == TimelineMetric::dxgkrnl_render_active_ns) && row.records == 0);
    switch (measure) {
    case count:
    case samples: return row.records;
    case observed: return row.observed;
    case failures: return observed_integer(row.known_status != 0 || row.records == 0, row.failed);
    case known_status: return row.known_status;
    case min: return observed_integer(row.observed != 0, row.minimum);
    case max: return observed_integer(row.observed != 0, row.maximum);
    case above_threshold: return observed_integer(row.observed != 0 || row.records == 0, row.above_threshold);
    case at_or_above_threshold:
        return observed_integer(row.observed != 0 || row.records == 0, row.at_or_above_threshold);
    case bytes:
    case sum: return row.overflow ? ProjectedMetric(overflow) : observed_integer(has_sum, row.sum);
    case mean:
        if (row.overflow) {
            return overflow;
        }
        return row.observed ? ProjectedMetric(static_cast<double>(row.sum) / row.observed)
                            : ProjectedMetric(unobserved);
    case variance: return row.observed ? ProjectedMetric(row.variance) : ProjectedMetric(unobserved);
    case stddev: return row.observed ? ProjectedMetric(std::sqrt(row.variance)) : ProjectedMetric(unobserved);
    case rate:
        if (row.overflow) {
            return overflow;
        }
        return has_sum ? ProjectedMetric(static_cast<double>(row.sum) * 1e9 / (row.end - row.start))
                       : ProjectedMetric(unobserved);
    case active_percent:
        return row.overflow ? ProjectedMetric(overflow)
                            : ProjectedMetric(static_cast<double>(row.sum) * 100.0 / (row.end - row.start));
    case busy_percent:
        return row.cpu_covered_ns
            ? ProjectedMetric(static_cast<double>(row.cpu_busy_ns) * 100.0 / (row.end - row.start))
            : ProjectedMetric(unobserved);
    case coverage_percent:
        return static_cast<double>(row.cpu_covered_ns) * 100.0 / (row.end - row.start);
    default: return unobserved;
    }
}

} // namespace etl2md
