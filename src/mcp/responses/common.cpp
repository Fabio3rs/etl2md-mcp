#include "common.hpp"

#include "../../query/capabilities.hpp"
#include "../../query/projection.hpp"
#include "../../query/timeline.hpp"

namespace etl2md::mcp {

std::vector<std::string_view> capture_view_names(const CaptureSnapshot &capture) {
    std::vector<std::string_view> views;
    for (const auto view : query_views) {
        if (query_view_available(capture, view)) {
            views.push_back(view_name(view));
        }
    }
    return views;
}

std::string capture_views(const CaptureSnapshot &capture) {
    std::string text;
    for (const auto name : capture_view_names(capture)) {
        if (!text.empty()) {
            text += ", ";
        }
        text += name;
    }
    return text;
}

Json gpu_render_coverage(const GpuRenderCoverage &coverage) {
    return {{"completions", std::to_string(coverage.completions)},
            {"paired", std::to_string(coverage.paired)},
            {"unattributed", std::to_string(coverage.unattributed)},
            {"undecoded", std::to_string(coverage.undecoded)},
            {"omitted", std::to_string(coverage.omitted)}};
}

Json decimal_strings(std::span<const std::uint64_t> values) {
    auto result = Json::array();
    for (const auto value : values) {
        result.push_back(std::to_string(value));
    }
    return result;
}

Json perf_recording(const PerfRecording *recording) {
    if (!recording) {
        return nullptr;
    }
    auto scope = Json::array();
    for (const auto &[flag, name] : PerfRecording::scope_flags) {
        if ((recording->scope & flag) != 0) {
            scope.push_back(name);
        }
    }
    return {{"mode", recording->frequency ? "frequency" : "period"},
            {"target", std::to_string(recording->target)}, {"scope_flags", std::move(scope)},
            {"config1", std::to_string(recording->config1)},
            {"config2", std::to_string(recording->config2)},
            {"config3", std::to_string(recording->config3)}};
}

Json perf_metric_row(const PerfMetric &metric, std::size_t id) {
    Json row = {
        {"perf_event", id},
        {"name", metric.name},
        {"type", metric.type},
        {"config", std::to_string(metric.config)},
        {"cpu_samples", metric.samples},
        {"recording", perf_recording(metric.recording ? &*metric.recording : nullptr)},
    };
    if (metric.has_period() && metric.samples != 0) {
        row["sampled_period_unit"] = metric.period_unit();
        row["sampled_period_source"] = metric.records_period() ? "sample" : "fixed_attribute";
    }
    if (is_perf_file_entry(metric)) {
        row["file_io_entry"] = true;
    }
    if (metric.timed_stat_deltas != 0) {
        row["timed_stat_deltas"] = std::to_string(metric.timed_stat_deltas);
        row["stat_delta_unit"] = metric.stat_unit();
    }
    return row;
}

Json projection_names(std::span<const QueryMeasure> measures) {
    auto names = Json::array();
    for (const auto measure : measures) {
        names.push_back(query_measure_name(measure));
    }
    return names;
}

Json present_capture_coverage(const CaptureSnapshot &capture) {
    const auto &coverage = capture.presents().coverage();
    return {{"starts", std::to_string(coverage.starts)}, {"tests", std::to_string(coverage.tests)},
            {"unusable", std::to_string(coverage.unusable)}, {"omitted", std::to_string(coverage.omitted)},
            {"intervals", std::to_string(coverage.intervals)},
            {"unverified_intervals", std::to_string(coverage.unverified_intervals)}};
}

Json blocked_capture_coverage(const CaptureSnapshot &capture) {
    auto result = Json::object();
    for (const auto &[field, value] : query_view_capabilities(capture, View::scheduler_blocked).coverage) {
        result[field] = std::to_string(value);
    }
    return result;
}

} // namespace etl2md::mcp
