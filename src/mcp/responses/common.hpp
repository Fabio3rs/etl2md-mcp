#pragma once

#include "../protocol.hpp"

#include "etl2md/query.hpp"

namespace etl2md::mcp {

inline constexpr std::array dxgkrnl_render_fields{
    "hContext", "hQueuePacketContext", "SubmitSequence", "ulQueueSubmitSequence",
    "uliSubmissionId", "uliCompletionId", "InterruptType"};

std::vector<std::string_view> capture_view_names(const CaptureSnapshot &capture);
std::string capture_views(const CaptureSnapshot &capture);
Json gpu_render_coverage(const GpuRenderCoverage &coverage);
Json decimal_strings(std::span<const std::uint64_t> values);
Json perf_recording(const PerfRecording *recording);
Json perf_metric_row(const PerfMetric &metric, std::size_t id);
Json projection_names(std::span<const QueryMeasure> measures);
Json present_capture_coverage(const CaptureSnapshot &capture);
Json blocked_capture_coverage(const CaptureSnapshot &capture);

} // namespace etl2md::mcp
