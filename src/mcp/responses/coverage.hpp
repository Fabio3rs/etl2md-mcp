#pragma once

#include "../protocol.hpp"

#include "etl2md/query.hpp"

namespace etl2md::mcp {

Json counter_coverage(const CounterCoverage &counter);
Json futex_coverage(const FutexCoverage &coverage, std::uint64_t measured);
Json usb_failure_coverage(const UsbIndex &usb, const FindingsSummary &summary);
Json cpu_function_coverage(const CaptureSnapshot &capture, const FindingsSummary &summary,
                           const std::optional<FunctionRow> &leader);
Json futex_wait_summary(const FutexFinding &wait);

} // namespace etl2md::mcp
