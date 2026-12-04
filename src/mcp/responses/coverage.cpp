#include "coverage.hpp"

namespace etl2md::mcp {

Json counter_coverage(const CounterCoverage &counter) {
    return {{"without_delta", std::to_string(counter.no_delta)},
            {"clipped", std::to_string(counter.clipped)},
            {"incomplete_running", std::to_string(counter.incomplete_running)}};
}

Json futex_coverage(const FutexCoverage &coverage, std::uint64_t measured) {
    return {{"attempts", std::to_string(coverage.attempts)},
            {"successful_pairs", std::to_string(measured)},
            {"unknown_entries", std::to_string(coverage.unknown_entries)},
            {"other_returns", std::to_string(coverage.other_returns)},
            {"unknown_returns", std::to_string(coverage.unknown_returns)},
            {"unpaired", std::to_string(coverage.unpaired)}, {"pairing_censored", coverage.pairing_censored}};
}

Json usb_failure_coverage(const UsbIndex &usb, const FindingsSummary &summary) {
    return {{"failed_completions", std::to_string(summary.usb_failed_completions)},
            {"decoded_completions", std::to_string(summary.observations)},
            {"capture_undecoded", std::to_string(usb.undecoded())},
            {"capture_omitted", std::to_string(usb.omitted())}};
}

Json cpu_function_coverage(const CaptureSnapshot &capture, const FindingsSummary &summary,
                           const std::optional<FunctionRow> &leader) {
    Json result = {{"selected_samples", std::to_string(summary.observations)},
                   {"symbolized_samples", std::to_string(summary.symbolized_samples)},
                   {"leader", nullptr}};
    if (leader) {
        const auto *symbol = leader->sample_symbol(capture);
        result["leader"] = {{"name", symbol ? Json(symbol->name) : Json(nullptr)},
                            {"module", "M" + std::to_string(leader->location.module)},
                            {"function_rva", leader->location.rva},
                            {"samples", std::to_string(leader->count)},
                            {"samples_with_source_lines", std::to_string(leader->samples_with_source_lines)},
                            {"evidence", "E" + std::to_string(leader->evidence)}};
    }
    return result;
}

Json futex_wait_summary(const FutexFinding &wait) {
    return {{"entry_ns", std::to_string(wait.first.ns)}, {"return_ns", std::to_string(wait.last.ns)},
            {"duration_ns", std::to_string(wait.last.ns - wait.first.ns)},
            {"header_pid", wait.pid}, {"header_tid", wait.tid}, {"address", std::to_string(wait.address)},
            {"scheduler_tid", wait.scheduler_tid ? Json(wait.scheduler_tid) : Json(nullptr)},
            {"entry_evidence", "E" + std::to_string(wait.first.sequence)},
            {"evidence", "E" + std::to_string(wait.last.sequence)}};
}

} // namespace etl2md::mcp
