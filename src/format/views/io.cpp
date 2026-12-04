#include "io.hpp"

#include "../../query/grouping.hpp"

namespace etl2md::markdown {

void append_file_io_table(std::string &text, bool perf) {
    if (perf) {
        text += "\n\n| Start (ns) | Operation | Requested bytes | Returned "
                "bytes | End (ns) | Elapsed (ns) | Errno | CPU | Issuing "
                "TID | PID | Thread | Process | FD | Entry evidence | Exit "
                "evidence |\n"
                "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|"
                "---:|---|---|\n";
    } else {
        text += "\n\n| Start (ns) | Operation | Requested bytes | Transferred "
                "bytes | End (ns) | Elapsed (ns) | NTSTATUS | CPU | Issuing TID | PID "
                "| Thread | Process | Path | Path evidence | Start evidence | Completion "
                "evidence |\n"
                "|---:|---|---:|---:|---:|---:|---|---:|---:|---:|---|---|---|"
                "---|---|---|\n";
    }
}

void append_io_group_table(std::string &text, const QuerySpec &spec) {
    if (!spec.metrics.empty()) {
        append_projection_header(text, spec);
        return;
    }
    const bool duration_stats = group_needs_duration_stats(spec);
    if (duration_stats) {
        text += "\nDuration statistics use known durations only. Variance is "
                "population variance (ns²). An overflowing sum is marked Overflow.";
    }
    text += "\n\n| Group | Operations | Known status | Failures | Known bytes | "
            "Observed bytes | Known durations | p50 (ns) | p95 (ns) | p99 (ns) | "
            "Max (ns) | P99 evidence | Max evidence |";
    if (duration_stats) {
        text += " Missing durations | Sum (ns) | Min (ns) | Mean (ns) | "
                "Variance (ns²) | Stddev (ns) | p90 (ns) | p99.9 (ns) | "
                "Min evidence | P90 evidence | P99.9 evidence |";
    }
    text += "\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|";
    if (duration_stats) {
        text += "---:|---:|---:|---:|---:|---:|---:|---:|---|---|---|";
    }
    text += '\n';
}

} // namespace etl2md::markdown
