#include "io.hpp"

namespace etl2md::markdown {

void append_disk_header(std::string &text, const CaptureSnapshot &capture,
                         const QuerySpec &spec, const QueryResult &result) {
    const auto &disk = capture.disk();
    const bool perf = capture.metadata().source == CaptureSource::perf;
    text += perf
                ? "Linux block completion records can describe partial "
                  "requests. Time and CPU refer to completion. Request "
                  "latency and issuing identity require a request ID.\n"
                : "Time and CPU filters use the completion event. Issuing "
                  "identity uses the observed start.\n";
    text += "Capture-wide disk event candidates: ";
    append_number(text, disk.candidates());
    text += " | Undecoded or unusable: ";
    append_number(text, disk.undecoded());
    if (disk.omitted() != 0) {
        text += " | Records omitted by budget: ";
        append_number(text, disk.omitted());
    }
    text += " | Retained completions: ";
    append_number(text, disk.operations().size());
    if (disk.limited()) {
        text += " | Disk retention or correlation budget reached";
    }
    text += ".\nPaired starts in selection: ";
    append_number(text, result.disk_summary.paired);
    text += " | Read bytes: ";
    append_number(text, result.disk_summary.read_bytes);
    text += " | Written bytes: ";
    append_number(text, result.disk_summary.written_bytes);
    if (perf) {
        text += " | Known transfers: ";
        append_number(text, result.disk_summary.known_transfers);
        text += " | Known status: ";
        append_number(text, result.disk_summary.known_status);
        text += " | Failed completions: ";
        append_number(text, result.disk_summary.failed);
        if (!spec.group_by.empty()) {
            text += '.';
            append_io_group_table(text, spec);
            return;
        }
        text += ".\n\n| Completed (ns) | Operation | Device | Completed "
                "bytes | Error | Elapsed (ns) | CPU | Completion evidence |\n"
                "|---:|---|---|---:|---:|---:|---:|---|\n";
        return;
    }
    if (!spec.group_by.empty()) {
        text += '.';
        append_io_group_table(text, spec);
        return;
    }
    text +=
        ".\n\n| Completed (ns) | Operation | Disk | Completed bytes | "
        "Start (ns) | Elapsed (ns) | CPU | Issuing TID | PID | Thread | "
        "Process | Start evidence | Completion evidence |\n"
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|---|\n";
}

void append_disk_row(std::string &row, const DiskOperation &disk,
                      const CaptureSnapshot &capture) {
    row += "| ";
    append_number(row, disk.completed.ns);
    row += disk.kind == DiskOperationKind::read    ? " | Read"
           : disk.kind == DiskOperationKind::write ? " | Write"
                                                    : " | Flush";
    const bool perf = capture.metadata().source == CaptureSource::perf;
    if (perf) {
        append_cell(row, disk.disk >> 20);
        row += ':';
        append_number(row, disk.disk & ((1U << 20) - 1));
    } else {
        append_cell(row, disk.disk);
    }
    if (disk.kind == DiskOperationKind::flush || !disk.has_transfer) {
        row += " | N/A";
    } else {
        append_cell(row, disk.bytes);
    }
    if (perf) {
        row += " | ";
        row += disk.has_completion_status() ? std::to_string(disk.completion_error)
                                            : "N/A";
        row += " | N/A";
        if (disk.cpu == UINT16_MAX) {
            row += " | N/A";
        } else {
            append_cell(row, disk.cpu);
        }
        row += " | ";
        append_identity(row, 'E', disk.completed.sequence);
        row += " |\n";
        return;
    }
    if (disk.started.ns == unknown_time) {
        row += " | N/A | N/A";
    } else {
        append_cell(row, disk.started.ns);
        append_cell(row, disk.completed.ns - disk.started.ns);
    }
    append_schedule_context(row, disk);
    row += " | ";
    append_identity(row, 'E', disk.started.sequence);
    row += " | ";
    append_identity(row, 'E', disk.completed.sequence);
    row += " |\n";
}

} // namespace etl2md::markdown
