#include "io.hpp"

namespace etl2md::markdown {

void append_file_header(std::string &text, const CaptureSnapshot &capture,
                         const QuerySpec &spec, const QueryResult &result) {
    const auto &files = capture.files();
    const bool perf = capture.metadata().source == CaptureSource::perf;
    text += perf
                ? "Linux syscall time, CPU and identity refer to entry. "
                  "Bytes returned by a syscall describe logical I/O.\n"
                : "Time, CPU and issuing identity are taken at the request. "
                  "Transferred bytes are shown for successful paired results.\n";
    text += "Capture-wide file event candidates: ";
    append_number(text, files.seen());
    text += " | Undecoded or unusable: ";
    append_number(text, files.undecoded());
    text += " | Records omitted: ";
    append_number(text, files.omitted());
    if (perf) {
        text += " | Exits without a verified entry: ";
        append_number(text, files.unmatched_exits());
        if (files.pairing_censored()) {
            text += " | Pairing withheld after loss or unusable syscall identity";
        }
    } else {
        text += " | Path records without retained text: ";
        append_number(text, files.paths_omitted());
    }
    if (files.correlation_limited()) {
        text += " | File retention or correlation budget reached";
    }
    const auto &summary = result.file_summary;
    text += ".\nPaired completions: ";
    append_number(text, summary.paired);
    text += " | Known transfers: ";
    append_number(text, summary.known_reads + summary.known_writes);
    if (perf) {
        text += " | Observed failures: ";
        append_number(text, summary.failed);
        text += " | Known requests with a byte count: ";
        append_number(text, summary.requested_read.known + summary.requested_written.known);
    } else {
        text += " | Known paths: ";
        append_number(text, summary.named);
    }
    text += ".\nRequested bytes";
    if (perf) {
        text += " for known counts";
    }
    text += " (read/write): ";
    const auto append_requested = [&](const FileRequestTotal &total) {
        if (perf && total.known == 0) {
            text += "N/A";
        } else if (total.wraps != 0) {
            text += "Overflow";
        } else {
            append_number(text, total.bytes);
        }
    };
    append_requested(summary.requested_read);
    text += " / ";
    append_requested(summary.requested_written);
    text += " | Observed transferred bytes (read/write): ";
    if (summary.known_reads != 0) {
        append_number(text, summary.transferred_read);
    } else {
        text += "N/A";
    }
    text += " / ";
    if (summary.known_writes != 0) {
        append_number(text, summary.transferred_written);
    } else {
        text += "N/A";
    }
    if (!spec.group_by.empty()) {
        text += '.';
        append_io_group_table(text, spec);
        return;
    }
    text += '.';
    append_file_io_table(text, perf);
}

void append_file_row(std::string &row, const FileOperation &file,
                      const CaptureSnapshot &capture) {
    const bool perf = capture.metadata().source == CaptureSource::perf;
    row += "| ";
    append_number(row, file.started.ns);
    row += file.kind == FileOperationKind::write ? " | Write"
           : file.kind == FileOperationKind::sync ? " | Sync"
                                                   : " | Read";
    if (file.has_request) {
        append_cell(row, file.requested);
    } else {
        row += " | N/A";
    }
    if (file.has_transfer) {
        append_cell(row, file.transferred);
    } else {
        row += " | N/A";
    }
    if (file.completed.ns != unknown_time) {
        append_cell(row, file.completed.ns);
        append_cell(row, file.completed.ns - file.started.ns);
        if (!file.status_known) {
            row += " | N/A";
        } else if (perf) {
            append_cell(row, file.status);
        } else {
            row += " | ";
            append_address(row, file.status);
        }
    } else {
        row += " | N/A | N/A | N/A";
    }
    append_schedule_context(row, file);
    row += " | ";
    if (perf) {
        row += file.descriptor ? std::to_string(*file.descriptor) : "N/A";
    } else {
        const auto path = capture.files().path(file.path);
        append_escaped(row, path.empty() ? "N/A" : path);
        row += " | ";
        append_identity(row, 'E', file.name_evidence);
    }
    row += " | ";
    append_identity(row, 'E', file.started.sequence);
    row += " | ";
    append_identity(row, 'E', file.completed.sequence);
    row += " |\n";
}

} // namespace etl2md::markdown
