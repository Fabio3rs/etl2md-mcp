#include "io.hpp"

namespace etl2md::markdown {

void append_usb_header(std::string &text, const CaptureSnapshot &capture,
                         const QuerySpec &spec, const QueryResult &result) {
    const auto &usb = capture.usb();
    const auto &summary = result.usb_summary;
    text += "UCX and USBPORT control, bulk/interrupt and isochronous "
            "transfers. "
            "Time and CPU filters select by completion.\n"
            "Capture-wide USB transfer candidates: ";
    append_number(text, usb.seen());
    text += " | Unsupported or unusable: ";
    append_number(text, usb.undecoded());
    text += " | Records omitted: ";
    append_number(text, usb.omitted());
    text += " | Dispatches without a verified pair: ";
    append_number(text, usb.unmatched_starts());
    text += ".\nPaired completions: ";
    append_number(text, summary.paired);
    text += " | Observed failures: ";
    append_number(text, summary.failed);
    text += " | Known transfers: ";
    append_number(text, summary.known_transfers);
    text += ".\nRequested bytes for paired completions: ";
    if (summary.paired != 0) {
        append_number(text, summary.requested_bytes);
    } else {
        text += "N/A";
    }
    text += " | Observed transferred bytes: ";
    if (summary.known_transfers != 0) {
        append_number(text, summary.transferred_bytes);
    } else {
        text += "N/A";
    }
    if (!spec.group_by.empty()) {
        text += '.';
        append_io_group_table(text, spec);
        return;
    }
    text +=
        ".\n\n| Completed (ns) | Provider | Transfer | Requested bytes | "
        "Transferred bytes | Elapsed (ns) | CPU | USBD status | "
        "NTSTATUS | ";
    if (usb.has_isochronous()) {
        text += "Iso packets | Iso packet errors | ";
    }
    text += "Dispatch evidence | Completion evidence | Device handle | "
            "Pipe handle |\n"
            "|---:|---|---|---:|---:|---:|---:|---:|---:|";
    if (usb.has_isochronous()) {
        text += "---:|---:|";
    }
    text += "---|---|---:|---:|\n";
}

void append_usb_row(std::string &row, const UsbOperation &usb,
                      const CaptureSnapshot &capture, const QuerySpec &spec) {
    row += "| ";
    append_number(row, usb.completed.ns);
    if (spec.view == View::findings) {
        if (spec.rule == FindingRule::usb_latency) {
            append_cell(row, usb.completed.ns - usb.started.ns);
        }
        append_cell(row, usb.cpu);
        append_cell(row, usb.device);
        if (usb.pipe != 0) {
            append_cell(row, usb.pipe);
        } else {
            row += " | N/A";
        }
        if (spec.rule == FindingRule::usb_failures) {
            row += " | ";
            append_address(row, usb.usbd_status);
            row += " | ";
            if (usb.nt_status) {
                append_address(row, *usb.nt_status);
            } else {
                row += "N/A";
            }
        }
        row += " | ";
        append_identity(row, 'E', usb.started.sequence);
        row += " | ";
        append_identity(row, 'E', usb.completed.sequence);
        row += " |\n";
        return;
    }
    row += usb.provider == UsbProvider::ucx ? " | UCX" : " | USBPORT";
    switch (usb.kind) {
    case UsbTransfer::control:
        row += " | Control";
        break;
    case UsbTransfer::control_ex:
        row += " | Control EX";
        break;
    case UsbTransfer::bulk_or_interrupt:
        row += " | Bulk/interrupt";
        break;
    case UsbTransfer::isochronous:
        row += " | Isochronous";
        break;
    }
    if (usb.requested_bytes) {
        append_cell(row, *usb.requested_bytes);
    } else {
        row += " | N/A";
    }
    if (usb.transferred_bytes) {
        append_cell(row, *usb.transferred_bytes);
    } else {
        row += " | N/A";
    }
    if (usb.started.ns != unknown_time) {
        append_cell(row, usb.completed.ns - usb.started.ns);
    } else {
        row += " | N/A";
    }
    append_cell(row, usb.cpu);
    row += " | ";
    append_address(row, usb.usbd_status);
    row += " | ";
    if (usb.nt_status) {
        append_address(row, *usb.nt_status);
    } else {
        row += "N/A";
    }
    if (capture.usb().has_isochronous()) {
        if (usb.packets) {
            append_cell(row, usb.packets->total);
            append_cell(row, usb.packets->errors);
        } else {
            row += " | N/A | N/A";
        }
    }
    row += " | ";
    append_identity(row, 'E', usb.started.sequence);
    row += " | ";
    append_identity(row, 'E', usb.completed.sequence);
    append_cell(row, usb.device);
    if (usb.pipe != 0) {
        append_cell(row, usb.pipe);
    } else {
        row += " | N/A";
    }
    row += " |\n";
}

} // namespace etl2md::markdown
