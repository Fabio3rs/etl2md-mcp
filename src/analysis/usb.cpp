#include "etl2md/capture.hpp"

#include <algorithm>
#include <map>
#include <stdexcept>

namespace etl2md {
namespace {

constexpr ProviderId ucx{0x36, 0xda, 0x59, 0x2d, 0xe4, 0x3a, 0x4e, 0x28,
                         0xaf, 0x6f, 0x4b, 0xc5, 0x7c, 0x5a, 0x11, 0xe8};
constexpr ProviderId usbport{0xc8, 0x8a, 0x4e, 0xf5, 0xd0, 0x48, 0x40, 0x13,
                             0x94, 0x08, 0xe0, 0x4b, 0x7d, 0xb2, 0x81, 0x4a};
constexpr std::size_t max_usb_candidates = 65'536;

struct Layout {
    std::uint16_t dispatch;
    std::uint16_t completion;
    std::array<std::uint16_t, 2> data_completions;
    UsbTransfer kind;
    std::string_view urb;
    std::uint8_t completion_version{1};
};

constexpr std::array ucx_layouts{
    Layout{20, 21, {22}, UsbTransfer::control, "fid_UCX_URB_CONTROL_TRANSFER."},
    Layout{23,
           24,
           {25},
           UsbTransfer::control_ex,
           "fid_UCX_URB_CONTROL_TRANSFER_EX."},
    Layout{26,
           27,
           {28, 29},
           UsbTransfer::bulk_or_interrupt,
           "fid_UCX_URB_BULK_OR_INTERRUPT_TRANSFER."},
    Layout{30,
           31,
           {32, 33},
           UsbTransfer::isochronous,
           "fid_UCX_URB_ISOCH_TRANSFER.",
           0},
};
constexpr std::array usbport_layouts{
    Layout{24,
           66,
           {68},
           UsbTransfer::control,
           "fid_USBPORT_URB_CONTROL_TRANSFER."},
    Layout{25,
           67,
           {69},
           UsbTransfer::control_ex,
           "fid_USBPORT_URB_CONTROL_TRANSFER_EX."},
    Layout{26,
           70,
           {71},
           UsbTransfer::bulk_or_interrupt,
           "fid_USBPORT_URB_BULK_OR_INTERRUPT_TRANSFER."},
    Layout{27,
           72,
           {73},
           UsbTransfer::isochronous,
           "fid_USBPORT_URB_ISOCH_TRANSFER.",
           0},
};
constexpr std::array<std::string_view, 5> ucx_key_fields{
    "fid_UcxController", "fid_UsbDevice", "fid_PipeHandle", "fid_IRP_Ptr",
    "fid_URB_Ptr"};
constexpr std::array<std::string_view, 5> usbport_key_fields{
    "fid_USBPORT_HC.DeviceObject", "fid_USBPORT_Device.DeviceHandle",
    "fid_USBPORT_Endpoint.PipeHandle", "fid_IRP_Ptr", "fid_URB_Ptr"};

struct Key {
    UsbProvider provider;
    UsbTransfer kind;
    std::array<std::uint64_t, ucx_key_fields.size()> handles{};
    auto operator<=>(const Key &) const = default;
};

struct Request {
    EventTime start;
    std::uint32_t bytes{};
};

} // namespace

std::string_view usb_provider_name(UsbProvider provider) {
    switch (provider) {
    case UsbProvider::ucx: return "ucx";
    case UsbProvider::usbport: return "usbport";
    }
    return {};
}

std::string_view usb_transfer_name(UsbTransfer kind) {
    switch (kind) {
    case UsbTransfer::control:
        return "control";
    case UsbTransfer::control_ex:
        return "control_ex";
    case UsbTransfer::bulk_or_interrupt:
        return "bulk_or_interrupt";
    case UsbTransfer::isochronous:
        return "isochronous";
    }
    return {};
}

std::vector<std::string> usb_evidence_fields(const UsbOperation &operation, bool completion) {
    const bool legacy = operation.provider == UsbProvider::usbport;
    const auto &keys = legacy ? usbport_key_fields : ucx_key_fields;
    std::vector<std::string> fields(keys.begin(), keys.end());
    const auto &layouts = legacy ? usbport_layouts : ucx_layouts;
    const auto layout = std::ranges::find(layouts, operation.kind, &Layout::kind);
    if (layout != layouts.end()) {
        const std::string prefix(layout->urb);
        fields.push_back(prefix + "fid_URB_TransferBufferLength");
        if (completion) {
            fields.push_back(prefix + "fid_URB_Hdr_Status");
            if (operation.packets) {
                fields.push_back(prefix + "fid_URB_NumberOfPackets");
                fields.push_back(prefix + "fid_URB_ErrorCount");
            }
        }
    }
    if (completion && operation.nt_status) {
        fields.emplace_back("fid_IRP_NtStatus");
    }
    return fields;
}

bool UsbIndex::is_candidate(const Event &event) {
    const auto id = event.event_id;
    return (((id >= 20 && id <= 33) || (id >= 72 && id <= 75)) &&
            event.provider == ucx) ||
           (((id >= 24 && id <= 27) || (id >= 66 && id <= 73)) &&
            event.provider == usbport);
}

UsbIndex::UsbIndex(const CaptureSnapshot &capture, std::stop_token stop) {
    std::map<Key, Request> pending;
    std::size_t visited{};
    for (const auto &event : capture.events()) {
        if (visited++ % 4096 == 0 && stop.stop_requested()) {
            throw std::runtime_error("CANCELLED: USB correlation cancelled");
        }
        if (!is_candidate(event)) {
            continue;
        }
        if (++seen_ > max_usb_candidates) {
            ++omitted_;
            continue;
        }
        const bool legacy = event.provider == usbport;
        const auto layouts = legacy ? std::span<const Layout>(usbport_layouts)
                                    : std::span<const Layout>(ucx_layouts);
        const auto &key_fields = legacy ? usbport_key_fields : ucx_key_fields;
        const bool dispatch =
            event.version == 0 && event.opcode == (legacy ? 25 : 1);
        const bool completion = event.version <= (legacy ? 0 : 1) &&
                                event.opcode == (legacy ? 26 : 2);
        const bool data_completion =
            event.version == 0 && event.opcode == (legacy ? 27 : 2);
        const auto layout = std::ranges::find_if(layouts, [&](const Layout &l) {
            return (dispatch && event.event_id == l.dispatch) ||
                   (completion && event.version <= l.completion_version &&
                    event.event_id == l.completion) ||
                   (data_completion &&
                    std::ranges::find(l.data_completions, event.event_id) !=
                        l.data_completions.end());
        });
        if (layout == layouts.end()) {
            ++undecoded_;
            continue;
        }
        Key key{legacy ? UsbProvider::usbport : UsbProvider::ucx, layout->kind};
        unsigned matching_key_fields{};
        std::optional<std::uint32_t> bytes, usbd_status, nt_status;
        std::optional<std::uint32_t> packet_count, packet_errors;
        for (const auto &property : capture.properties(event)) {
            const auto *value = std::get_if<std::uint64_t>(&property.value);
            if (!value) {
                continue;
            }
            const auto name = capture.property_name(property);
            const auto match = std::ranges::find(key_fields, name);
            if (match != key_fields.end()) {
                const auto index =
                    static_cast<std::size_t>(match - key_fields.begin());
                key.handles[index] = *value;
                matching_key_fields |= 1U << index;
                continue;
            }
            if (*value > UINT32_MAX) {
                continue;
            }
            const auto number = static_cast<std::uint32_t>(*value);
            if (!legacy && name == "fid_IRP_NtStatus") {
                nt_status = number;
            } else if (name.starts_with(layout->urb)) {
                const auto member = name.substr(layout->urb.size());
                if (member == "fid_URB_TransferBufferLength") {
                    bytes = number;
                } else if (member == "fid_URB_Hdr_Status") {
                    usbd_status = number;
                } else if (member == "fid_URB_NumberOfPackets") {
                    packet_count = number;
                } else if (member == "fid_URB_ErrorCount") {
                    packet_errors = number;
                }
            }
        }
        constexpr auto full_key = (1U << ucx_key_fields.size()) - 1;
        if (matching_key_fields != full_key || key.handles[0] == 0 ||
            key.handles[1] == 0 || key.handles[3] == 0 || key.handles[4] == 0) {
            ++undecoded_;
            continue;
        }
        if (!bytes || event.time_ns == unknown_time ||
            (!dispatch && (!usbd_status || (!legacy && !nt_status)))) {
            ++undecoded_;
            pending.erase(key);
            continue;
        }
        const EventTime time{event.time_ns, event.sequence};
        if (dispatch) {
            ++unmatched_starts_;
            const auto [it, inserted] =
                pending.try_emplace(key, Request{time, *bytes});
            if (!inserted) {
                it->second.start = {}; // Multiple pending dispatches.
            }
            continue;
        }
        UsbOperation operation{
            .completed = time,
            .usbd_status = *usbd_status,
            .nt_status = nt_status,
            .cpu = event.cpu,
            .kind = layout->kind,
            .provider = key.provider,
            .device = key.handles[1],
            .pipe = key.handles[2],
        };
        if (layout->kind == UsbTransfer::isochronous) {
            has_isochronous_ = true;
            if (packet_count && packet_errors &&
                *packet_errors <= *packet_count) {
                operation.packets =
                    UsbPacketCounts{*packet_count, *packet_errors};
            }
        }
        if (const auto it = pending.find(key); it != pending.end()) {
            const auto &request = it->second;
            if (request.start.ns != unknown_time && request.start <= time &&
                request.start.sequence < time.sequence) {
                operation.started = request.start;
                operation.requested_bytes = request.bytes;
                has_timed_pair_ = true;
                --unmatched_starts_;
            }
            pending.erase(it);
        }
        if (*usbd_status == 0 && nt_status.value_or(0) < 0x80000000U &&
            (!operation.requested_bytes ||
             *bytes <= *operation.requested_bytes)) {
            operation.transferred_bytes = bytes;
        }
        operations_.push_back(operation);
    }
    std::ranges::sort(operations_, {}, &UsbOperation::completed);
}

} // namespace etl2md
