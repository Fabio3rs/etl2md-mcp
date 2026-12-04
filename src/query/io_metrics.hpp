#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

inline std::optional<std::uint64_t> io_duration(EventTime start, EventTime end) {
    if (start.ns == unknown_time || end.ns == unknown_time || end.ns < start.ns) {
        return {};
    }
    return end.ns - start.ns;
}

inline std::optional<std::uint64_t> io_bytes(const UsbOperation &row) {
    return row.transferred_bytes;
}

inline std::optional<std::uint64_t> io_bytes(const FileOperation &row) {
    return row.has_transfer ? std::optional<std::uint64_t>(row.transferred)
                            : std::nullopt;
}

inline std::optional<std::uint64_t> io_bytes(const DiskOperation &row) {
    return row.kind == DiskOperationKind::flush || !row.has_transfer
               ? std::nullopt
               : std::optional<std::uint64_t>(row.bytes);
}

inline bool usb_failed(const UsbOperation &row) {
    return ((row.usbd_status | row.nt_status.value_or(0)) & 0x80000000U) != 0;
}

inline IoStatus io_status(const FileOperation &row) {
    return !row.status_known || row.completed.ns == unknown_time ? IoStatus::unknown
         : row.failed ? IoStatus::failed : IoStatus::success;
}

inline IoStatus io_status(const DiskOperation &row) {
    return !row.has_completion_status() ? IoStatus::unknown
         : row.completion_error != 0 ? IoStatus::failed : IoStatus::success;
}

} // namespace etl2md
