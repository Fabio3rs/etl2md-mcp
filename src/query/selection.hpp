#pragma once

#include "etl2md/query.hpp"
#include "io_metrics.hpp"

#include <functional>

namespace etl2md {

[[nodiscard]] bool selects_event(const CaptureSnapshot &capture,
                                 const Event &event, const EventFilter &filter,
                                 QueryResult &result);
[[nodiscard]] bool time_only(EventFilter filter);
using SampleVisitor = std::function<Result<void>(const Event &)>;
[[nodiscard]] Result<QueryResult> visit_samples(const CaptureSnapshot &capture,
                                                const EventFilter &filter,
                                                const SampleVisitor &visitor,
                                                std::stop_token stop);
[[nodiscard]] std::string query_cursor_prefix(const CaptureSnapshot &capture,
                                              const QuerySpec &spec);

template <typename T>
bool matches_value(T value, const std::optional<T> &filter) {
    return !filter || value == *filter;
}

bool matches_operation(const auto &row, const EventFilter &filter,
                       QueryResult &result) {
    if (!matches_value(row.cpu, filter.cpu) ||
        (row.tid != unknown_os_id && !matches_value(row.tid, filter.tid))) {
        return false;
    }
    if ((filter.tid && row.tid == unknown_os_id) ||
        (filter.pid && row.pid == unknown_os_id) ||
        (filter.process && row.context.process == 0) ||
        (filter.thread && row.context.thread == 0)) {
        ++result.unresolved_context_events;
        return false;
    }
    return matches_value(row.pid, filter.pid) &&
           matches_value(row.context.process, filter.process) &&
           matches_value(row.context.thread, filter.thread);
}

inline bool matches_io_status(IoStatus actual, std::optional<IoStatus> wanted, QueryResult &result) {
    if (wanted && *wanted != IoStatus::unknown && actual == IoStatus::unknown) {
        ++result.status_undecidable_events;
    }
    return matches_value(actual, wanted);
}

inline bool matches_disk_filters(const DiskOperation &row, const EventFilter &filter,
                                 QueryResult &result) {
    return matches_value(row.disk, filter.disk_device) &&
           matches_value(row.kind, filter.disk_operation) && matches_operation(row, filter, result) &&
           (!filter.disk_status || matches_io_status(io_status(row), filter.disk_status, result));
}

inline bool matches_file_filters(const FileIndex &files,
                                 const FileOperation &row,
                                 const EventFilter &filter, QueryResult &result) {
    if (!matches_value(row.source_event, filter.perf_event) ||
        !matches_operation(row, filter, result)) {
        return false;
    }
    if (filter.fd) {
        if (!row.descriptor) {
            ++result.undecidable_events;
            return false;
        }
        if (static_cast<std::uint32_t>(*row.descriptor) != *filter.fd) {
            return false;
        }
    }
    if (filter.text || filter.path || filter.path_exact) {
        const auto path = files.path(row.path);
        result.undecidable_events += path.empty();
        if ((filter.text && !contains_text(path, *filter.text)) ||
            (filter.path && !contains_text(path, *filter.path)) ||
            (filter.path_exact && path != *filter.path_exact)) {
            return false;
        }
    }
    return !filter.file_status || matches_io_status(io_status(row), filter.file_status, result);
}

inline bool matches_usb_filters(const UsbOperation &row, bool failed,
                                const EventFilter &filter, QueryResult &result) {
    if (!matches_value(row.cpu, filter.cpu) ||
        !matches_value(row.provider, filter.usb_provider) ||
        !matches_value(row.device, filter.usb_device) ||
        !matches_value(row.kind, filter.usb_transfer) ||
        !matches_value(failed, filter.usb_failed)) {
        return false;
    }
    if (filter.usb_pipe && row.pipe == 0) {
        ++result.undecidable_events;
        return false;
    }
    return matches_value(row.pipe, filter.usb_pipe);
}

} // namespace etl2md
