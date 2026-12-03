#pragma once

#include "etl2md/query.hpp"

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

} // namespace etl2md
