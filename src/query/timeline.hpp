#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

[[nodiscard]] std::uint64_t capture_end(const CaptureSnapshot &capture);

[[nodiscard]] Result<void> validate_histogram(TimelineMetric metric,
                                              std::span<const std::uint64_t> bounds);

[[nodiscard]] Result<void> populate_timeline(const CaptureSnapshot &capture,
                                             const QuerySpec &spec,
                                             QueryResult &result,
                                             std::stop_token stop);

} // namespace etl2md
