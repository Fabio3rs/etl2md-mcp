#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

[[nodiscard]] Result<void> populate_findings(const CaptureSnapshot &capture,
                                             const QuerySpec &spec,
                                             QueryResult &result,
                                             std::stop_token stop);

} // namespace etl2md
