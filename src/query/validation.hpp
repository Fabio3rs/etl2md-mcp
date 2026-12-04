#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

struct ValidatedQuery {
    const StackPath *stack_path{};
    bool mixed_perf_samples{};
    bool period_sort{};
};

Result<ValidatedQuery> validate_query(const CaptureSnapshot &capture, const QuerySpec &spec);

} // namespace etl2md
