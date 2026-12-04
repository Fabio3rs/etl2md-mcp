#pragma once

#include "protocol.hpp"

#include "etl2md/query.hpp"

namespace etl2md::mcp {

void validate(const Json &value, const Json &spec);
Result<void> parse_rpc_filter(EventFilter &filter, const Json &fields);

Result<std::vector<std::uint64_t>> parse_histogram_bounds(const Json &bounds);

} // namespace etl2md::mcp
