#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

struct PathSamples {
    std::uint32_t stack{};
    std::uint64_t first_sample{};
    std::size_t count{};
};

struct CallTree {
    std::vector<CallTreeRow> rows;
    std::size_t depth_limited_samples{};
};

[[nodiscard]] Result<CallTree>
build_calltree(const StackIndex &stacks,
               std::span<const PathSamples> frequencies, std::size_t max_depth,
               std::stop_token stop);

} // namespace etl2md
