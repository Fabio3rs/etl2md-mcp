#pragma once

#include "etl2md/compare.hpp"

namespace etl2md {

struct CompareValue {
    std::optional<std::uint64_t> number;
    std::uint64_t first{};
    std::uint64_t last{};
    std::uint32_t stack{};
    std::uint64_t measured{};
    std::uint64_t observations{};
    std::string build{};
};

struct CompareRow {
    std::string name;
    CompareValue baseline, candidate;
    bool additive{true};
};

struct CompareCoverage {
    std::uint64_t samples{}, mapped{}, ambiguous{}, unresolved{}, undecidable{};
};

struct ComparePlan {
    std::vector<CompareRow> rows;
    CompareCoverage baseline, candidate;
    std::uint64_t from{}, to{}, baseline_end{}, candidate_end{};
    std::size_t offset{};
    std::string cursor_prefix;
};

[[nodiscard]] Result<ComparePlan>
prepare_compare(const CaptureSnapshot &baseline,
                const CaptureSnapshot &candidate, const CompareSpec &spec,
                std::stop_token stop);

} // namespace etl2md
