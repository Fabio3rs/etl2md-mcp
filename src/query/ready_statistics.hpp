#pragma once

#include <algorithm>
#include <compare>
#include <cstdint>
#include <span>

namespace etl2md {

struct ReadyObservation {
    std::uint64_t ns{};
    std::size_t index{};
    auto operator<=>(const ReadyObservation &) const = default;
};

struct ReadyRanks {
    std::uint64_t p50{};
    std::uint64_t p95{};
    ReadyObservation p99{};
    std::uint64_t max{};
};

inline std::size_t ready_rank(std::size_t count, std::size_t percentile) {
    constexpr std::size_t scale = 100;
    return count / scale * percentile +
           (count % scale * percentile + scale - 1) / scale - 1;
}

// The observations are nonempty. Rank ties use their order in the capture
// index.
inline ReadyRanks ready_ranks(std::span<ReadyObservation> observations) {
    const auto maximum = std::ranges::max_element(observations)->ns;
    auto end = observations.end();
    const auto select = [&](std::size_t percentile) {
        const auto rank = ready_rank(observations.size(), percentile);
        // Rank is below size, and this span's iterator distance is
        // representable.
        using Difference = decltype(observations)::difference_type;
        const auto nth = observations.begin() + static_cast<Difference>(rank);
        if (nth != end) {
            std::nth_element(observations.begin(), nth, end);
            end = nth;
        }
        return *nth;
    };
    const auto p99 = select(99);
    const auto p95 = select(95);
    const auto p50 = select(50);
    return {p50.ns, p95.ns, p99, maximum};
}

} // namespace etl2md
