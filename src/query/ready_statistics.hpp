#pragma once

#include <algorithm>
#include <compare>
#include <cstdint>
#include <optional>
#include <span>

namespace etl2md {

struct ReadyObservation {
    std::uint64_t ns{};
    std::uint64_t index{};
    auto operator<=>(const ReadyObservation &) const = default;
};

struct ReadyRanks {
    std::uint64_t p50{};
    std::uint64_t p95{};
    ReadyObservation p99{};
    std::uint64_t max{};
};

class DurationMoments {
  public:
    explicit DurationMoments(std::uint64_t origin) : origin_(origin) {}

    void add(std::uint64_t ns) {
        if (sum_) {
            if (ns > UINT64_MAX - *sum_) {
                sum_.reset();
            } else {
                *sum_ += ns;
            }
        }
        // Subtract as integers first to preserve variation near large values.
        const auto value = ns >= origin_
            ? static_cast<long double>(ns - origin_)
            : -static_cast<long double>(origin_ - ns);
        const auto delta = value - mean_;
        mean_ += delta / static_cast<long double>(++count_);
        deviations_ += delta * (value - mean_);
    }

    [[nodiscard]] std::optional<std::uint64_t> sum() const { return sum_; }
    [[nodiscard]] double mean() const {
        return static_cast<double>(static_cast<long double>(origin_) + mean_);
    }
    [[nodiscard]] double variance() const {
        return static_cast<double>(std::max(0.L, deviations_ / count_));
    }

  private:
    std::uint64_t origin_;
    std::optional<std::uint64_t> sum_{0};
    std::size_t count_{};
    long double mean_{}, deviations_{};
};

inline std::size_t duration_rank(std::size_t count, std::size_t percentile) {
    constexpr std::size_t scale = 1000;
    return count / scale * percentile +
           (count % scale * percentile + scale - 1) / scale - 1;
}

// Select ranks in descending order so each selection can narrow the search.
// Equal durations are ordered by their stable evidence index.
inline auto duration_selector(std::span<ReadyObservation> observations) {
    auto end = observations.end();
    return [observations, end](std::size_t percentile) mutable {
        const auto rank = duration_rank(observations.size(), percentile);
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
}

inline ReadyRanks ready_ranks(std::span<ReadyObservation> observations) {
    const auto maximum = std::ranges::max_element(observations)->ns;
    auto select = duration_selector(observations);
    const auto p99 = select(990);
    const auto p95 = select(950);
    const auto p50 = select(500);
    return {p50.ns, p95.ns, p99, maximum};
}

} // namespace etl2md
