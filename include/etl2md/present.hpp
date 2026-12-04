#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <stop_token>
#include <vector>

namespace etl2md {

class CaptureSnapshot;
struct Event;

struct PresentStart {
    std::uint64_t time_ns{};
    std::size_t event_index{};
    std::uint64_t previous_sequence{};
    std::uint64_t interval_ns{};
    std::uint64_t swap_chain{};
    std::uint32_t process{};
};

struct PresentCoverage {
    std::size_t starts{}, tests{}, unusable{}, omitted{}, intervals{}, unverified_intervals{};
};

class PresentIndex {
  public:
    PresentIndex() = default;
    explicit PresentIndex(const CaptureSnapshot &capture, std::stop_token stop);
    [[nodiscard]] static bool is_candidate(const Event &event);
    [[nodiscard]] std::span<const PresentStart> starts() const { return starts_; }
    [[nodiscard]] const PresentCoverage &coverage() const { return coverage_; }

  private:
    std::vector<PresentStart> starts_;
    PresentCoverage coverage_;
};

} // namespace etl2md
