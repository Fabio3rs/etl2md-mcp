#pragma once

#include "etl2md/lifetime.hpp"

#include <span>
#include <stop_token>
#include <vector>

namespace etl2md {

class CaptureSnapshot;
struct Event;

struct GpuRenderPacket {
    EventTime started, completed;
    std::size_t submitted_event{};
};

struct GpuRenderCoverage {
    std::size_t completions{}, paired{}, unattributed{}, undecoded{}, omitted{};
};

class GpuRenderIndex {
  public:
    GpuRenderIndex() = default;
    explicit GpuRenderIndex(const CaptureSnapshot &capture, std::stop_token stop);
    [[nodiscard]] static bool is_candidate(const Event &event);
    [[nodiscard]] std::span<const GpuRenderPacket> packets() const { return packets_; }
    [[nodiscard]] const GpuRenderCoverage &coverage() const { return coverage_; }
    [[nodiscard]] std::uint64_t longest_packet_ns() const { return longest_packet_ns_; }

  private:
    std::vector<GpuRenderPacket> packets_;
    GpuRenderCoverage coverage_;
    std::uint64_t longest_packet_ns_{};
};

} // namespace etl2md
