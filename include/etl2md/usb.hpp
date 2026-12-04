#pragma once

#include "etl2md/lifetime.hpp"

#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace etl2md {

class CaptureSnapshot;
struct Event;

enum class UsbTransfer { control, control_ex, bulk_or_interrupt, isochronous };
enum class UsbProvider { ucx, usbport };

struct UsbPacketCounts {
    std::uint32_t total{};
    std::uint32_t errors{};
};

struct UsbOperation {
    EventTime completed{};
    EventTime started{};
    std::optional<std::uint32_t> requested_bytes{};
    std::optional<std::uint32_t> transferred_bytes{};
    std::uint32_t usbd_status{};
    std::optional<std::uint32_t> nt_status{};
    std::uint16_t cpu{};
    UsbTransfer kind{};
    UsbProvider provider{};
    std::optional<UsbPacketCounts> packets{};
    std::uint64_t device{};
    std::uint64_t pipe{};
};

[[nodiscard]] std::string_view usb_transfer_name(UsbTransfer kind);
[[nodiscard]] std::string_view usb_provider_name(UsbProvider provider);
[[nodiscard]] std::vector<std::string> usb_evidence_fields(const UsbOperation &operation, bool completion);

class UsbIndex {
  public:
    UsbIndex() = default;
    explicit UsbIndex(const CaptureSnapshot &capture, std::stop_token stop);

    [[nodiscard]] static bool is_candidate(const Event &event);
    [[nodiscard]] std::span<const UsbOperation> operations() const {
        return operations_;
    }
    [[nodiscard]] std::size_t seen() const { return seen_; }
    [[nodiscard]] std::size_t undecoded() const { return undecoded_; }
    [[nodiscard]] std::size_t omitted() const { return omitted_; }
    [[nodiscard]] bool has_isochronous() const { return has_isochronous_; }
    [[nodiscard]] bool has_timed_pair() const { return has_timed_pair_; }
    [[nodiscard]] std::size_t unmatched_starts() const {
        return unmatched_starts_;
    }

  private:
    std::vector<UsbOperation> operations_;
    std::size_t seen_{};
    std::size_t undecoded_{};
    std::size_t omitted_{};
    std::size_t unmatched_starts_{};
    bool has_isochronous_{};
    bool has_timed_pair_{};
};

} // namespace etl2md
