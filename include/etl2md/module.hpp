#pragma once

#include "etl2md/lifetime.hpp"

namespace etl2md {

struct ImageRecord {
    EventTime time;
    std::uint64_t base{};
    std::uint64_t size{};
    std::uint32_t pid{};
    std::uint32_t checksum{};
    std::uint32_t timestamp{};
    Transition transition{};
    std::string path;
    std::uint64_t file_offset{};
    std::string build_id{};
};

struct Module {
    ImageRecord image;
    std::uint32_t process{};
    std::optional<EventTime> end;
    std::uint64_t end_evidence{};
};

// The retained image vector can grow to twice its size. ModuleIndex reserves
// one slot per possible load before construction. The remaining allowance
// covers its active map and address lookup entries.
inline constexpr auto etw_image_record_cost =
    2 * sizeof(ImageRecord) + sizeof(Module) + 80;

// On success, payload advances to the image name.
[[nodiscard]] std::optional<ImageRecord>
decode_image_prefix(std::span<const std::byte> &payload, unsigned version,
                    unsigned opcode, unsigned pointer_bytes);

class ModuleIndex {
  public:
    ModuleIndex() = default;
    ModuleIndex(const LifetimeIndex &lifetimes,
                std::vector<ImageRecord> records);
    [[nodiscard]] std::span<const Module> modules() const { return items_; }
    [[nodiscard]] const Module *by_id(std::uint32_t id) const;
    // Process zero is reserved for the system address space.
    [[nodiscard]] std::uint32_t at(std::uint32_t process, EventTime time,
                                   std::uint64_t address) const;

  private:
    struct AddressEntry {
        std::uint32_t id{};
        std::uint64_t max_end{};
    };
    std::vector<Module> items_;
    std::vector<AddressEntry> addresses_;
};

} // namespace etl2md
