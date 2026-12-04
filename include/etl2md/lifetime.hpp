#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace etl2md {

inline constexpr auto unknown_time = std::numeric_limits<std::uint64_t>::max();
inline constexpr auto unknown_os_id = std::numeric_limits<std::uint32_t>::max();

struct EventTime {
    std::uint64_t ns{unknown_time};
    std::uint64_t sequence{};
    auto operator<=>(const EventTime &) const = default;
};

enum class Transition : std::uint8_t {
    unknown = 0,
    start = 1,
    end,
    rundown_start,
    rundown_end
};
enum class EntityKind : std::uint8_t { process, thread };

struct LifetimeRecord {
    EventTime time{};
    std::uint64_t process_key{};
    std::uint32_t pid{unknown_os_id};
    std::uint32_t tid{unknown_os_id};
    EntityKind kind{};
    Transition transition{};
    std::string image;
};

struct Lifetime {
    EventTime first;
    std::optional<EventTime> end;
    std::uint64_t process_key{};
    std::uint64_t end_evidence{};
    std::uint32_t os_id{};
    std::uint32_t owner_pid{unknown_os_id};
    std::uint32_t owner_instance{};
    Transition origin{};
    bool replaced{};
    bool owner_ended{};
    std::string image;
};

struct EventContext {
    std::uint32_t process{};
    std::uint32_t thread{};
};

// Classic Process v2-v4 and Thread v2-v3 share stable identity prefixes.
// A record with an unsupported version or truncated prefix provides no
// identity.
[[nodiscard]] std::optional<LifetimeRecord>
decode_lifetime_prefix(EntityKind kind, unsigned version, unsigned opcode,
                       unsigned pointer_bytes, std::span<const std::byte> data);

class LifetimeIndex {
  public:
    class LookupCache {
        friend class LifetimeIndex;
        std::array<std::uint32_t, 16> processes_{}, threads_{};
    };

    explicit LifetimeIndex(std::vector<LifetimeRecord> records = {});
    [[nodiscard]] std::span<const Lifetime> lifetimes(EntityKind kind) const;
    [[nodiscard]] const Lifetime *by_id(EntityKind kind,
                                        std::uint32_t id) const;
    [[nodiscard]] std::uint32_t at(EntityKind kind, std::uint32_t os_id,
                                   EventTime time) const;
    [[nodiscard]] std::uint32_t at(EntityKind kind, std::uint32_t os_id,
                                   EventTime time, LookupCache &cache) const;
    [[nodiscard]] std::optional<EventContext>
    evidence(std::uint64_t sequence) const;

  private:
    // Most search comparisons can decide from the OS ID alone.
    struct Lookup {
        std::uint32_t os_id;
        std::uint32_t instance;
    };
    struct Catalog {
        std::vector<Lifetime> items;
        std::vector<Lookup> by_os_id;
    };
    struct Evidence {
        std::uint64_t sequence{};
        EventContext context;
    };
    Catalog processes_;
    Catalog threads_;
    std::vector<Evidence> evidence_;
};

} // namespace etl2md
