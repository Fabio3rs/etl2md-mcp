#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace etl2md {

class CaptureSnapshot;

struct StackKey {
    std::uint64_t ticks{};
    std::uint32_t tid{};
    std::uint16_t cpu{};
    auto operator<=>(const StackKey &) const = default;
};

struct StackWalkRecord {
    StackKey key;
    std::uint32_t pid{};
    std::uint64_t evidence{};
    std::vector<std::uint64_t> frames; // Leaf to root, in ETW payload order.
    std::uint64_t cache_key{};
    std::uint64_t arrival_ticks{};
    bool kernel{};
};

struct StackDefinition {
    std::uint64_t cache_key{};
    std::uint64_t arrival_ticks{};
    std::uint64_t evidence{};
    std::vector<std::uint64_t> frames;
};

struct SourceStack {
    std::uint64_t walk{}, definition{}, user_walk{}, user_definition{};
    std::uint32_t tid{};
    std::vector<std::uint64_t> frames{};
    bool fragment{};
    bool switch_in{};
    std::uint32_t process{};
};

struct StackScope {
    std::uint32_t process{};
    std::uint32_t thread{};
    std::uint64_t
        sample{}; // Unresolved address space. Keep this sample separate.
    auto operator<=>(const StackScope &) const = default;
};

struct StackPath {
    StackScope scope;
    std::uint32_t raw_pid{};
    std::vector<std::uint64_t> frames;
    std::uint64_t first_sample{};
    std::uint64_t first_walk{};
    std::uint64_t first_definition{};
    std::uint64_t first_sample_ns{};
    std::uint64_t first_user_walk{};
    std::uint64_t first_user_definition{};
};

struct SampleStack {
    std::uint64_t sample{};
    std::uint64_t walk{};
    std::uint32_t stack{};
    bool fragment{};
};

[[nodiscard]] std::optional<StackWalkRecord>
decode_stack_walk(std::span<const std::byte> data, unsigned version,
                  unsigned pointer_bytes);

[[nodiscard]] std::optional<StackWalkRecord>
decode_stack_reference(std::span<const std::byte> data, unsigned version,
                       unsigned pointer_bytes, bool kernel);

[[nodiscard]] std::optional<StackDefinition>
decode_stack_definition(std::span<const std::byte> data, unsigned version,
                        unsigned pointer_bytes);

[[nodiscard]] bool stack_definition_matches(const StackDefinition &definition, bool kernel);

[[nodiscard]] std::uint64_t relative_counter_ns(std::int64_t timestamp,
                                                std::int64_t origin,
                                                std::uint64_t frequency);

class StackIndex {
  public:
    StackIndex() = default;
    StackIndex(const CaptureSnapshot &capture,
               std::vector<StackWalkRecord> records,
               std::vector<StackDefinition> definitions,
               std::size_t remaining_bytes);

    [[nodiscard]] const SampleStack *for_sample(std::uint64_t sequence) const;
    // Keep one hint per scan, initialized to zero. Lookup accepts any sequence
    // order.
    [[nodiscard]] const SampleStack *for_sample(std::uint64_t sequence,
                                                std::size_t &hint) const;
    [[nodiscard]] const StackPath *path(std::uint32_t id) const;
    [[nodiscard]] std::size_t paths() const { return paths_.size(); }
    [[nodiscard]] std::size_t linked() const { return links_.size(); }
    [[nodiscard]] std::size_t ambiguous() const { return ambiguous_; }
    [[nodiscard]] std::size_t rejected() const { return rejected_; }
    [[nodiscard]] std::size_t fragments() const { return fragments_; }
    [[nodiscard]] std::size_t keyed() const { return keyed_; }
    [[nodiscard]] std::size_t joined() const { return joined_; }
    [[nodiscard]] std::size_t unresolved_refs() const {
        return unresolved_refs_;
    }
    [[nodiscard]] bool over_budget() const { return over_budget_; }

  private:
    std::vector<StackPath> paths_;
    std::vector<SampleStack> links_;
    std::size_t ambiguous_{};
    std::size_t rejected_{};
    std::size_t fragments_{};
    std::size_t keyed_{};
    std::size_t joined_{};
    std::size_t unresolved_refs_{};
    bool over_budget_{};
};

} // namespace etl2md
