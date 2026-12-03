#pragma once

#include "etl2md/cpu.hpp"
#include "etl2md/disk.hpp"
#include "etl2md/file_io.hpp"
#include "etl2md/lifetime.hpp"
#include "etl2md/module.hpp"
#include "etl2md/property.hpp"
#include "etl2md/record_store.hpp"
#include "etl2md/scheduler.hpp"
#include "etl2md/stack.hpp"
#include "etl2md/symbol.hpp"
#include "etl2md/usb.hpp"

#include <array>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <limits>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace etl2md {

template <typename T> using Result = std::expected<T, std::string>;

using ProviderId = std::array<std::uint8_t, 16>;
inline constexpr auto default_store_bytes = 256U * 1024U * 1024U;

enum class ProfileState : std::uint8_t { other, unsupported, decoded };
enum class SchemaCache : std::uint8_t { reuse, bypass };

struct Event {
    std::uint64_t sequence{};
    std::uint64_t time_ns{unknown_time};
    ProviderId provider{};
    std::uint32_t header_pid{};
    std::uint32_t header_tid{};
    std::uint16_t cpu{};
    std::uint16_t event_id{};
    std::uint16_t payload_bytes{};
    std::uint8_t version{};
    std::uint8_t opcode{};
    std::uint8_t level{};
    ProfileState profile_state{ProfileState::other};
    ProfileSample sample{};
    std::uint32_t first_property{};
    std::uint16_t property_count{};
    PayloadState payload_state{PayloadState::opaque};
    bool lifecycle{};
    std::uint64_t sample_ticks{};
};

struct CaptureMetadata {
    std::uint64_t start_filetime{};
    std::uint64_t duration_ns{unknown_time};
    std::uint32_t cpu_count{};
    std::uint32_t pointer_size{};
    std::uint32_t buffers_read{};
    std::uint32_t buffers_lost{};
    std::uint32_t events_lost{};
    std::uint32_t metadata_records{};
    bool lifecycle_budget_exceeded{};
    std::uint64_t raw_clock_hz{};
    std::uint32_t stack_walks{};
    std::uint32_t malformed_walks{};
    std::uint32_t stack_references{};
    std::uint32_t stack_definitions{};
    std::uint32_t malformed_cache_records{};
    bool stack_budget_exceeded{};
    std::uint32_t image_records{};
    std::uint32_t unsupported_images{};
    bool image_budget_exceeded{};
};

struct CaptureInput {
    CaptureMetadata metadata;
    RecordStore<Event> events;
    PropertyStore properties;
    std::vector<LifetimeRecord> lifecycle;
    std::vector<StackWalkRecord> walks;
    std::vector<StackDefinition> definitions;
    std::size_t stack_remaining{};
    std::vector<ImageRecord> images;
    SchedulerInput scheduler;
    DiskInput disk;
    FileInput files;
};

class CaptureSnapshot {
  public:
    explicit CaptureSnapshot(CaptureInput input, std::stop_token stop = {});
    CaptureSnapshot(CaptureMetadata metadata, std::vector<Event> events,
                    PropertyStore properties = {},
                    std::vector<LifetimeRecord> lifecycle = {},
                    std::vector<StackWalkRecord> walks = {},
                    std::vector<StackDefinition> definitions = {},
                    std::size_t stack_remaining = default_store_bytes / 16,
                    std::vector<ImageRecord> images = {});

    [[nodiscard]] std::span<const Event> events() const {
        return events_.view();
    }
    [[nodiscard]] const CaptureMetadata &metadata() const { return metadata_; }
    [[nodiscard]] std::string_view revision() const { return revision_; }
    [[nodiscard]] std::size_t time_inversions() const { return inversions_; }
    [[nodiscard]] std::size_t unknown_timestamps() const { return unknown_; }
    [[nodiscard]] std::size_t profile_candidates() const {
        return profile_candidates_;
    }
    [[nodiscard]] std::size_t profile_samples() const {
        return profile_event_indices_.size();
    }
    [[nodiscard]] std::span<const std::size_t> profile_event_indices() const {
        return profile_event_indices_.view();
    }
    [[nodiscard]] std::span<const Property>
    properties(const Event &event) const;
    [[nodiscard]] std::string_view
    property_name(const Property &property) const;
    [[nodiscard]] const auto &payload_counts() const { return payload_counts_; }
    [[nodiscard]] const LifetimeIndex &identities() const {
        return identities_;
    }
    [[nodiscard]] EventContext context(const Event &event) const;
    [[nodiscard]] const StackIndex &stacks() const { return stacks_; }
    [[nodiscard]] const ModuleIndex &modules() const { return modules_; }
    [[nodiscard]] const SchedulerIndex &scheduler() const { return scheduler_; }
    [[nodiscard]] const DiskIndex &disk() const { return disk_; }
    [[nodiscard]] const FileIndex &files() const { return files_; }
    [[nodiscard]] const UsbIndex &usb() const { return usb_; }
    [[nodiscard]] std::uint32_t module_for(const Event &event,
                                           std::uint64_t address) const;
    [[nodiscard]] SymbolAddress symbol_address(const Event &event,
                                               std::uint64_t address) const;
    [[nodiscard]] SymbolAddress symbol_address(const StackPath &stack,
                                               std::uint64_t address) const;
    [[nodiscard]] Result<void>
    load_local_symbols(const std::filesystem::path &root,
                       std::stop_token stop = {});
    [[nodiscard]] const std::optional<SymbolIndex> &symbols() const {
        return symbols_;
    }

  private:
    CaptureMetadata metadata_;
    RecordStore<Event> events_;
    RecordStore<std::size_t> profile_event_indices_;
    PropertyStore properties_;
    LifetimeIndex identities_;
    StackIndex stacks_;
    ModuleIndex modules_;
    SchedulerIndex scheduler_;
    DiskIndex disk_;
    FileIndex files_;
    UsbIndex usb_;
    std::optional<SymbolIndex> symbols_;
    std::string revision_;
    std::size_t inversions_{};
    std::size_t unknown_{};
    std::size_t profile_candidates_{};
    std::array<std::size_t,
               static_cast<std::size_t>(PayloadState::specialized) + 1>
        payload_counts_{};
};

[[nodiscard]] std::string provider_text(const ProviderId &provider);
[[nodiscard]] Result<ProviderId> parse_provider(std::string_view value);
[[nodiscard]] std::uint64_t relative_ns(std::int64_t time_filetime,
                                        std::int64_t origin_filetime);
[[nodiscard]] Result<CaptureSnapshot>
open_etl(const std::filesystem::path &path,
         std::size_t max_store_bytes = default_store_bytes,
         std::stop_token stop = {},
         SchemaCache schema_cache = SchemaCache::reuse,
         EventBacking backing = EventBacking::memory);

[[nodiscard]] Result<CaptureInput>
read_etl(const std::filesystem::path &path,
         std::size_t max_store_bytes = default_store_bytes,
         std::stop_token stop = {},
         SchemaCache schema_cache = SchemaCache::reuse,
         EventBacking backing = EventBacking::memory);

} // namespace etl2md
