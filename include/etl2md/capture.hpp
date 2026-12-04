#pragma once

#include "etl2md/cpu.hpp"
#include "etl2md/disk.hpp"
#include "etl2md/file_io.hpp"
#include "etl2md/gpu.hpp"
#include "etl2md/lifetime.hpp"
#include "etl2md/module.hpp"
#include "etl2md/present.hpp"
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
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace etl2md {

template <typename T> using Result = std::expected<T, std::string>;

using ProviderId = std::array<std::uint8_t, 16>;
inline constexpr auto default_store_bytes = 256U * 1024U * 1024U;

enum class ProfileState : std::uint8_t { other, unsupported, decoded };
enum class SchemaCache : std::uint8_t { reuse, bypass };
enum class CaptureSource : std::uint8_t { etl, perf };
inline constexpr std::uint16_t perf_stat_record_type = 76;

enum class PerfRssMember : std::uint8_t { file = 0, anonymous = 1, shared = 3 };

struct PerfRss {
    PerfRssMember member;
    std::uint64_t bytes;
    std::uint32_t mm_id;
};

struct PerfRecording {
    std::uint64_t target{};
    std::uint64_t config1{}, config2{}, config3{};
    std::uint64_t scope{};
    bool frequency{};

    static constexpr std::pair<std::uint64_t, std::string_view> scope_flags[] = {
        {1U << 1, "inherit"},
        {1U << 4, "exclude_user"},
        {1U << 5, "exclude_kernel"},
        {1U << 6, "exclude_hv"},
        {1U << 7, "exclude_idle"},
        {1U << 19, "exclude_host"},
        {1U << 20, "exclude_guest"},
        {1ULL << 35, "inherit_thread"},
    };

    [[nodiscard]] bool same_event(const PerfRecording &other) const {
        return config1 == other.config1 && config2 == other.config2 &&
               config3 == other.config3;
    }
};

struct PerfMetric {
    std::uint32_t type{};
    std::uint64_t config{};
    std::uint64_t sample_type{};
    std::string name;
    std::uint64_t samples{};
    std::uint64_t timed_stat_deltas{};
    std::uint8_t rss_members{};
    std::optional<PerfRecording> recording{};

    [[nodiscard]] bool is_rss() const { return type == 2 && name == "kmem:rss_stat"; }
    [[nodiscard]] bool has_rss(PerfRssMember member) const {
        return (rss_members & (1U << static_cast<unsigned>(member))) != 0;
    }

    [[nodiscard]] bool records_period() const {
        return (sample_type & (1ULL << 8)) != 0;
    }
    [[nodiscard]] std::optional<std::uint64_t> fixed_period() const {
        return recording && !recording->frequency && recording->target != 0
                   ? std::optional{recording->target} : std::nullopt;
    }
    [[nodiscard]] bool has_period() const {
        return records_period() || fixed_period().has_value();
    }

    // PERF_TYPE_SOFTWARE with PERF_COUNT_SW_CPU_CLOCK or TASK_CLOCK.
    [[nodiscard]] std::string_view period_unit() const {
        return type == 1 && config <= 1 ? "ns" : "event_count";
    }

    [[nodiscard]] std::string_view stat_unit() const {
        return period_unit() == "ns" ? "ns" : "raw counts";
    }
};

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
    std::uint32_t
        source_event{}; // One-based perf attribute, zero when unknown.
    ProfileSample sample{};
    std::uint32_t first_property{};
    std::uint16_t property_count{};
    PayloadState payload_state{PayloadState::opaque};
    bool lifecycle{};
    // Raw ETW sample clock, or the sampled period for a perf event.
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
    CaptureSource source{CaptureSource::etl};
    std::uint64_t clock_origin_ns{};
    std::uint64_t source_lost_samples{};
    std::uint64_t source_unsupported_records{};
    std::vector<PerfMetric> perf_metrics{};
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
    [[nodiscard]] const PerfMetric *perf_metric(std::uint32_t id) const {
        return id != 0 && id <= metadata_.perf_metrics.size()
                   ? &metadata_.perf_metrics[id - 1]
                   : nullptr;
    }
    [[nodiscard]] std::optional<PerfRss> perf_rss(const Event &event) const;
    [[nodiscard]] std::optional<std::uint64_t>
    perf_period(const Event &event) const {
        constexpr auto perf_record_sample = 9;
        const auto *metric = perf_metric(event.source_event);
        if (event.event_id != perf_record_sample || !metric) {
            return std::nullopt;
        }
        // A per-sample value takes precedence over the configured fixed period.
        return metric->records_period() ? std::optional{event.sample_ticks}
                                        : metric->fixed_period();
    }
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
    [[nodiscard]] std::span<const std::size_t> process_memory_event_indices() const {
        return process_memory_event_indices_.view();
    }
    [[nodiscard]] std::span<const std::size_t> futex_event_indices() const {
        return futex_event_indices_.view();
    }
    [[nodiscard]] std::span<const Property>
    properties(const Event &event) const;
    [[nodiscard]] std::string_view
    property_name(const Property &property) const;
    [[nodiscard]] const auto &payload_counts() const { return payload_counts_; }
    [[nodiscard]] const LifetimeIndex &identities() const {
        return identities_;
    }
    [[nodiscard]] EventContext context(const Event &event, LifetimeIndex::LookupCache *cache = nullptr) const;
    [[nodiscard]] const StackIndex &stacks() const { return stacks_; }
    [[nodiscard]] const StackPath *switch_out_path(std::uint64_t sequence) const;
    [[nodiscard]] std::span<const std::uint64_t> switch_out_callchain(std::uint64_t sequence) const;
    [[nodiscard]] std::size_t switch_out_callchains() const { return switch_out_paths_.size(); }
    [[nodiscard]] const ModuleIndex &modules() const { return modules_; }
    [[nodiscard]] const SchedulerIndex &scheduler() const { return scheduler_; }
    [[nodiscard]] const DiskIndex &disk() const { return disk_; }
    [[nodiscard]] const FileIndex &files() const { return files_; }
    [[nodiscard]] const UsbIndex &usb() const { return usb_; }
    [[nodiscard]] const PresentIndex &presents() const { return presents_; }
    [[nodiscard]] const GpuRenderIndex &gpu_render() const { return gpu_render_; }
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
    friend Result<CaptureSnapshot>
    open_index(const std::filesystem::path &, const std::filesystem::path &,
               std::stop_token, EventBacking);
    CaptureSnapshot(CaptureInput input, std::stop_token stop,
                    std::optional<std::uint64_t> *event_digest);

    [[nodiscard]] Result<void> load_elf_symbols(const std::filesystem::path &root,
                                                std::stop_token stop);
    CaptureMetadata metadata_;
    RecordStore<Event> events_;
    RecordStore<std::size_t> profile_event_indices_;
    RecordStore<std::size_t> process_memory_event_indices_;
    RecordStore<std::size_t> futex_event_indices_;
    PropertyStore properties_;
    LifetimeIndex identities_;
    StackIndex stacks_;
    std::vector<StackPath> switch_out_paths_;
    ModuleIndex modules_;
    SchedulerIndex scheduler_;
    DiskIndex disk_;
    FileIndex files_;
    UsbIndex usb_;
    PresentIndex presents_;
    GpuRenderIndex gpu_render_;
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

[[nodiscard]] Result<SymbolIndex>
resolve_local_stack_symbols(const CaptureSnapshot &capture, const std::filesystem::path &directory,
                            std::span<const SymbolAddress> keys, std::stop_token stop = {});

[[nodiscard]] Result<SourceStack>
read_etl_source_stack(const std::filesystem::path &path, const CaptureSnapshot &capture,
                      const Event &event, std::stop_token stop = {});

[[nodiscard]] Result<CaptureInput>
read_etl(const std::filesystem::path &path,
         std::size_t max_store_bytes = default_store_bytes,
         std::stop_token stop = {},
         SchemaCache schema_cache = SchemaCache::reuse,
         EventBacking backing = EventBacking::memory);

} // namespace etl2md
