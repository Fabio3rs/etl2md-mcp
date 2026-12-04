#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace etl2md {

enum class PerfRssMember : std::uint8_t;
enum class DiskOperationKind : std::uint8_t;
enum class FileOperationKind : std::uint8_t;
enum class UsbProvider;

enum class TimelineAlignment { capture, selection };

enum class TimelineMetric {
    events,
    cpu_samples,
    scheduled_ns,
    ready_ns,
    disk_read_bytes,
    disk_write_bytes,
    file_read_bytes,
    file_write_bytes,
    blocked_ns,
    offcpu_ns,
    perf_stat_delta,
    rss_file_bytes,
    rss_anon_bytes,
    rss_shared_bytes,
    file_read_ns,
    file_write_ns,
    file_sync_ns,
    usb_transfer_ns,
    disk_read_ns,
    disk_write_ns,
    disk_flush_ns,
    dxgi_present_interval_ns,
    dxgkrnl_render_dma_ns,
    dxgkrnl_render_active_ns,
    usb_completion_interval_ns,
    windows_working_set_pages,
    windows_private_working_set_pages,
    windows_commit_pages,
    usb_completion_overlap_ns,
    futex_wait_ns,
    scheduler_busy_ns
};

[[nodiscard]] constexpr bool timeline_is_usb_cadence(TimelineMetric metric) {
    return metric == TimelineMetric::usb_completion_interval_ns ||
           metric == TimelineMetric::usb_completion_overlap_ns;
}

[[nodiscard]] constexpr bool timeline_is_usb(TimelineMetric metric) {
    return metric == TimelineMetric::usb_transfer_ns || timeline_is_usb_cadence(metric);
}

inline constexpr std::array timeline_metrics{
    TimelineMetric::events,          TimelineMetric::cpu_samples,
    TimelineMetric::scheduled_ns,    TimelineMetric::ready_ns,
    TimelineMetric::disk_read_bytes, TimelineMetric::disk_write_bytes,
    TimelineMetric::file_read_bytes, TimelineMetric::file_write_bytes,
    TimelineMetric::blocked_ns,      TimelineMetric::offcpu_ns,
    TimelineMetric::perf_stat_delta, TimelineMetric::rss_file_bytes,
    TimelineMetric::rss_anon_bytes, TimelineMetric::rss_shared_bytes,
    TimelineMetric::file_read_ns,    TimelineMetric::file_write_ns,
    TimelineMetric::file_sync_ns,    TimelineMetric::usb_transfer_ns,
    TimelineMetric::usb_completion_interval_ns, TimelineMetric::usb_completion_overlap_ns,
    TimelineMetric::disk_read_ns,    TimelineMetric::disk_write_ns,
    TimelineMetric::disk_flush_ns, TimelineMetric::dxgi_present_interval_ns,
    TimelineMetric::dxgkrnl_render_dma_ns, TimelineMetric::dxgkrnl_render_active_ns,
    TimelineMetric::windows_working_set_pages, TimelineMetric::windows_private_working_set_pages,
    TimelineMetric::windows_commit_pages, TimelineMetric::futex_wait_ns,
    TimelineMetric::scheduler_busy_ns};

inline constexpr std::array<std::size_t, 8> timeline_quantile_ranks{
    10, 250, 500, 750, 900, 950, 990, 999};
inline constexpr std::size_t max_histogram_bounds = 8;

struct TimelineMeasurement {
    std::string_view unit;
    std::string_view kind;
    std::string_view time_anchor;
    std::string_view observed;
};

struct TimelineUsbGroup {
    std::uint64_t device{}, pipe{};
    UsbProvider provider{};
    std::string_view transfer{};
    std::optional<bool> failed{};
    std::uint8_t filterable_dimensions{};
};

struct FutexWaitWindow {
    std::uint64_t entry_ns{}, return_ns{};
    std::uint32_t scheduler_tid{};
};

struct TimelineRow {
    std::uint64_t start{};
    std::uint64_t end{};
    std::uint64_t records{};
    std::uint64_t observed{};
    std::uint64_t sum{};
    std::uint64_t minimum{};
    std::uint64_t maximum{};
    double variance{};
    std::uint64_t first_evidence{};
    std::uint64_t last_evidence{};
    std::uint64_t first_observed_evidence{};
    std::uint64_t last_observed_evidence{};
    bool overflow{};
    bool outside_scheduler_retention{};
    std::array<std::uint64_t, timeline_quantile_ranks.size()> quantiles{};
    std::uint64_t min_evidence{}, max_evidence{}, rank_evidence{};
    std::uint64_t min_request{}, max_request{}, rank_request{};
    std::uint64_t rank_submission{};
    std::uint64_t cpu_busy_ns{}, cpu_covered_ns{}, cpu_busy_evidence{};
    std::uint64_t known_status{}, failed{}, above_threshold{}, at_or_above_threshold{};
    std::string group{};
    std::string_view group_path{};
    std::string_view group_io_status{};
    std::optional<std::uint16_t> group_cpu{};
    std::optional<std::uint32_t> group_fd{};
    std::optional<std::uint32_t> group_disk_device{};
    std::optional<std::uint32_t> group_mm_id{};
    std::optional<std::uint64_t> group_swap_chain{};
    std::optional<std::uint64_t> group_gpu_context{};
    std::optional<std::uint64_t> group_futex_address{};
    std::optional<FutexWaitWindow> ranked_futex_wait{};
    std::optional<std::size_t> longest_busy_interval{};
    std::uint32_t group_process{}, group_thread{};
    std::optional<std::uint32_t> group_tid{};
    TimelineUsbGroup usb_group{};
    std::vector<std::uint64_t> histogram_counts{};
};

struct TimelineSelection {
    std::uint64_t from{};
    std::uint64_t to{};
    std::uint64_t width{};
};

class CaptureSnapshot;
[[nodiscard]] std::string_view timeline_metric_name(TimelineMetric metric);
[[nodiscard]] TimelineMeasurement timeline_measurement(TimelineMetric metric);
[[nodiscard]] std::string_view timeline_unit(const CaptureSnapshot &capture, TimelineMetric metric,
                                             std::optional<std::uint32_t> perf_event);
[[nodiscard]] bool timeline_metric_available(const CaptureSnapshot &capture,
                                             TimelineMetric metric);
[[nodiscard]] bool timeline_has_rate(TimelineMetric metric);
[[nodiscard]] bool timeline_has_histogram(TimelineMetric metric);
[[nodiscard]] bool timeline_has_status(TimelineMetric metric);
[[nodiscard]] bool timeline_is_duration(TimelineMetric metric);
[[nodiscard]] bool timeline_is_gpu_render(TimelineMetric metric);
[[nodiscard]] std::optional<DiskOperationKind> timeline_disk_latency(TimelineMetric metric);
[[nodiscard]] bool timeline_has_evidence_pair(TimelineMetric metric);
[[nodiscard]] std::optional<FileOperationKind> timeline_file_latency(TimelineMetric metric);
[[nodiscard]] std::optional<PerfRssMember> timeline_rss_member(TimelineMetric metric);
[[nodiscard]] std::string_view timeline_process_memory_field(TimelineMetric metric);
[[nodiscard]] bool timeline_is_memory_gauge(TimelineMetric metric);

} // namespace etl2md
