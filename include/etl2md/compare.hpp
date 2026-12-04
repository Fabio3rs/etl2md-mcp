#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

enum class CompareWindow { common, independent };
enum class CompareSort { absolute_delta_desc, absolute_delta_asc, delta_desc, delta_asc };

struct CompareSpec {
    View view{View::overview};
    std::optional<TimelineMetric> metric{};
    std::optional<GroupSortField> percentile{};
    std::optional<CompareSort> sort{};
    CompareWindow window{CompareWindow::common};
    EventFilter filter;
    std::optional<std::uint64_t> baseline_from_ns, baseline_to_ns;
    std::optional<std::uint64_t> candidate_from_ns, candidate_to_ns;
    // Per-capture process and thread instance IDs, scoped to their own catalog.
    std::optional<std::uint32_t> baseline_process, candidate_process;
    std::optional<std::uint32_t> baseline_thread, candidate_thread;
    std::optional<std::uint32_t> baseline_tid, candidate_tid;
    std::optional<std::uint32_t> baseline_pid, candidate_pid;
    std::optional<std::string> baseline_path_exact, candidate_path_exact;
    std::optional<std::uint32_t> baseline_fd, candidate_fd;
    std::optional<std::uint32_t> baseline_disk_device, candidate_disk_device;
    std::optional<std::uint64_t> baseline_usb_device, candidate_usb_device;
    std::optional<std::uint64_t> baseline_usb_pipe, candidate_usb_pipe;
    std::optional<std::uint32_t> baseline_header_pid, candidate_header_pid;
    std::optional<std::uint64_t> baseline_swap_chain, candidate_swap_chain;
    std::optional<std::uint64_t> baseline_gpu_context, candidate_gpu_context;
    std::optional<std::uint32_t> baseline_mm_id, candidate_mm_id;
    std::optional<std::uint32_t> baseline_perf_event, candidate_perf_event;
    std::optional<std::uint64_t> baseline_work, candidate_work;
    std::string workload;
    bool match_symbols{};
    bool weight_by_period{};
    std::size_t limit{50};
    std::size_t max_bytes{8192};
    std::string cursor;
    std::optional<std::size_t> max_tokens{};
    std::vector<std::uint64_t> histogram_bounds{};
};

[[nodiscard]] Result<GroupSortField> parse_compare_percentile(std::string_view name);
[[nodiscard]] Result<CompareSort> parse_compare_sort(std::string_view name);
[[nodiscard]] std::string_view compare_sort_name(CompareSort sort);

[[nodiscard]] Result<MarkdownPage>
compare_markdown(const CaptureSnapshot &baseline,
                 const CaptureSnapshot &candidate, const CompareSpec &spec,
                 std::string_view artifact = {}, std::stop_token stop = {},
                 std::string_view cursor_scope = {});

} // namespace etl2md
