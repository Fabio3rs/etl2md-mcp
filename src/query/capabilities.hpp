#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

inline constexpr std::array query_views{
    View::overview, View::providers, View::processes, View::threads,
    View::modules, View::events, View::cpu_hotspots, View::cpu_functions,
    View::cpu_calltree, View::stack, View::scheduler_running, View::scheduler_ready,
    View::scheduler_blocked, View::scheduler_wakeups, View::scheduler_migrations,
    View::offcpu_hotspots, View::offcpu_calltree,
    View::disk_io, View::file_io, View::usb_io, View::timeline, View::diagnose,
    View::findings, View::perf_metrics};

inline constexpr std::array legacy_query_sorts{
    QuerySort::native, QuerySort::time_asc, QuerySort::time_desc, QuerySort::duration_desc,
    QuerySort::bytes_desc, QuerySort::period_desc, QuerySort::count_asc,
    QuerySort::count_desc, QuerySort::p99_asc, QuerySort::p99_desc,
    QuerySort::inclusive_desc, QuerySort::self_desc, QuerySort::self_period_desc};

struct ViewCapabilities {
    bool available{};
    std::string_view time_anchor;
    std::vector<std::string_view> filters, metrics, sorts;
    std::vector<std::pair<std::string_view, std::uint64_t>> coverage;
};

[[nodiscard]] std::optional<std::uint64_t> scheduler_retained_through(const CaptureSnapshot &capture,
                                                                      const QuerySpec &spec);
[[nodiscard]] bool query_view_available(const CaptureSnapshot &capture, View view);
[[nodiscard]] std::optional<SchedulerNoticeKind> scheduler_notice_kind(View view,
                                                                        const PerfMetric &metric);
[[nodiscard]] bool query_sort_supported(const CaptureSnapshot &capture, View view,
                                        QuerySort sort, bool grouped, bool grouped_time);
[[nodiscard]] ViewCapabilities query_view_capabilities(const CaptureSnapshot &capture, View view);
[[nodiscard]] std::vector<std::string_view> io_filter_fields(View source, CaptureSource backend,
                                                            bool timeline);
[[nodiscard]] std::string describe_query_capabilities(const CaptureSnapshot &capture, View view,
                                                      const ViewCapabilities &capabilities);

} // namespace etl2md
