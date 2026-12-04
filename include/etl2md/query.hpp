#pragma once

#include "etl2md/capture.hpp"
#include "etl2md/findings.hpp"
#include "etl2md/timeline.hpp"

#include <optional>
#include <variant>

namespace etl2md {

inline constexpr std::size_t max_page_tokens = 8000;
inline constexpr std::size_t max_page_bytes = 64uz * 1024;

enum class View {
    overview,
    providers,
    processes,
    threads,
    modules,
    events,
    cpu_hotspots,
    cpu_functions,
    cpu_calltree,
    scheduler_running,
    scheduler_ready,
    disk_io,
    file_io,
    timeline,
    findings,
    diagnose,
    stack,
    usb_io,
    scheduler_blocked,
    scheduler_wakeups,
    scheduler_migrations,
    offcpu_hotspots,
    offcpu_calltree,
    perf_metrics
};

enum class PropertyOperator { eq, ne, lt, le, gt, ge, contains, exists };
enum class QuerySort {
    native,
    time_asc,
    duration_desc,
    bytes_desc,
    period_desc,
    count_asc,
    count_desc,
    p99_asc,
    p99_desc,
    time_desc,
    inclusive_desc,
    self_desc,
    self_period_desc
};

enum class GroupSortField : std::uint8_t {
    count, bytes, period, time, min, max, sum, mean, variance, stddev,
    p1, p25, p50, p75, p90, p95, p99, p999, rate, failures, above_threshold, active_percent,
    at_or_above_threshold, busy_percent, distinct_count
};
enum class SortOrder : std::uint8_t { asc, desc };
enum class QueryMeasure : std::uint8_t {
    count, samples, share, bytes, known_bytes, period, known_periods,
    failures, known_status, known_durations, observed, min, max, sum, mean,
    variance, stddev, p1, p25, p50, p75, p90, p95, p99, p999, rate, above_threshold, active_percent,
    at_or_above_threshold, busy_percent, coverage_percent, distinct_count, known_count, missing_count
};
struct GroupSortKey {
    GroupSortField field{};
    SortOrder order{SortOrder::desc};
    bool operator==(const GroupSortKey &) const = default;
};
inline constexpr std::size_t max_sort_keys = 4;

enum class GroupDimension : std::uint8_t {
    process, thread, module, symbol, stack, cpu, event, metric, device, pipe,
    path, operation, status, time_bucket, property, fd, tid, from_cpu, to_cpu, source_line
};

struct GroupField {
    GroupDimension dimension{};
    std::string property;
    bool operator==(const GroupField &) const = default;
};

enum class CoverageMeasure : std::uint8_t { records, bytes, period };

struct CoverageOptions {
    std::optional<CoverageMeasure> by{};
    std::optional<std::uint32_t> min_percent_bps{}, target_bps{};
    [[nodiscard]] CoverageMeasure measure() const {
        return by.value_or(CoverageMeasure::records);
    }
    [[nodiscard]] bool enabled() const {
        return by || min_percent_bps || target_bps;
    }
};

struct PropertyPredicate {
    std::string field;
    PropertyOperator op{};
    std::optional<PropertyValue> value;
    bool operator==(const PropertyPredicate &) const = default;
};

enum class IoStatus : std::uint8_t { unknown, success, failed };

[[nodiscard]] constexpr std::string_view io_status_name(IoStatus status) {
    switch (status) {
    case IoStatus::unknown: return "unknown";
    case IoStatus::success: return "success";
    case IoStatus::failed: return "failed";
    }
    return {};
}

struct EventFilter {
    std::optional<std::uint64_t> from_ns, to_ns;
    std::optional<ProviderId> provider;
    std::optional<std::uint32_t> header_pid, header_tid;
    std::optional<std::uint16_t> cpu, event_id;
    std::optional<std::uint8_t> level, opcode;
    std::optional<std::uint64_t> sequence;
    std::optional<std::uint32_t> sample_tid;
    std::optional<std::string> text;
    std::vector<std::string> search_fields;
    std::vector<PropertyPredicate> where;
    std::optional<std::uint32_t> process, thread, pid, tid;
    std::optional<std::uint32_t> stack;
    std::optional<std::uint32_t> module;
    std::optional<std::string> symbol;
    std::optional<std::uint32_t> function_rva;
    std::optional<std::uint32_t> disk_device;
    std::optional<DiskOperationKind> disk_operation;
    std::optional<IoStatus> disk_status;
    std::optional<std::uint64_t> usb_device, usb_pipe;
    std::optional<UsbProvider> usb_provider;
    std::optional<std::uint32_t> perf_event;
    std::optional<UsbTransfer> usb_transfer;
    std::optional<bool> usb_failed;
    std::optional<FileOperationKind> file_operation;
    std::optional<IoStatus> file_status;
    std::optional<std::uint32_t> fd;
    std::optional<std::string> path, path_exact;
    bool operator==(const EventFilter &) const = default;
};

struct QuerySpec {
    View view{View::events};
    EventFilter filter;
    std::size_t limit{50};
    std::size_t max_bytes{8192};
    std::string cursor;
    std::vector<std::string> fields;
    bool all_properties{};
    std::size_t max_depth{32};
    std::optional<std::uint64_t> bucket_ns{};
    std::optional<TimelineAlignment> bucket_alignment{};
    std::optional<TimelineMetric> metric{};
    std::optional<FindingRule> rule{};
    std::optional<std::uint64_t> threshold{};
    std::optional<std::uint64_t> min_samples{};
    QuerySort sort{QuerySort::native};
    std::vector<GroupField> group_by{};
    std::optional<GroupField> distinct_by{};
    std::optional<std::size_t> max_tokens{};
    CoverageOptions coverage{};
    bool duration_stats{};
    std::vector<GroupSortKey> sort_keys{};
    std::vector<QueryMeasure> metrics{};
    std::vector<std::uint64_t> histogram_bounds{};
};

struct ProviderRow {
    ProviderId provider;
    std::size_t count{};
};

struct PerfMetricRow {
    std::uint32_t id;
};

struct HotspotRow {
    ProfileSample sample;
    std::size_t count{};
    std::uint64_t evidence{};
    std::uint32_t stack{};
    std::optional<std::uint64_t> period{};
};

struct FunctionRow {
    StackScope scope;
    SymbolAddress location;
    std::uint64_t ip{};
    std::size_t count{};
    std::uint64_t evidence{};
    std::uint32_t stack{};
    bool resolved{};
    std::size_t samples_with_source_lines{};
    std::optional<std::uint64_t> period{};
    std::size_t known_periods{};

    [[nodiscard]] const ResolvedSymbol *sample_symbol(const CaptureSnapshot &capture) const;
};

struct StackFrameRow {
    std::uint64_t address{};
    std::size_t index{};
};

struct CallTreePeriod {
    std::uint64_t sum{};
    std::size_t known{};
    bool operator==(const CallTreePeriod &) const = default;
};

struct CallTreeRow {
    std::uint64_t address{};
    StackScope scope;
    std::size_t inclusive{};
    std::size_t self{};
    std::uint64_t evidence{};
    std::uint32_t stack{};
    std::uint32_t id{};
    std::uint32_t parent{};
    std::size_t depth{};
    CallTreePeriod inclusive_period{}, self_period{};
    bool operator==(const CallTreeRow &) const = default;
};

struct EntityRow {
    EntityKind kind;
    std::uint32_t id{};
};

struct ModuleRow {
    std::uint32_t id{};
};

struct DiskSummary {
    std::uint64_t read_bytes{};
    std::uint64_t written_bytes{};
    std::size_t paired{};
    std::size_t known_transfers{};
    std::size_t known_status{};
    std::size_t failed{};
};

struct UsbSummary {
    std::uint64_t requested_bytes{};
    std::uint64_t transferred_bytes{};
    std::size_t paired{};
    std::size_t known_transfers{};
    std::size_t failed{};
};

struct ReadySummary {
    std::uint64_t total_ns{};
    std::uint64_t p50_ns{};
    std::uint64_t p95_ns{};
    std::uint64_t p99_ns{};
    std::uint64_t max_ns{};
    std::uint64_t p99_first_evidence{};
    std::uint64_t p99_last_evidence{};
    bool total_overflow{};
};

struct ReadyFinding {
    std::size_t count{};
    ReadySummary summary;
};

struct PresentFinding {
    EventTime first, last;
    std::uint64_t swap_chain{};
    std::uint32_t pid{}, process{};
    std::size_t observations{};
    std::uint64_t median_ns{};
    std::optional<std::uint64_t> relative_threshold_ns{};
};

struct RssFinding {
    EventTime first, last;
    std::uint64_t low_bytes{}, peak_bytes{};
    std::uint32_t process{}, mm_id{}, perf_event{};
    std::size_t observations{};
    [[nodiscard]] std::uint64_t growth_bytes() const { return peak_bytes - low_bytes; }
};

struct PageFaultFinding {
    EventTime first, last;
    std::uint64_t faults{};
    std::uint32_t perf_event{};
};

struct FutexFinding {
    EventTime first, last;
    std::uint64_t address{};
    std::uint32_t pid{}, tid{}, scheduler_tid{};
    std::size_t entry_index{};
};

struct DiagnosisRow {
    FindingRule rule;
    DiagnosisState state{DiagnosisState::missing};
    FindingsSummary summary{};
    std::size_t matches{};
    std::uint64_t evidence{};
    std::size_t unresolved_identity_count{};
    std::size_t undecidable_count{};
    std::variant<std::monostate, std::uint64_t, double> measurement;
    std::optional<PresentFinding> present_spike{};
    std::optional<RssFinding> rss_growth{};
    std::optional<FunctionRow> leading_function{};
    std::optional<FutexFinding> longest_futex_wait{};
};

struct DurationStats {
    std::optional<std::uint64_t> sum;
    std::uint64_t minimum{}, p1{}, p25{}, p75{}, p90{}, p999{};
    std::uint64_t min_evidence{}, p1_evidence{}, p25_evidence{}, p75_evidence{},
        p90_evidence{}, p999_evidence{};
    double mean{}, variance{};
};

struct SourceLine {
    std::uint32_t module{}, line{};
    std::string_view file;
    auto operator<=>(const SourceLine &) const = default;
};

struct GroupRow {
    std::string label;
    std::optional<SourceLine> source_line{};
    std::optional<SymbolAddress> function{};
    std::size_t samples_with_source_lines{};
    std::size_t count{}, failed{}, known_status{}, known_bytes{}, durations{};
    std::uint64_t bytes{}, p50{}, p95{}, p99{}, maximum{}, evidence{};
    std::uint64_t representative{}, p99_evidence{}, rank_evidence{}, period{};
    std::uint64_t p50_evidence{}, p95_evidence{};
    std::size_t known_periods{};
    std::optional<DurationStats> duration_stats{};
    std::size_t distinct_count{}, distinct_known{};
    std::uint64_t distinct_evidence{};
};

struct GroupCoverageSummary {
    std::size_t matched_groups{}, known_values{};
    std::uint64_t weight{}, eligible_weight{}, prefix_weight{};
};

enum class SchedulerNoticeKind { wakeup, wakeup_new, migration };

struct SchedulerNoticeRow {
    SchedulerNoticeKind kind;
    EventTime time;
    EventContext context;
    std::uint32_t tid{unknown_os_id}, pid{unknown_os_id}, emitter_tid{unknown_os_id};
    std::uint16_t cpu{UINT16_MAX};
    std::optional<std::uint16_t> from_cpu, to_cpu;
};

struct SchedulerGroupScope {
    std::optional<std::uint32_t> process, thread, tid;
    std::optional<std::uint16_t> cpu, from_cpu, to_cpu;
    std::optional<std::uint64_t> bucket_start;
};

struct OffcpuWeight {
    std::uint64_t blocked_ns{}, ready_ns{};
    std::size_t intervals{};
    [[nodiscard]] std::uint64_t total_ns() const { return blocked_ns + ready_ns; }
};

struct OffcpuEvidence {
    EventTime start, wakeup, end;
};

struct OffcpuRow {
    StackScope scope;
    std::uint64_t address{};
    SymbolAddress location, representative;
    std::uint32_t id{}, parent{};
    std::size_t depth{};
    OffcpuWeight inclusive, self;
    OffcpuEvidence evidence;
};

struct OffcpuSummary {
    OffcpuWeight observed, attributed;
    std::size_t missing_switch_out{}, depth_limited{};
};

using QueryItem =
    std::variant<Event, ProviderRow, HotspotRow, CallTreeRow, StackFrameRow,
                 EntityRow, ModuleRow, FunctionRow, ScheduledInterval,
                 ReadyInterval, DiskOperation, FileOperation, TimelineRow,
                 ReadyFinding, std::size_t, UsbOperation, GroupRow, DiagnosisRow,
                 SchedulerNoticeRow, OffcpuRow, PresentFinding, RssFinding, PerfMetricRow, PageFaultFinding, FutexFinding>;

struct QueryResult {
    std::vector<QueryItem> items;
    std::size_t matched_items{};
    std::size_t matched_events{};
    std::size_t matched_samples{};
    std::size_t selected_operations{};
    std::size_t grouped_records{};
    GroupCoverageSummary group_coverage{};
    std::optional<SchedulerGroupScope> scheduler_group_scope{};
    std::size_t samples_with_stacks{};
    std::size_t fragment_samples{};
    std::size_t depth_limited_samples{};
    std::size_t samples_with_symbols{};
    std::optional<FunctionRow> leading_resolved_function{};
    std::size_t samples_with_source_lines{};
    std::size_t undecidable_events{};
    std::size_t status_undecidable_events{};
    std::size_t unresolved_context_events{};
    std::size_t offset{};
    std::string cursor_prefix;
    std::optional<ReadySummary> ready_summary{};
    std::optional<OffcpuSummary> offcpu_summary{};
    DiskSummary disk_summary{};
    FileSummary file_summary{};
    UsbSummary usb_summary{};
    std::optional<TimelineSelection> timeline{};
    std::optional<FindingsSummary> findings{};
    std::optional<FutexCoverage> futex_timeline_coverage{};
    std::optional<PresentFinding> relative_present_peak{};
    std::optional<FutexFinding> longest_futex_wait{};
    std::uint64_t known_period_samples{};
    std::uint64_t selected_period{};
};

class EventPageCache {
  private:
    friend struct QueryExecution;

    struct Selection {
        const CaptureSnapshot *capture{};
        std::string revision;
        EventFilter filter;
        bool newest_first{};
        std::size_t candidates{};
        std::vector<std::uint64_t> matches;
        std::vector<std::size_t> block_ranks;
        std::size_t matched{}, samples{}, unresolved{}, undecidable{};
    };

    Selection recent_, previous_;
};

struct MarkdownPage {
    std::string text;
    std::size_t returned{};
    std::string next_cursor;
    std::size_t grouped_records{};
    std::uint64_t grouped_weight{};
};

struct QueryFollowup {
    std::uint64_t start_event{}, end_event{};
    std::uint32_t thread{};
    std::uint64_t from_ns{}, to_ns{};
    std::uint64_t intermediate_event{};
};

[[nodiscard]] QueryFollowup query_followup(const QueryResult &result);
// A file operation can lead to a bounded CPU query on the same thread.
struct RelatedCpuQuery {
    std::uint64_t from_ns{}, to_ns{};
    bool group_by_metric{};
};
[[nodiscard]] std::optional<RelatedCpuQuery>
related_cpu_query(const CaptureSnapshot &capture, const EventFilter &filter,
                  const QueryFollowup &followup);

[[nodiscard]] Result<View> parse_view(std::string_view value);
[[nodiscard]] Result<QuerySort> parse_query_sort(std::string_view value);
[[nodiscard]] Result<GroupField> parse_group_field(std::string_view value);
[[nodiscard]] Result<std::vector<GroupField>> parse_group_by(std::string_view value);
[[nodiscard]] std::string_view query_sort_name(QuerySort sort);
[[nodiscard]] std::string group_field_name(const GroupField &group);
[[nodiscard]] Result<CoverageMeasure> parse_coverage_measure(std::string_view value);
[[nodiscard]] std::string_view coverage_measure_name(CoverageMeasure measure);
[[nodiscard]] Result<std::uint32_t> parse_coverage_percent(std::string_view value);
[[nodiscard]] std::uint64_t coverage_threshold(std::uint64_t weight, std::uint32_t bps);
[[nodiscard]] std::uint32_t coverage_share(std::uint64_t weight, std::uint64_t total);
[[nodiscard]] std::uint64_t group_weight(const GroupRow &group, CoverageMeasure measure);
[[nodiscard]] QuerySort group_sort(const QuerySpec &spec);
[[nodiscard]] std::string_view group_sort_field_name(GroupSortField field);
[[nodiscard]] std::vector<std::string_view> group_sort_field_names();
[[nodiscard]] std::vector<std::string_view>
query_group_sort_fields(const CaptureSnapshot &capture, View view);
[[nodiscard]] Result<GroupSortKey> parse_group_sort_key(std::string_view field,
                                                       std::string_view order);
[[nodiscard]] Result<std::vector<GroupSortKey>> parse_group_sort(std::string_view text);
[[nodiscard]] bool group_sorts_by_period(const QuerySpec &spec);
[[nodiscard]] bool group_needs_duration_stats(const QuerySpec &spec);
[[nodiscard]] std::vector<std::string_view> timeline_sort_fields(TimelineMetric metric);
[[nodiscard]] std::vector<std::string_view>
timeline_group_fields(const CaptureSnapshot &capture, TimelineMetric metric);
[[nodiscard]] std::vector<GroupSortKey> timeline_sort_keys(const QuerySpec &spec);
[[nodiscard]] std::optional<std::size_t> timeline_quantile(GroupSortField field);
[[nodiscard]] std::vector<std::string_view>
query_group_dimensions(const CaptureSnapshot &capture, View view);
[[nodiscard]] std::string describe_query_view(const CaptureSnapshot &capture,
                                              View view);
[[nodiscard]] Result<QuerySpec> timeline_starter(
    const CaptureSnapshot &capture, TimelineMetric metric,
    std::optional<std::uint32_t> perf_event = std::nullopt,
    std::optional<std::uint32_t> pid = std::nullopt);
[[nodiscard]] Result<QuerySpec> perf_hotspot_starter(const CaptureSnapshot &capture,
                                                    std::uint32_t perf_event);
[[nodiscard]] Result<QuerySpec> finding_starter(const CaptureSnapshot &capture, FindingRule rule,
                                                std::optional<std::uint32_t> perf_event,
                                                std::optional<std::uint32_t> pid);
[[nodiscard]] std::string describe_query_starter(const CaptureSnapshot &capture,
                                                const QuerySpec &starter);
[[nodiscard]] Result<FindingRule> parse_finding_rule(std::string_view value);
[[nodiscard]] Result<TimelineMetric>
parse_timeline_metric(std::string_view value);
[[nodiscard]] Result<TimelineAlignment> parse_timeline_alignment(std::string_view value);
[[nodiscard]] std::string_view view_name(View view);
[[nodiscard]] std::string describe_event_filters(const EventFilter &filter);
[[nodiscard]] std::string describe_perf_catalog(const CaptureSnapshot &capture);
[[nodiscard]] Result<PropertyOperator>
parse_property_operator(std::string_view value);
[[nodiscard]] std::string_view property_operator_name(PropertyOperator op);
[[nodiscard]] bool matches(const Event &event, const EventFilter &filter);
enum class PropertyMatch { no, yes, unknown };
[[nodiscard]] bool contains_text(std::string_view text,
                                 std::string_view needle);
[[nodiscard]] PropertyMatch match_context(const CaptureSnapshot &capture,
                                          const Event &event,
                                          const EventFilter &filter);
[[nodiscard]] PropertyMatch match_properties(const CaptureSnapshot &capture,
                                             const Event &event,
                                             const EventFilter &filter);
[[nodiscard]] PropertyMatch match_module(const CaptureSnapshot &capture,
                                         const Event &event,
                                         const EventFilter &filter);
[[nodiscard]] PropertyMatch match_symbol(const CaptureSnapshot &capture,
                                         const Event &event,
                                         const EventFilter &filter);
[[nodiscard]] bool matches_stack(const CaptureSnapshot &capture,
                                 const Event &event, const EventFilter &filter);
[[nodiscard]] std::span<const Event> select_time(std::span<const Event> events,
                                                 const EventFilter &filter);
[[nodiscard]] Result<QueryResult>
execute_query(const CaptureSnapshot &capture, const QuerySpec &spec,
              std::stop_token stop = {}, EventPageCache *cache = nullptr);
[[nodiscard]] Result<MarkdownPage>
render_markdown(const CaptureSnapshot &capture, const QuerySpec &spec,
                const QueryResult &result, std::string_view artifact = {},
                std::stop_token stop = {});
struct RequestStackPage {
    std::string text{};
    Event event;
    std::uint64_t stackwalk{}, definition{}, user_stackwalk{}, user_definition{};
    std::size_t frames{}, returned{}, resolved{}, source_frames{};
    std::uint32_t suggested_module{};
    bool fragment{};
    bool switch_in{};
};

[[nodiscard]] Result<RequestStackPage>
inspect_request_stack(const CaptureSnapshot &capture, const std::filesystem::path &source,
                      const QuerySpec &spec, std::string_view artifact = {}, std::stop_token stop = {},
                      const std::filesystem::path &symbol_root = {});
[[nodiscard]] Result<MarkdownPage>
query_markdown(const CaptureSnapshot &capture, const QuerySpec &spec,
               std::string_view artifact = {}, std::stop_token stop = {});

} // namespace etl2md
