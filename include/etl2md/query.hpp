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
    stack,
    usb_io
};

enum class PropertyOperator { eq, ne, lt, le, gt, ge, contains, exists };
enum class QuerySort { native, time_asc, duration_desc, bytes_desc };
enum class IoGroup { none, device, pipe, path, thread };

struct PropertyPredicate {
    std::string field;
    PropertyOperator op{};
    std::optional<PropertyValue> value;
    bool operator==(const PropertyPredicate &) const = default;
};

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
    std::optional<std::uint64_t> usb_device, usb_pipe;
    std::optional<UsbTransfer> usb_transfer;
    std::optional<bool> usb_failed, file_write;
    std::optional<std::string> path;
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
    std::optional<TimelineMetric> metric{};
    std::optional<FindingRule> rule{};
    std::optional<std::uint64_t> threshold{};
    std::optional<std::uint64_t> min_samples{};
    QuerySort sort{QuerySort::native};
    IoGroup group_by{IoGroup::none};
    std::optional<std::size_t> max_tokens{};
};

struct ProviderRow {
    ProviderId provider;
    std::size_t count{};
};

struct HotspotRow {
    ProfileSample sample;
    std::size_t count{};
    std::uint64_t evidence{};
    std::uint32_t stack{};
};

struct FunctionRow {
    StackScope scope;
    SymbolAddress location;
    std::uint64_t ip{};
    std::size_t count{};
    std::uint64_t evidence{};
    std::uint32_t stack{};
    bool resolved{};
};

struct StackFrameRow {
    std::uint64_t address{};
    std::size_t index{};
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

struct IoGroupRow {
    std::string label;
    std::size_t count{}, failed{}, known_status{}, known_bytes{}, durations{};
    std::uint64_t bytes{}, p50{}, p95{}, p99{}, maximum{}, evidence{};
};

using QueryItem =
    std::variant<Event, ProviderRow, HotspotRow, CallTreeRow, StackFrameRow,
                 EntityRow, ModuleRow, FunctionRow, ScheduledInterval,
                 ReadyInterval, DiskOperation, FileOperation, TimelineRow,
                 ReadyFinding, std::size_t, UsbOperation, IoGroupRow>;

struct QueryResult {
    std::vector<QueryItem> items;
    std::size_t matched_items{};
    std::size_t matched_events{};
    std::size_t matched_samples{};
    std::size_t selected_operations{};
    std::size_t samples_with_stacks{};
    std::size_t fragment_samples{};
    std::size_t depth_limited_samples{};
    std::size_t samples_with_symbols{};
    std::size_t undecidable_events{};
    std::size_t unresolved_context_events{};
    std::size_t offset{};
    std::string cursor_prefix;
    std::optional<ReadySummary> ready_summary{};
    DiskSummary disk_summary{};
    FileSummary file_summary{};
    UsbSummary usb_summary{};
    std::optional<TimelineSelection> timeline{};
    std::optional<FindingsSummary> findings{};
};

class EventPageCache {
  private:
    friend struct QueryExecution;

    const CaptureSnapshot *capture_{};
    std::string revision_;
    EventFilter filter_;
    std::vector<std::uint64_t> matches_;
    std::vector<std::size_t> block_ranks_;
    QueryResult summary_;
};

struct MarkdownPage {
    std::string text;
    std::size_t returned{};
    std::string next_cursor;
};

struct QueryFollowup {
    std::uint64_t start_event{}, end_event{};
    std::uint32_t thread{};
    std::uint64_t from_ns{}, to_ns{};
};

[[nodiscard]] QueryFollowup query_followup(const QueryResult &result);

[[nodiscard]] Result<View> parse_view(std::string_view value);
[[nodiscard]] Result<QuerySort> parse_query_sort(std::string_view value);
[[nodiscard]] Result<IoGroup> parse_io_group(std::string_view value);
[[nodiscard]] std::string_view query_sort_name(QuerySort sort);
[[nodiscard]] std::string_view io_group_name(IoGroup group);
[[nodiscard]] std::string describe_query_view(const CaptureSnapshot &capture,
                                              View view);
[[nodiscard]] Result<FindingRule> parse_finding_rule(std::string_view value);
[[nodiscard]] Result<TimelineMetric>
parse_timeline_metric(std::string_view value);
[[nodiscard]] std::string_view view_name(View view);
[[nodiscard]] std::string describe_event_filters(const EventFilter &filter);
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
[[nodiscard]] Result<MarkdownPage>
query_markdown(const CaptureSnapshot &capture, const QuerySpec &spec,
               std::string_view artifact = {}, std::stop_token stop = {});

} // namespace etl2md
