#include "grouping.hpp"
#include "projection.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <set>

namespace etl2md {
namespace {

using enum GroupDimension;
constexpr std::array names{"process", "thread",      "module",  "symbol",
                           "stack",   "cpu",         "event",   "metric",
                           "device",  "pipe",        "path",    "operation",
                           "status",  "time_bucket", "property", "fd", "tid",
                           "from_cpu", "to_cpu", "source_line"};
constexpr std::size_t max_groups = 65'536;
constexpr std::size_t max_distinct_group_values = 262'144;
constexpr std::array distinct_fields{process, thread, tid, cpu, event, property};
constexpr std::uint32_t percent_scale = 10'000;
constexpr std::array sort_names{"count", "bytes", "period", "time", "min", "max",
                                "sum", "mean", "variance", "stddev", "p1", "p25", "p50", "p75", "p90",
                                "p95", "p99", "p999", "rate", "failures", "above_threshold", "active_percent",
                                "at_or_above_threshold", "busy_percent", "distinct_count"};

std::vector<GroupDimension> dimensions(const CaptureSnapshot &capture,
                                       View view) {
    const bool perf = capture.metadata().source == CaptureSource::perf;
    switch (view) {
    case View::events:
    case View::cpu_hotspots: {
        std::vector<GroupDimension> fields{
            process, thread, module, stack, cpu, event, time_bucket, property};
        if (perf) {
            fields.push_back(metric);
        }
        if (capture.symbols()) {
            fields.push_back(symbol);
            if (view == View::cpu_hotspots) {
                fields.push_back(source_line);
            }
        }
        return fields;
    }
    case View::usb_io:
        return {device, pipe, cpu, operation, status, time_bucket};
    case View::scheduler_wakeups:
        return {process, thread, tid, cpu, to_cpu, time_bucket};
    case View::scheduler_migrations:
        return {process, thread, tid, cpu, from_cpu, to_cpu, time_bucket};
    case View::file_io: {
        std::vector<GroupDimension> fields{process,   thread, cpu,
                                           operation, status, time_bucket};
        if (perf) {
            fields.push_back(fd);
        } else {
            fields.push_back(path);
        }
        return fields;
    }
    case View::disk_io:
        return perf ? std::vector<GroupDimension>{device, cpu, operation,
                                                  status, time_bucket}
                    : std::vector<GroupDimension>{device,  cpu,    operation,
                                                  process, thread, time_bucket};
    default:
        return {};
    }
}

GroupValue id(std::uint32_t value) {
    return value == 0 ? GroupValue{} : GroupValue(std::uint64_t{value});
}

GroupValue cpu_id(std::uint16_t value) {
    return value == UINT16_MAX ? GroupValue{}
                               : GroupValue(std::uint64_t{value});
}

GroupValue bucket(const QuerySpec &spec, EventTime time) {
    if (time.ns == unknown_time || !spec.bucket_ns || *spec.bucket_ns == 0) {
        return {};
    }
    return time.ns - time.ns % *spec.bucket_ns;
}

GroupValue status_value(IoStatus value) {
    if (value == IoStatus::unknown) {
        return {};
    }
    return value == IoStatus::failed ? std::string_view("failed")
                                        : std::string_view("success");
}

template <typename Project>
GroupKey project_key(const QuerySpec &spec, Project project) {
    GroupKey key{};
    for (std::size_t i = 0; i < spec.group_by.size(); ++i) {
        key[i] = project(spec.group_by[i]);
    }
    return key;
}

GroupValue property_key(const CaptureSnapshot &capture, const Event &event,
                        std::string_view field) {
    const PropertyValue *found = nullptr;
    for (const auto &item : capture.properties(event)) {
        if (capture.property_name(item) == field) {
            if (found) {
                return {};
            }
            found = &item.value;
        }
    }
    if (!found) {
        return {};
    }
    return std::visit(
        [](const auto &value) -> GroupValue {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, std::string>) {
                return std::string_view(value);
            } else if constexpr (std::is_same_v<T, double>) {
                return std::isfinite(value) ? GroupValue(value) : GroupValue{};
            } else {
                return value;
            }
        },
        *found);
}

std::string key_label(const CaptureSnapshot &capture, View view,
                      const GroupField &field, const GroupValue &value) {
    return std::visit(
        [&](const auto &item) -> std::string {
            using T = std::decay_t<decltype(item)>;
            if constexpr (std::is_same_v<T, std::monostate>) {
                return "N/A";
            } else if constexpr (std::is_same_v<T, bool>) {
                return item ? "true" : "false";
            } else if constexpr (std::is_same_v<T, std::string_view>) {
                return field.dimension == property
                           ? '"' + std::string(item) + '"'
                           : std::string(item);
            } else if constexpr (std::is_same_v<T, double>) {
                std::array<char, 64> buffer{};
                const auto text = std::to_chars(
                    buffer.data(), buffer.data() + buffer.size(), item);
                return "f64:" + std::string(buffer.data(), text.ptr);
            } else if constexpr (std::is_same_v<T, EtwEventGroup>) {
                return provider_text(item.provider) +
                       " id=" + std::to_string(item.event) +
                       " v=" + std::to_string(item.version) +
                       " opcode=" + std::to_string(item.opcode) +
                       " level=" + std::to_string(item.level);
            } else if constexpr (std::is_same_v<T, PerfEventGroup>) {
                auto label = "record " + std::to_string(item.record);
                if (const auto *attribute = capture.perf_metric(item.metric)) {
                    label += " / " + std::to_string(item.metric) + ' ' +
                             attribute->name;
                }
                return label;
            } else if constexpr (std::is_same_v<T, FunctionGroup>) {
                return "M" + std::to_string(item.module) + "+" +
                       std::to_string(item.rva) + ' ' + std::string(item.name);
            } else if constexpr (std::is_same_v<T, SourceLine>) {
                return "M" + std::to_string(item.module) + ' ' + std::string(item.file) + ':' +
                       std::to_string(item.line);
            } else if constexpr (std::is_same_v<T, UsbHandleGroup>) {
                auto label =
                    std::string(item.provider == UsbProvider::ucx ? "UCX"
                                                                  : "USBPORT") +
                    " device " + std::to_string(item.device);
                if (field.dimension == pipe) {
                    label += item.pipe != 0
                                 ? " pipe " + std::to_string(item.pipe)
                                 : " pipe N/A";
                }
                return label;
            } else {
                switch (field.dimension) {
                case process:
                    return "P" + std::to_string(item);
                case thread:
                    return "T" + std::to_string(item);
                case module:
                    return "M" + std::to_string(item);
                case stack:
                    return "S" + std::to_string(item);
                case time_bucket:
                    return std::to_string(item) + " ns";
                case metric: {
                    const auto *attribute =
                        capture.perf_metric(static_cast<std::uint32_t>(item));
                    return attribute
                               ? std::to_string(item) + ' ' + attribute->name
                               : "N/A";
                }
                case device:
                    if (view == View::disk_io &&
                        capture.metadata().source == CaptureSource::perf) {
                        const auto dev = static_cast<std::uint64_t>(item);
                        return std::to_string(dev >> 20) + ':' +
                               std::to_string(dev & ((1U << 20) - 1));
                    }
                    return std::to_string(item);
                case property:
                    return std::string(std::is_same_v<T, std::int64_t>
                                           ? "i64:"
                                           : "u64:") +
                           std::to_string(item);
                default:
                    return std::to_string(item);
                }
            }
        },
        value);
}

GroupSortKey legacy_sort_key(QuerySort sort) {
    using enum GroupSortField;
    switch (sort) {
    case QuerySort::native:
    case QuerySort::count_desc: return {count, SortOrder::desc};
    case QuerySort::count_asc: return {count, SortOrder::asc};
    case QuerySort::bytes_desc: return {bytes, SortOrder::desc};
    case QuerySort::period_desc: return {period, SortOrder::desc};
    case QuerySort::time_asc: return {time, SortOrder::asc};
    case QuerySort::time_desc: return {time, SortOrder::desc};
    case QuerySort::duration_desc: return {max, SortOrder::desc};
    case QuerySort::p99_asc: return {p99, SortOrder::asc};
    case QuerySort::p99_desc: return {p99, SortOrder::desc};
    case QuerySort::inclusive_desc:
    case QuerySort::self_desc:
    case QuerySort::self_period_desc: break;
    }
    return {};
}

std::vector<GroupSortKey> sort_keys(const QuerySpec &spec) {
    return spec.sort_keys.empty() ? std::vector{legacy_sort_key(group_sort(spec))}
                                  : spec.sort_keys;
}

using SortValue = std::variant<std::uint64_t, double>;

std::optional<SortValue> measure(const GroupRow &row, GroupSortField field) {
    using enum GroupSortField;
    switch (field) {
    case count: return static_cast<std::uint64_t>(row.count);
    case distinct_count: return static_cast<std::uint64_t>(row.distinct_count);
    case bytes: return row.known_bytes ? std::optional<SortValue>(row.bytes) : std::nullopt;
    case period: return row.known_periods ? std::optional<SortValue>(row.period) : std::nullopt;
    case max: return row.durations ? std::optional<SortValue>(row.maximum) : std::nullopt;
    case p50: return row.durations ? std::optional<SortValue>(row.p50) : std::nullopt;
    case p95: return row.durations ? std::optional<SortValue>(row.p95) : std::nullopt;
    case p99: return row.durations ? std::optional<SortValue>(row.p99) : std::nullopt;
    default: break;
    }
    if (const auto &stats = row.duration_stats) {
        switch (field) {
        case min: return stats->minimum;
        case sum: return stats->sum ? std::optional<SortValue>(*stats->sum) : std::nullopt;
        case mean: return stats->mean;
        case variance:
        case stddev: return stats->variance; // The square root preserves order.
        case p1: return stats->p1;
        case p25: return stats->p25;
        case p75: return stats->p75;
        case p90: return stats->p90;
        case p999: return stats->p999;
        default: break;
        }
    }
    return std::nullopt;
}

std::uint64_t rank_evidence(const GroupRow &row, GroupSortField field) {
    using enum GroupSortField;
    switch (field) {
    case min: return row.duration_stats ? row.duration_stats->min_evidence : 0;
    case max: return row.evidence;
    case p1: return row.duration_stats ? row.duration_stats->p1_evidence : 0;
    case p25: return row.duration_stats ? row.duration_stats->p25_evidence : 0;
    case p50: return row.p50_evidence;
    case p75: return row.duration_stats ? row.duration_stats->p75_evidence : 0;
    case p90: return row.duration_stats ? row.duration_stats->p90_evidence : 0;
    case p95: return row.p95_evidence;
    case p99: return row.p99_evidence;
    case p999: return row.duration_stats ? row.duration_stats->p999_evidence : 0;
    case distinct_count: return row.distinct_evidence ? row.distinct_evidence : row.representative;
    default: return row.representative;
    }
}

std::size_t group_known(const GroupRow &row, CoverageMeasure measure) {
    switch (measure) {
    case CoverageMeasure::records:
        return row.count;
    case CoverageMeasure::bytes:
        return row.known_bytes;
    case CoverageMeasure::period:
        return row.known_periods;
    }
    return 0;
}

QuerySort coverage_sort(CoverageMeasure measure) {
    switch (measure) {
    case CoverageMeasure::records:
        return QuerySort::count_desc;
    case CoverageMeasure::bytes:
        return QuerySort::bytes_desc;
    case CoverageMeasure::period:
        return QuerySort::period_desc;
    }
    return QuerySort::native;
}

} // namespace

std::string_view coverage_measure_name(CoverageMeasure measure) {
    switch (measure) {
    case CoverageMeasure::records:
        return "records";
    case CoverageMeasure::bytes:
        return "bytes";
    case CoverageMeasure::period:
        return "period";
    }
    return {};
}

Result<CoverageMeasure> parse_coverage_measure(std::string_view value) {
    for (const auto measure : {CoverageMeasure::records, CoverageMeasure::bytes,
                               CoverageMeasure::period}) {
        if (value == coverage_measure_name(measure)) {
            return measure;
        }
    }
    return std::unexpected(
        "INVALID_ARGUMENT: coverage_by accepts records, bytes or period");
}

Result<std::uint32_t> parse_coverage_percent(std::string_view value) {
    if (value.ends_with('%')) {
        value.remove_suffix(1);
    }
    const auto dot = value.find('.');
    const auto whole = value.substr(0, dot);
    const auto decimals =
        dot == value.npos ? std::string_view{} : value.substr(dot + 1);
    constexpr auto error = "INVALID_ARGUMENT: expected a percentage from 0 to "
                           "100 with up to two decimal places";
    if (whole.empty() || whole.size() > 3 || decimals.size() > 2 ||
        (dot != value.npos && decimals.empty())) {
        return std::unexpected(error);
    }
    const auto parse = [](std::string_view digits, std::uint32_t &number) {
        const auto end = digits.data() + digits.size();
        const auto result = std::from_chars(digits.data(), end, number);
        return result.ec == std::errc{} && result.ptr == end;
    };
    std::uint32_t integer{}, fraction{};
    if (!parse(whole, integer) ||
        (!decimals.empty() && !parse(decimals, fraction))) {
        return std::unexpected(error);
    }
    const auto bps =
        100U * integer + (decimals.size() == 1 ? 10U : 1U) * fraction;
    return bps <= percent_scale ? Result<std::uint32_t>(bps)
                                : std::unexpected(error);
}

std::uint64_t coverage_threshold(std::uint64_t weight, std::uint32_t bps) {
    // Compute ceil(weight * bps / 10000) without overflowing uint64_t.
    return (weight / percent_scale) * bps +
           ((weight % percent_scale) * bps + percent_scale - 1U) /
               percent_scale;
}

std::uint32_t coverage_share(std::uint64_t weight, std::uint64_t total) {
    std::uint32_t first = 0, last = percent_scale;
    while (first < last) {
        const auto mid = first + (last - first + 1U) / 2U;
        if (weight >= coverage_threshold(total, mid)) {
            first = mid;
        } else {
            last = mid - 1U;
        }
    }
    return total == 0 ? 0 : first;
}

std::uint64_t group_weight(const GroupRow &row, CoverageMeasure measure) {
    switch (measure) {
    case CoverageMeasure::records:
        return row.count;
    case CoverageMeasure::bytes:
        return row.bytes;
    case CoverageMeasure::period:
        return row.period;
    }
    return 0;
}

QuerySort group_sort(const QuerySpec &spec) {
    return spec.coverage.target_bps && spec.sort == QuerySort::native
               ? coverage_sort(spec.coverage.measure())
               : spec.sort;
}

std::string_view group_sort_field_name(GroupSortField field) {
    const auto index = static_cast<std::size_t>(field);
    return index < sort_names.size() ? sort_names[index] : std::string_view{};
}

std::vector<std::string_view> group_sort_field_names() {
    std::vector<std::string_view> all(sort_names.begin(), sort_names.end());
    all.push_back("duration");
    return all;
}

std::vector<std::string_view>
query_group_sort_fields(const CaptureSnapshot &capture, View view) {
    if (dimensions(capture, view).empty()) {
        return {};
    }
    const bool perf = capture.metadata().source == CaptureSource::perf;
    std::vector<std::string_view> available{"count", "time"};
    if (view == View::events) {
        available.push_back("distinct_count");
    } else if (view == View::usb_io || view == View::file_io || view == View::disk_io) {
        available.push_back("bytes");
        if (view != View::disk_io || !perf) {
            available.insert(available.end(), sort_names.begin() + 4,
                             sort_names.begin() + static_cast<std::size_t>(GroupSortField::rate));
        }
    } else if (view == View::cpu_hotspots && perf) {
        available.push_back("period");
    }
    return available;
}

Result<GroupSortKey> parse_group_sort_key(std::string_view field,
                                         std::string_view order) {
    const auto found = std::ranges::find(sort_names, field == "duration" ? "max" : field);
    if (found == sort_names.end() || (order != "asc" && order != "desc")) {
        return std::unexpected("INVALID_ARGUMENT: expected a supported sort field and asc or desc");
    }
    return GroupSortKey{static_cast<GroupSortField>(found - sort_names.begin()),
                        order == "asc" ? SortOrder::asc : SortOrder::desc};
}

Result<std::vector<GroupSortKey>> parse_group_sort(std::string_view text) {
    std::vector<GroupSortKey> keys;
    for (;;) {
        if (keys.size() == max_sort_keys) {
            return std::unexpected("INVALID_ARGUMENT: at most four sort keys");
        }
        const auto comma = text.find(',');
        const auto part = text.substr(0, comma);
        const auto colon = part.find(':');
        if (colon == std::string_view::npos) {
            return std::unexpected("INVALID_ARGUMENT: expected field:asc or field:desc");
        }
        const auto key = parse_group_sort_key(part.substr(0, colon), part.substr(colon + 1));
        if (!key) {
            return std::unexpected(key.error());
        }
        keys.push_back(*key);
        if (comma == std::string_view::npos) {
            return keys;
        }
        text.remove_prefix(comma + 1);
    }
}

bool group_sorts_by_period(const QuerySpec &spec) {
    return group_sort(spec) == QuerySort::period_desc ||
           std::ranges::find(spec.sort_keys, GroupSortField::period, &GroupSortKey::field)
               != spec.sort_keys.end();
}

bool group_needs_duration_stats(const QuerySpec &spec) {
    const bool projected_stats = std::ranges::any_of(spec.metrics, [](auto measure) {
        using enum QueryMeasure;
        return measure == min || measure == sum || measure == mean || measure == variance ||
               measure == stddev || measure == p1 || measure == p25 ||
               measure == p75 || measure == p90 || measure == p999;
    });
    return spec.duration_stats || projected_stats || std::ranges::any_of(spec.sort_keys, [](const auto &key) {
        using enum GroupSortField;
        return key.field == min || key.field == sum || key.field == mean ||
               key.field == variance || key.field == stddev || key.field == p1 ||
               key.field == p25 || key.field == p75 || key.field == p90 || key.field == p999;
    });
}

std::string group_field_name(const GroupField &group) {
    const auto index = static_cast<std::size_t>(group.dimension);
    if (index >= names.size()) {
        return {};
    }
    return group.dimension == property ? "property:" + group.property
                                       : std::string(names[index]);
}

Result<GroupField> parse_group_field(std::string_view value) {
    if (value.starts_with("property:")) {
        value.remove_prefix(std::string_view("property:").size());
        if (!value.empty() && value.size() <= 512 &&
            value.find('\0') == std::string_view::npos) {
            return GroupField{property, std::string(value)};
        }
        return std::unexpected(
            "INVALID_ARGUMENT: property group needs a field name");
    }
    const auto found = std::ranges::find(names, value);
    if (found != names.end() && value != "property") {
        return GroupField{static_cast<GroupDimension>(found - names.begin()),
                          {}};
    }
    return std::unexpected(
        "INVALID_ARGUMENT: unknown group dimension; see describe");
}

Result<std::vector<GroupField>> parse_group_by(std::string_view value) {
    std::vector<GroupField> fields;
    if (value == "none") {
        return fields;
    }
    for (;;) {
        if (fields.size() == max_group_fields) {
            return std::unexpected(
                "INVALID_ARGUMENT: at most four group dimensions");
        }
        const auto comma = value.find(',');
        auto field = parse_group_field(value.substr(0, comma));
        if (!field) {
            return std::unexpected(std::move(field.error()));
        }
        fields.push_back(std::move(*field));
        if (comma == std::string_view::npos) {
            return fields;
        }
        value.remove_prefix(comma + 1);
    }
}

std::vector<std::string_view>
query_group_dimensions(const CaptureSnapshot &capture, View view) {
    std::vector<std::string_view> result;
    for (const auto dimension : dimensions(capture, view)) {
        result.push_back(dimension == property
                             ? "property:<name>"
                             : names[static_cast<std::size_t>(dimension)]);
    }
    return result;
}

std::vector<std::string_view> event_distinct_fields() {
    std::vector<std::string_view> fields;
    for (const auto dimension : distinct_fields) {
        fields.push_back(dimension == property ? "property:<name>" : names[static_cast<std::size_t>(dimension)]);
    }
    return fields;
}

View timeline_source_view(TimelineMetric metric) {
    switch (metric) {
    case TimelineMetric::events:
    case TimelineMetric::futex_wait_ns:
    case TimelineMetric::dxgi_present_interval_ns:
    case TimelineMetric::dxgkrnl_render_dma_ns:
    case TimelineMetric::dxgkrnl_render_active_ns:
    case TimelineMetric::perf_stat_delta:
    case TimelineMetric::rss_file_bytes:
    case TimelineMetric::rss_anon_bytes:
    case TimelineMetric::rss_shared_bytes:
    case TimelineMetric::windows_working_set_pages:
    case TimelineMetric::windows_private_working_set_pages:
    case TimelineMetric::windows_commit_pages: return View::events;
    case TimelineMetric::cpu_samples: return View::cpu_hotspots;
    case TimelineMetric::scheduled_ns:
    case TimelineMetric::scheduler_busy_ns: return View::scheduler_running;
    case TimelineMetric::ready_ns: return View::scheduler_ready;
    case TimelineMetric::blocked_ns: return View::scheduler_blocked;
    case TimelineMetric::offcpu_ns: return View::scheduler_ready;
    case TimelineMetric::usb_transfer_ns:
    case TimelineMetric::usb_completion_interval_ns:
    case TimelineMetric::usb_completion_overlap_ns: return View::usb_io;
    case TimelineMetric::file_read_bytes:
    case TimelineMetric::file_write_bytes:
    case TimelineMetric::file_read_ns:
    case TimelineMetric::file_write_ns:
    case TimelineMetric::file_sync_ns: return View::file_io;
    case TimelineMetric::disk_read_bytes:
    case TimelineMetric::disk_write_bytes:
    case TimelineMetric::disk_read_ns:
    case TimelineMetric::disk_write_ns:
    case TimelineMetric::disk_flush_ns: return View::disk_io;
    }
    return View::timeline;
}

static std::vector<GroupDimension>
timeline_dimensions(const CaptureSnapshot &capture, TimelineMetric metric) {
    if (!timeline_process_memory_field(metric).empty()) {
        return {};
    }
    if (metric == TimelineMetric::dxgi_present_interval_ns ||
        timeline_is_gpu_render(metric)) {
        return {process, property};
    }
    if (timeline_rss_member(metric)) {
        return {process, thread, cpu, property};
    }
    if (metric == TimelineMetric::futex_wait_ns) {
        return {process, thread, cpu, property};
    }
    if (metric == TimelineMetric::scheduler_busy_ns) {
        return {process, thread, tid, cpu};
    }
    const auto view = timeline_source_view(metric);
    if (view == View::scheduler_ready || view == View::scheduler_running || view == View::scheduler_blocked) {
        return {process, thread, cpu};
    }
    auto fields = dimensions(capture, view);
    std::erase(fields, time_bucket);
    std::erase(fields, source_line);
    return fields;
}

std::vector<std::string_view>
timeline_group_fields(const CaptureSnapshot &capture, TimelineMetric metric) {
    if (metric == TimelineMetric::dxgi_present_interval_ns) {
        return {"process", "property:pIDXGISwapChain"};
    }
    if (timeline_is_gpu_render(metric)) {
        return {"process", "property:hContext"};
    }
    if (metric == TimelineMetric::futex_wait_ns) {
        return {"process", "thread", "cpu", "property:uaddr"};
    }
    std::vector<std::string_view> result;
    for (const auto dimension : timeline_dimensions(capture, metric)) {
        result.push_back(dimension == property
                             ? "property:<name>"
                             : names[static_cast<std::size_t>(dimension)]);
    }
    return result;
}

Result<void> validate_groups(const CaptureSnapshot &capture,
                             const QuerySpec &spec) {
    if (const auto &field = spec.distinct_by) {
        if (spec.view != View::events || spec.group_by.empty() ||
            std::ranges::find(distinct_fields, field->dimension) == distinct_fields.end()) {
            return std::unexpected("INVALID_ARGUMENT: distinct_by requires grouped events and a supported dimension");
        }
        if (field->dimension == property ? field->property.empty() || field->property.size() > 512 ||
                                               field->property.find('\0') != std::string::npos
                                         : !field->property.empty()) {
            return std::unexpected("INVALID_ARGUMENT: invalid distinct_by property");
        }
    }
    if (spec.group_by.empty()) {
        if (!spec.sort_keys.empty() && spec.view != View::timeline) {
            return std::unexpected("INVALID_ARGUMENT: sort keys require group_by");
        }
        if (spec.coverage.enabled()) {
            return std::unexpected(
                "INVALID_ARGUMENT: coverage options require group_by");
        }
        return {};
    }
    const auto &coverage = spec.coverage;
    if (spec.view == View::timeline && coverage.enabled()) {
        return std::unexpected("INVALID_ARGUMENT: timeline does not support coverage options");
    }
    if (coverage_measure_name(coverage.measure()).empty() ||
        coverage.min_percent_bps.value_or(0) > percent_scale ||
        coverage.target_bps == 0 ||
        coverage.target_bps.value_or(0) > percent_scale) {
        return std::unexpected(
            "INVALID_ARGUMENT: min_percent must be 0..100 and target_coverage "
            "must be greater than zero and at most 100");
    }
    if (coverage.measure() == CoverageMeasure::bytes &&
        spec.view != View::usb_io && spec.view != View::file_io &&
        spec.view != View::disk_io) {
        return std::unexpected(
            "INVALID_ARGUMENT: bytes coverage requires an I/O view");
    }
    if (coverage.measure() == CoverageMeasure::period &&
        (spec.view != View::cpu_hotspots ||
         capture.metadata().source != CaptureSource::perf)) {
        return std::unexpected(
            "INVALID_ARGUMENT: period coverage requires perf cpu.hotspots");
    }
    if (coverage.target_bps &&
        sort_keys(spec).front() != legacy_sort_key(coverage_sort(coverage.measure()))) {
        return std::unexpected("INVALID_ARGUMENT: target_coverage requires "
                               "descending order by its coverage measure");
    }
    if (spec.group_by.size() > max_group_fields) {
        return std::unexpected(
            "INVALID_ARGUMENT: at most four group dimensions");
    }
    if (spec.view != View::timeline && !spec.sort_keys.empty()) {
        if (spec.sort != QuerySort::native || spec.sort_keys.size() > max_sort_keys) {
            return std::unexpected("INVALID_ARGUMENT: use either a legacy sort or one to four sort keys");
        }
        const auto available = query_group_sort_fields(capture, spec.view);
        std::set<GroupSortField> seen_fields;
        for (const auto &key : spec.sort_keys) {
            if (!seen_fields.insert(key.field).second) {
                return std::unexpected("INVALID_ARGUMENT: duplicate sort field");
            }
            if ((key.order != SortOrder::asc && key.order != SortOrder::desc) ||
                std::ranges::find(available, group_sort_field_name(key.field)) == available.end()) {
                return std::unexpected("INVALID_ARGUMENT: sort field unavailable in this view; see describe");
            }
            if (key.field == GroupSortField::distinct_count && !spec.distinct_by) {
                return std::unexpected("INVALID_ARGUMENT: distinct_count sort requires distinct_by");
            }
            if (key.field == GroupSortField::time &&
                std::ranges::find(spec.group_by, time_bucket, &GroupField::dimension) == spec.group_by.end()) {
                return std::unexpected("INVALID_ARGUMENT: time sort requires time_bucket grouping");
            }
        }
    }
    const auto supported = spec.view == View::timeline
        ? timeline_dimensions(capture, spec.metric.value_or(TimelineMetric::events))
        : dimensions(capture, spec.view);
    std::set<std::pair<GroupDimension, std::string_view>> seen;
    for (const auto &group : spec.group_by) {
        if (spec.metric == TimelineMetric::dxgi_present_interval_ns && group.dimension == property &&
            group.property != "pIDXGISwapChain") {
            return std::unexpected("INVALID_ARGUMENT: DXGI cadence groups by property:pIDXGISwapChain");
        }
        if (spec.metric == TimelineMetric::futex_wait_ns && group.dimension == property && group.property != "uaddr") {
            return std::unexpected("INVALID_ARGUMENT: futex waits group by property:uaddr");
        }
        if (spec.metric && timeline_is_gpu_render(*spec.metric) && group.dimension == property &&
            group.property != "hContext") {
            return std::unexpected("INVALID_ARGUMENT: GPU render DMA groups by property:hContext");
        }
        if (std::ranges::find(supported, group.dimension) == supported.end()) {
            return std::unexpected("INVALID_ARGUMENT: group dimension "
                                   "unavailable in this view; see describe");
        }
        if (!seen.emplace(group.dimension, group.property).second) {
            return std::unexpected(
                "INVALID_ARGUMENT: duplicate group dimension");
        }
        if (group.dimension == property &&
            (group.property.empty() || group.property.size() > 512 ||
             group.property.find('\0') != std::string::npos)) {
            return std::unexpected("INVALID_ARGUMENT: invalid property group");
        }
        if (group.dimension != property && !group.property.empty()) {
            return std::unexpected(
                "INVALID_ARGUMENT: unexpected field name for group dimension");
        }
        if (group.dimension == time_bucket &&
            (!spec.bucket_ns || *spec.bucket_ns == 0)) {
            return std::unexpected("INVALID_ARGUMENT: time_bucket requires a "
                                   "positive bucket width");
        }
    }
    return {};
}

GroupKey group_key(const CaptureSnapshot &capture, const QuerySpec &spec,
                   const Event &row, LifetimeIndex::LookupCache *cache, bool *has_source_line,
                   GroupValue *distinct) {
    std::optional<EventContext> context;
    const auto resolve = [&](const GroupField &field) -> GroupValue {
        switch (field.dimension) {
        case process:
        case thread:
            if (!context) {
                context = capture.context(row, cache);
            }
            return id(field.dimension == process ? context->process
                                                 : context->thread);
        case module:
            return row.profile_state == ProfileState::decoded
                       ? id(capture.module_for(row,
                                               row.sample.instruction_pointer))
                       : GroupValue{};
        case symbol:
        case source_line: {
            if (row.profile_state != ProfileState::decoded) {
                return {};
            }
            const auto address =
                capture.symbol_address(row, row.sample.instruction_pointer);
            const auto *resolved = capture.symbols()->at(address);
            if (field.dimension == source_line) {
                if (resolved && !resolved->file.empty() && resolved->line != 0) {
                    return SourceLine{address.module, resolved->line, resolved->file};
                }
                return {};
            }
            if (resolved && !resolved->name.empty()) {
                if (has_source_line) {
                    *has_source_line = !resolved->file.empty() && resolved->line != 0;
                }
                return FunctionGroup{address.module, resolved->function_rva,
                                     resolved->name};
            }
            return {};
        }
        case stack: {
            const auto *link = capture.stacks().for_sample(row.sequence);
            return link ? id(link->stack) : GroupValue{};
        }
        case cpu:
            return cpu_id(row.cpu);
        case tid:
            return row.header_tid == unknown_os_id ? GroupValue{} : GroupValue{std::uint64_t{row.header_tid}};
        case event:
            if (capture.metadata().source == CaptureSource::perf) {
                return PerfEventGroup{row.source_event, row.event_id};
            }
            return EtwEventGroup{row.provider, row.event_id, row.version,
                                 row.opcode, row.level};
        case metric:
            return id(row.source_event);
        case time_bucket:
            return bucket(spec, {row.time_ns, row.sequence});
        case property:
            return property_key(capture, row, field.property);
        default:
            return {};
        }
    };
    if (distinct && spec.distinct_by) {
        *distinct = resolve(*spec.distinct_by);
    }
    return project_key(spec, resolve);
}

GroupKey group_key(const QuerySpec &spec, const UsbOperation &row,
                   IoStatus value) {
    return project_key(spec, [&](const GroupField &field) -> GroupValue {
        switch (field.dimension) {
        case device:
            return UsbHandleGroup{row.provider, row.device, 0};
        case pipe:
            return UsbHandleGroup{row.provider, row.device, row.pipe};
        case cpu:
            return cpu_id(row.cpu);
        case operation:
            return usb_transfer_name(row.kind);
        case status:
            return status_value(value);
        case time_bucket:
            return bucket(spec, row.completed);
        default:
            return {};
        }
    });
}

GroupKey group_key(const FileIndex &files, const QuerySpec &spec,
                   const FileOperation &row, IoStatus value) {
    return project_key(spec, [&](const GroupField &field) -> GroupValue {
        switch (field.dimension) {
        case path: {
            const auto name = files.path(row.path);
            return name.empty() ? GroupValue{} : GroupValue{name};
        }
        case fd:
            return row.descriptor ? GroupValue(std::uint64_t(*row.descriptor))
                                  : GroupValue{};
        case process:
            return id(row.context.process);
        case thread:
            return id(row.context.thread);
        case cpu:
            return cpu_id(row.cpu);
        case operation:
            return file_operation_name(row.kind);
        case status:
            return status_value(value);
        case time_bucket:
            return bucket(spec, row.started);
        default:
            return {};
        }
    });
}

GroupKey group_key(const QuerySpec &spec, const DiskOperation &row,
                   IoStatus value) {
    return project_key(spec, [&](const GroupField &field) -> GroupValue {
        switch (field.dimension) {
        case device:
            return std::uint64_t{row.disk};
        case process:
            return id(row.context.process);
        case thread:
            return id(row.context.thread);
        case cpu:
            return cpu_id(row.cpu);
        case operation:
            return disk_operation_name(row.kind);
        case status:
            return status_value(value);
        case time_bucket:
            return bucket(spec, row.completed);
        default:
            return {};
        }
    });
}

GroupKey group_key(const QuerySpec &spec, const ScheduledInterval &row) {
    return project_key(spec, [&](const GroupField &field) -> GroupValue {
        switch (field.dimension) {
        case process: return id(row.context.process);
        case thread: return id(row.context.thread);
        case tid: return row.tid == unknown_os_id ? GroupValue{} : GroupValue{std::uint64_t{row.tid}};
        case cpu: return cpu_id(row.cpu);
        default: return {};
        }
    });
}

GroupKey group_key(const QuerySpec &spec, const SchedulerNoticeRow &row) {
    return project_key(spec, [&](const GroupField &field) -> GroupValue {
        switch (field.dimension) {
        case process: return id(row.context.process);
        case thread: return id(row.context.thread);
        case tid: return row.tid != unknown_os_id ? GroupValue{std::uint64_t{row.tid}} : GroupValue{};
        case cpu: return cpu_id(row.cpu);
        case from_cpu: return row.from_cpu ? cpu_id(*row.from_cpu) : GroupValue{};
        case to_cpu: return row.to_cpu ? cpu_id(*row.to_cpu) : GroupValue{};
        case time_bucket: return bucket(spec, row.time);
        default: return {};
        }
    });
}

std::string group_label(const CaptureSnapshot &capture, View view,
                        std::span<const GroupField> fields, const GroupKey &key) {
    std::string label;
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto &field = fields[i];
        if (fields.size() > 1) {
            if (i != 0) {
                label += ", ";
            }
            label += group_field_name(field) + '=';
        }
        label += key_label(capture, view, field, key[i]);
    }
    return label;
}

Result<void> Groups::add(const GroupKey &key,
                         const GroupObservations &observed,
                         const GroupValue *distinct) {
    auto [entry, inserted] = groups_.try_emplace(key);
    if (inserted && groups_.size() > max_groups) {
        return std::unexpected(
            "BUDGET_EXCEEDED: more than 65536 groups; narrow the selection");
    }
    auto &group = entry->second;
    auto &row = group.row;
    if (inserted) {
        group.ordinal = groups_.size() - 1;
    }
    if (distinct && !std::holds_alternative<std::monostate>(*distinct)) {
        ++row.distinct_known;
        if (!row.distinct_evidence) {
            row.distinct_evidence = observed.evidence;
        }
        row.distinct_count += distinct_.insert({group.ordinal, *distinct}).second;
        if (distinct_.size() > max_distinct_group_values) {
            return std::unexpected("BUDGET_EXCEEDED: more than 262144 distinct group values; narrow the selection");
        }
    }
    ++row.count;
    row.samples_with_source_lines += observed.has_source_line;
    if (!row.representative) {
        row.representative = observed.evidence;
    }
    row.known_status += observed.status != IoStatus::unknown;
    row.failed += observed.status == IoStatus::failed;
    if (observed.bytes.value_or(0) > UINT64_MAX - row.bytes ||
        observed.period.value_or(0) > UINT64_MAX - row.period) {
        return std::unexpected("BUDGET_EXCEEDED: group sum exceeds uint64");
    }
    row.known_bytes += observed.bytes.has_value();
    row.bytes += observed.bytes.value_or(0);
    row.known_periods += observed.period.has_value();
    row.period += observed.period.value_or(0);
    if (observed.elapsed) {
        if (group.durations.empty() || *observed.elapsed > row.maximum) {
            row.maximum = *observed.elapsed;
            row.evidence = observed.evidence;
        }
        group.durations.push_back({*observed.elapsed, observed.evidence});
    }
    return {};
}

static std::optional<SchedulerGroupScope> scheduler_group_scope(const QuerySpec &spec, const GroupKey &key) {
    SchedulerGroupScope scope;
    for (std::size_t i = 0; i < spec.group_by.size(); ++i) {
        const auto *value = std::get_if<std::uint64_t>(&key[i]);
        if (!value) {
            return std::nullopt;
        }
        switch (spec.group_by[i].dimension) {
        case process: scope.process = static_cast<std::uint32_t>(*value); break;
        case thread: scope.thread = static_cast<std::uint32_t>(*value); break;
        case tid: scope.tid = static_cast<std::uint32_t>(*value); break;
        case cpu: scope.cpu = static_cast<std::uint16_t>(*value); break;
        case from_cpu: scope.from_cpu = static_cast<std::uint16_t>(*value); break;
        case to_cpu: scope.to_cpu = static_cast<std::uint16_t>(*value); break;
        case time_bucket: scope.bucket_start = *value; break;
        default: return std::nullopt;
        }
    }
    return scope;
}

Result<void> Groups::page(const CaptureSnapshot &capture, const QuerySpec &spec,
                          QueryResult &result, std::stop_token stop) {
    using Entry = std::map<GroupKey, Group>::value_type;
    std::vector<const Entry *> rows;
    rows.reserve(groups_.size());
    auto &coverage = result.group_coverage;
    coverage.matched_groups = groups_.size();
    const auto metric = spec.coverage.measure();
    const auto keys = sort_keys(spec);
    const auto evidence_field = spec.sort == QuerySort::native && spec.sort_keys.empty() &&
                                !spec.coverage.target_bps
        ? projected_evidence_field(spec.metrics).value_or(keys.front().field)
        : keys.front().field;
    const bool extended_stats = group_needs_duration_stats(spec);
    const auto source_dimension = std::ranges::find(spec.group_by, source_line, &GroupField::dimension);
    const auto source_slot = static_cast<std::size_t>(source_dimension - spec.group_by.begin());
    const bool by_function = spec.view == View::cpu_hotspots && spec.group_by.size() == 1 &&
                             spec.group_by.front().dimension == symbol;
    for (auto &entry : groups_) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        auto &group = entry.second;
        group.row.durations = group.durations.size();
        if (by_function) {
            if (const auto *function = std::get_if<FunctionGroup>(&entry.first.front())) {
                group.row.function = SymbolAddress{function->module, function->rva};
            }
        }
        if (source_slot < spec.group_by.size()) {
            if (const auto *site = std::get_if<SourceLine>(&entry.first[source_slot])) {
                group.row.source_line = *site;
                result.samples_with_source_lines += group.row.count;
            }
        }
        result.grouped_records += group.row.count;
        coverage.known_values += group_known(group.row, metric);
        const auto weight = group_weight(group.row, metric);
        if (weight > UINT64_MAX - coverage.weight) {
            return std::unexpected(
                "VALUE_OVERFLOW: group coverage denominator exceeds uint64");
        }
        coverage.weight += weight;
        if (!group.durations.empty()) {
            auto select = duration_selector(group.durations);
            if (extended_stats) {
                DurationStats stats{};
                auto minimum = group.durations.front();
                DurationMoments moments(minimum.ns);
                for (const auto observation : group.durations) {
                    if (stop.stop_requested()) {
                        return std::unexpected("CANCELLED: query cancelled");
                    }
                    minimum = std::min(minimum, observation);
                    moments.add(observation.ns);
                }
                stats.sum = moments.sum();
                stats.mean = moments.mean();
                stats.variance = moments.variance();
                stats.minimum = minimum.ns;
                stats.min_evidence = minimum.index;
                const auto p999 = select(999);
                stats.p999 = p999.ns;
                stats.p999_evidence = p999.index;
                group.row.duration_stats = stats;
            }
            const auto p99 = select(990);
            group.row.p99 = p99.ns;
            group.row.p99_evidence = p99.index;
            const auto p95 = select(950);
            group.row.p95 = p95.ns;
            group.row.p95_evidence = p95.index;
            if (auto &stats = group.row.duration_stats) {
                const auto p90 = select(900);
                stats->p90 = p90.ns;
                stats->p90_evidence = p90.index;
                const auto p75 = select(750);
                stats->p75 = p75.ns;
                stats->p75_evidence = p75.index;
            }
            const auto p50 = select(500);
            group.row.p50 = p50.ns;
            group.row.p50_evidence = p50.index;
            if (auto &stats = group.row.duration_stats) {
                const auto p25 = select(250);
                stats->p25 = p25.ns;
                stats->p25_evidence = p25.index;
                const auto p1 = select(10);
                stats->p1 = p1.ns;
                stats->p1_evidence = p1.index;
            }
        }
        group.row.rank_evidence = rank_evidence(group.row, evidence_field);
        rows.push_back(&entry);
    }
    const auto weight = [&](const Entry *entry) {
        return group_weight(entry->second.row, metric);
    };
    if (spec.coverage.min_percent_bps.value_or(0) != 0) {
        const auto minimum =
            coverage_threshold(coverage.weight, *spec.coverage.min_percent_bps);
        std::erase_if(rows, [&](const Entry *entry) {
            return coverage.weight == 0 || weight(entry) < minimum;
        });
    }
    const auto time = static_cast<std::size_t>(
        std::ranges::find(spec.group_by, time_bucket, &GroupField::dimension) - spec.group_by.begin());
    const auto rank = [&](const Entry *entry, GroupSortField field) -> std::optional<SortValue> {
        if (field == GroupSortField::time) {
            const auto *value = std::get_if<std::uint64_t>(&entry->first[time]);
            return value ? std::optional<SortValue>(*value) : std::nullopt;
        }
        return measure(entry->second.row, field);
    };
    const auto before = [&](const Entry *lhs, const Entry *rhs) {
        for (const auto &key : keys) {
            const auto left = rank(lhs, key.field);
            const auto right = rank(rhs, key.field);
            if (left != right) {
                if (!left || !right) {
                    return left.has_value();
                }
                return key.order == SortOrder::asc ? *left < *right : *left > *right;
            }
        }
        return lhs->first < rhs->first;
    };
    const auto prefix = std::min(result.offset, rows.size());
    const auto needed = prefix + std::min(spec.limit, rows.size() - prefix);
    if (!spec.coverage.target_bps && needed < rows.size() / 4) {
        using Difference = decltype(rows)::difference_type;
        std::partial_sort(rows.begin(), rows.begin() + static_cast<Difference>(needed),
                          rows.end(), before);
    } else {
        std::sort(rows.begin(), rows.end(), before);
    }
    if (spec.coverage.target_bps) {
        const auto target =
            coverage_threshold(coverage.weight, *spec.coverage.target_bps);
        std::size_t eligible = 0;
        while (eligible < rows.size() && coverage.eligible_weight < target) {
            coverage.eligible_weight += weight(rows[eligible++]);
        }
        rows.resize(eligible);
    } else {
        for (const auto *entry : rows) {
            coverage.eligible_weight += weight(entry);
        }
    }
    result.matched_items = rows.size();
    const auto first = std::min(result.offset, rows.size());
    const auto last = first + std::min(spec.limit, rows.size() - first);
    if (first < last && (spec.view == View::scheduler_wakeups || spec.view == View::scheduler_migrations)) {
        result.scheduler_group_scope = scheduler_group_scope(spec, rows[first]->first);
    }
    for (std::size_t index = 0; index < first; ++index) {
        coverage.prefix_weight += weight(rows[index]);
    }
    for (auto index = first; index < last; ++index) {
        auto row = rows[index]->second.row;
        row.label = group_label(capture, spec.view, spec.group_by, rows[index]->first);
        result.items.emplace_back(std::move(row));
    }
    return {};
}

} // namespace etl2md
