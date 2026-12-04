#include "etl2md/query.hpp"

#include "../core/digest.hpp"
#include "../format/markdown_parts.hpp"
#include "calltree.hpp"
#include "capabilities.hpp"
#include "findings.hpp"
#include "grouping.hpp"
#include "io_metrics.hpp"
#include "offcpu.hpp"
#include "projection.hpp"
#include "ready_statistics.hpp"
#include "selection.hpp"
#include "timeline.hpp"

#include <algorithm>
#include <bit>
#include <map>
#include <tuple>

namespace etl2md {
namespace {

constexpr std::size_t max_group_count = 65536;

template <typename T>
void hash_filter(Digest &digest, const std::optional<T> &value) {
    digest.add(value.has_value());
    if (value) {
        digest.add(*value);
    }
}

std::string cursor_prefix(const CaptureSnapshot &capture,
                          const QuerySpec &spec) {
    const auto &filter = spec.filter;
    Digest digest;
    digest.add(capture.revision());
    digest.add(view_name(spec.view));
    if (spec.view == View::scheduler_blocked || spec.metric == TimelineMetric::blocked_ns) {
        digest.add("complete-blocked-pairs-v1");
    }
    digest.add(filter.provider ? provider_text(*filter.provider) : "");
    hash_filter(digest, filter.from_ns);
    hash_filter(digest, filter.to_ns);
    hash_filter(digest, filter.header_pid);
    hash_filter(digest, filter.header_tid);
    hash_filter(digest, filter.cpu);
    hash_filter(digest, filter.event_id);
    if (filter.perf_event) {
        digest.add("perf-event");
        digest.add(*filter.perf_event);
    }
    if (filter.fd) {
        digest.add("fd");
        digest.add(*filter.fd);
    }
    hash_filter(digest, filter.level);
    hash_filter(digest, filter.opcode);
    hash_filter(digest, filter.sequence);
    hash_filter(digest, filter.sample_tid);
    hash_filter(digest, filter.process);
    hash_filter(digest, filter.thread);
    hash_filter(digest, filter.pid);
    hash_filter(digest, filter.tid);
    hash_filter(digest, filter.stack);
    hash_filter(digest, filter.module);
    digest.add(filter.symbol.value_or(""));
    if (filter.function_rva) {
        digest.add("function-rva");
        digest.add(*filter.function_rva);
    }
    digest.add(spec.max_depth);
    if (spec.view == View::timeline) {
        hash_filter(digest, spec.bucket_ns);
        if (spec.bucket_alignment == TimelineAlignment::selection) {
            digest.add("selection-aligned-buckets");
        }
        digest.add(
            timeline_metric_name(spec.metric.value_or(TimelineMetric::events)));
        if (spec.threshold) {
            digest.add("timeline-threshold");
            digest.add(*spec.threshold);
        }
        if (!spec.histogram_bounds.empty()) {
            digest.add("timeline-histogram");
            digest.add(spec.histogram_bounds.size());
            for (const auto bound : spec.histogram_bounds) {
                digest.add(bound);
            }
        }
    }
    if (spec.view == View::findings) {
        hash_filter(digest, spec.bucket_ns);
        hash_filter(digest, spec.threshold);
        hash_filter(digest, spec.min_samples);
        digest.add(spec.rule ? finding_rule_name(*spec.rule) : "");
    }
    digest.add(filter.text.has_value());
    if (filter.text) {
        digest.add(*filter.text);
    }
    digest.add(filter.search_fields.size());
    for (const auto &field : filter.search_fields) {
        digest.add(field);
    }
    digest.add(filter.where.size());
    for (const auto &predicate : filter.where) {
        digest.add(predicate.field);
        digest.add(property_operator_name(predicate.op));
        if (predicate.value) {
            digest.add_property(*predicate.value);
        }
    }
    digest.add(spec.all_properties);
    digest.add(spec.fields.size());
    for (const auto &name : spec.fields) {
        digest.add(name);
    }
    if (!spec.metrics.empty()) {
        digest.add("projected-metrics");
        digest.add(spec.metrics.size());
        for (const auto measure : spec.metrics) {
            digest.add(query_measure_name(measure));
        }
    }
    if (spec.sort != QuerySort::native || !spec.group_by.empty() || !spec.sort_keys.empty() ||
        filter.usb_device || filter.usb_pipe || filter.usb_transfer ||
        filter.usb_failed || filter.file_operation || filter.path) {
        digest.add("io-options");
        digest.add(query_sort_name(spec.sort));
        digest.add(spec.group_by.size());
        for (const auto &field : spec.group_by) {
            digest.add(group_field_name(field));
            if (field.dimension == GroupDimension::path) {
                digest.add("file-path-text");
            }
        }
        if (!spec.group_by.empty()) {
            hash_filter(digest, spec.bucket_ns);
        }
        if (spec.distinct_by) {
            digest.add("distinct-by");
            digest.add(group_field_name(*spec.distinct_by));
        }
        if (spec.duration_stats) {
            digest.add("duration-stats");
        }
        if (!spec.sort_keys.empty()) {
            digest.add("sort-keys");
            digest.add(spec.sort_keys.size());
            for (const auto key : spec.sort_keys) {
                digest.add(group_sort_field_name(key.field));
                digest.add(key.order == SortOrder::asc);
            }
        }
        if (spec.coverage.enabled()) {
            digest.add("group-coverage");
            digest.add(coverage_measure_name(spec.coverage.measure()));
            hash_filter(digest, spec.coverage.min_percent_bps);
            hash_filter(digest, spec.coverage.target_bps);
        }
        hash_filter(digest, filter.usb_device);
        hash_filter(digest, filter.usb_pipe);
        digest.add(filter.usb_transfer ? usb_transfer_name(*filter.usb_transfer)
                                       : std::string_view{});
        hash_filter(digest, filter.usb_failed);
        digest.add(filter.file_operation ? file_operation_name(*filter.file_operation)
                                         : std::string_view{});
        digest.add(filter.path.value_or(""));
    }
    if (filter.usb_provider) {
        digest.add("usb-provider");
        digest.add(usb_provider_name(*filter.usb_provider));
    }
    if (spec.view == View::timeline) {
        if (const auto retained = scheduler_retained_through(capture, spec)) {
            digest.add("scheduler-retention");
            digest.add(*retained);
        }
    }
    if (filter.path_exact) {
        digest.add("file-path-exact");
        digest.add(*filter.path_exact);
    }
    if (filter.disk_device || filter.disk_operation) {
        digest.add("disk-filters");
        hash_filter(digest, filter.disk_device);
        digest.add(filter.disk_operation ? disk_operation_name(*filter.disk_operation) : std::string_view{});
    }
    if (filter.disk_status) {
        digest.add("disk-status");
        digest.add(io_status_name(*filter.disk_status));
    }
    if (filter.file_status) {
        digest.add("file-status");
        digest.add(io_status_name(*filter.file_status));
    }
    return "q1-" + digest.hex() + "-";
}

Result<std::size_t> page_offset(std::string_view cursor,
                                std::string_view prefix) {
    if (cursor.empty()) {
        return 0;
    }
    if (!cursor.starts_with(prefix)) {
        return std::unexpected("INVALID_CURSOR: query or capture changed");
    }
    cursor.remove_prefix(prefix.size());
    std::size_t offset = 0;
    const auto *first = cursor.data();
    const auto *end = first + cursor.size();
    const auto parsed = std::from_chars(first, end, offset);
    if (parsed.ec != std::errc{} || parsed.ptr != end || offset == 0) {
        return std::unexpected("INVALID_CURSOR: invalid position");
    }
    return offset;
}

bool ranked_io(QuerySort sort) {
    return sort == QuerySort::duration_desc || sort == QuerySort::bytes_desc;
}

template <typename Row>
Result<void> observe_io_group(Groups &groups, const GroupKey &key,
                              const Row &row, IoStatus status) {
    return groups.add(key,
                      {.evidence = row.completed.sequence ? row.completed.sequence
                                                          : row.started.sequence,
                       .status = status,
                       .bytes = io_bytes(row),
                       .elapsed = io_duration(row.started, row.completed)});
}

template <typename Row, typename Compare>
void page_ranked(std::vector<const Row *> &rows, std::size_t limit,
                 QueryResult &result, Compare compare) {
    result.matched_items = rows.size();
    const auto first = std::min(result.offset, rows.size());
    const auto last = first + std::min(limit, rows.size() - first);
    if (first == last) {
        return;
    }
    using Difference = std::iter_difference_t<decltype(rows.begin())>;
    auto begin = rows.begin();
    const auto end = rows.begin() + static_cast<Difference>(last);
    // Skip ordering earlier ranks when they outnumber the requested page.
    if (first > last - first) {
        const auto page = rows.begin() + static_cast<Difference>(first);
        std::nth_element(begin, page, rows.end(), compare);
        begin = page;
    }
    std::partial_sort(begin, end, rows.end(), compare);
    for (auto index = first; index < last; ++index) {
        result.items.emplace_back(*rows[index]);
    }
}

template <typename Row>
void page_ranked_io(std::vector<const Row *> &rows, const QuerySpec &spec,
                    QueryResult &result) {
    const auto measure = [&](const Row &row) {
        return spec.sort == QuerySort::bytes_desc
                   ? io_bytes(row)
                   : io_duration(row.started, row.completed);
    };
    page_ranked(rows, spec.limit, result, [&](const Row *lhs, const Row *rhs) {
        const auto left = measure(*lhs);
        const auto right = measure(*rhs);
        // Both pointers refer to rows in the same ordered index.
        return left == right ? lhs < rhs : left > right;
    });
}

} // namespace

const ResolvedSymbol *FunctionRow::sample_symbol(const CaptureSnapshot &capture) const {
    const auto *module = capture.modules().by_id(location.module);
    return resolved && module && capture.symbols()
               ? capture.symbols()->at({location.module, static_cast<std::uint32_t>(ip - module->image.base)})
               : nullptr;
}

std::string query_cursor_prefix(const CaptureSnapshot &capture,
                                const QuerySpec &spec) {
    return cursor_prefix(capture, spec);
}

std::string_view query_sort_name(QuerySort sort) {
    switch (sort) {
    case QuerySort::native:
        return "native";
    case QuerySort::time_asc:
        return "time_asc";
    case QuerySort::time_desc:
        return "time_desc";
    case QuerySort::duration_desc:
        return "duration_desc";
    case QuerySort::bytes_desc:
        return "bytes_desc";
    case QuerySort::period_desc:
        return "period_desc";
    case QuerySort::count_asc:
        return "count_asc";
    case QuerySort::count_desc:
        return "count_desc";
    case QuerySort::p99_asc:
        return "p99_asc";
    case QuerySort::p99_desc:
        return "p99_desc";
    case QuerySort::inclusive_desc:
        return "inclusive_desc";
    case QuerySort::self_desc:
        return "self_desc";
    case QuerySort::self_period_desc:
        return "self_period_desc";
    }
    return {};
}

Result<QuerySort> parse_query_sort(std::string_view value) {
    for (const auto sort : legacy_query_sorts) {
        if (query_sort_name(sort) == value) {
            return sort;
        }
    }
    return std::unexpected("INVALID_ARGUMENT: unknown sort; see describe");
}

std::string describe_query_view(const CaptureSnapshot &capture, View view) {
    return describe_query_capabilities(capture, view, query_view_capabilities(capture, view));
}

Result<QuerySpec> timeline_starter(const CaptureSnapshot &capture, TimelineMetric metric,
                                   std::optional<std::uint32_t> perf_event,
                                   std::optional<std::uint32_t> pid) {
    if (!timeline_metric_available(capture, metric)) {
        return std::unexpected("VIEW_UNAVAILABLE: no captured evidence for timeline metric " +
                               std::string(timeline_metric_name(metric)));
    }
    QuerySpec starter{};
    starter.view = View::timeline;
    starter.limit = 5;
    starter.metric = metric;
    const auto rss = timeline_rss_member(metric);
    const bool windows_memory = !timeline_process_memory_field(metric).empty();
    if (windows_memory) {
        if (!pid || *pid == 0 || *pid == unknown_os_id) {
            return std::unexpected("INVALID_FILTER: select a measured PID for the Windows memory timeline");
        }
        starter.filter.pid = pid;
    } else if (metric == TimelineMetric::futex_wait_ns) {
        starter.filter.header_pid = pid;
    } else if (pid) {
        return std::unexpected("INVALID_FILTER: this timeline starter does not select a PID");
    }
    const bool stat = metric == TimelineMetric::perf_stat_delta;
    const bool perf_cpu = metric == TimelineMetric::cpu_samples &&
                          capture.metadata().source == CaptureSource::perf;
    if (perf_event && !rss && !stat && !perf_cpu) {
        return std::unexpected("INVALID_FILTER: this timeline starter does not select a perf event");
    }
    if (rss || stat || perf_cpu) {
        const auto eligible = [&](const auto &entry) {
            return rss ? entry.has_rss(*rss) : stat ? entry.timed_stat_deltas != 0
                                                   : entry.samples != 0;
        };
        if (perf_event) {
            const auto *selected = capture.perf_metric(*perf_event);
            if (!selected || !eligible(*selected)) {
                return std::unexpected("INVALID_FILTER: perf event has no evidence for this timeline metric");
            }
        } else {
            const auto &catalog = capture.metadata().perf_metrics;
            const auto event = std::ranges::find_if(catalog, eligible);
            if (event == catalog.end()) {
                return std::unexpected("VIEW_UNAVAILABLE: timeline metric has no eligible perf event");
            }
            perf_event = static_cast<std::uint32_t>(event - catalog.begin() + 1);
        }
        starter.filter.perf_event = perf_event;
    }
    if (rss) {
        starter.group_by = {{GroupDimension::process, {}},
                            {GroupDimension::property, "mm_id"}};
    } else if (timeline_is_usb(metric)) {
        starter.group_by = {{GroupDimension::pipe, {}}};
    } else if (metric == TimelineMetric::futex_wait_ns) {
        starter.group_by = {{GroupDimension::process, {}}, {GroupDimension::property, "uaddr"}};
    }
    auto rank = GroupSortField::sum;
    starter.metrics = {QueryMeasure::count, QueryMeasure::observed, QueryMeasure::sum};
    if (metric == TimelineMetric::scheduled_ns) {
        starter.group_by = {{GroupDimension::cpu, {}}};
        rank = GroupSortField::busy_percent;
        starter.metrics = {QueryMeasure::busy_percent, QueryMeasure::coverage_percent};
    } else if (metric == TimelineMetric::scheduler_busy_ns) {
        starter.group_by = {{GroupDimension::tid, {}}};
        starter.metrics = {QueryMeasure::observed, QueryMeasure::sum};
    } else if (metric == TimelineMetric::dxgkrnl_render_active_ns) {
        rank = GroupSortField::active_percent;
        starter.metrics.push_back(QueryMeasure::active_percent);
    } else if (timeline_is_memory_gauge(metric) || timeline_is_duration(metric)) {
        rank = GroupSortField::p99;
        starter.metrics = {QueryMeasure::count, QueryMeasure::observed,
                           QueryMeasure::p50, QueryMeasure::p95, QueryMeasure::p99};
    }
    if (timeline_is_usb(metric) || metric == TimelineMetric::futex_wait_ns) {
        starter.metrics.push_back(QueryMeasure::max);
    }
    starter.sort_keys = {{rank, SortOrder::desc}};
    return starter;
}

Result<QuerySpec> perf_hotspot_starter(const CaptureSnapshot &capture, std::uint32_t perf_event) {
    const auto *event = capture.perf_metric(perf_event);
    if (!event || event->samples == 0) {
        return std::unexpected("INVALID_FILTER: perf event has no decoded CPU samples");
    }
    QuerySpec starter{};
    starter.view = View::cpu_hotspots;
    starter.limit = 5;
    starter.filter.perf_event = perf_event;
    if (capture.symbols() && !capture.symbols()->resolved.empty()) {
        starter.group_by = {{GroupDimension::symbol, {}}};
        starter.metrics = {QueryMeasure::samples};
        const auto sort = event->has_period() ? GroupSortField::period : GroupSortField::count;
        starter.sort_keys = {{sort, SortOrder::desc}};
        if (event->has_period()) {
            starter.metrics.push_back(QueryMeasure::period);
        }
    } else if (event->has_period()) {
        starter.sort = QuerySort::period_desc;
    }
    return starter;
}

std::string describe_query_starter(const CaptureSnapshot &capture, const QuerySpec &starter) {
    const auto view = view_name(starter.view);
    const auto metric = starter.metric ? timeline_metric_name(*starter.metric) : std::string_view{};
    std::string text = "# ";
    text += view;
    if (!metric.empty()) {
        text += ' ';
        text += metric;
    }
    if (starter.rule) {
        text += ' ';
        text += finding_rule_name(*starter.rule);
    }
    text += "\nAvailability: available\n";
    if (const auto id = starter.filter.perf_event) {
        text += "Selected perf event: " + std::to_string(*id) + " ";
        const auto *event = capture.perf_metric(*id);
        markdown::append_escaped(text, event->name);
        text += '\n';
    }
    if (starter.metric) {
        const auto measurement = timeline_measurement(*starter.metric);
        text += "Unit: ";
        markdown::append_escaped(text, timeline_unit(capture, *starter.metric, starter.filter.perf_event));
        text += " | Kind: ";
        text += measurement.kind;
        text += " | Time anchor: ";
        text += measurement.time_anchor;
        text += "\nObserved: ";
        text += measurement.observed;
        text += ".\n";
        const auto filters = io_filter_fields(timeline_source_view(*starter.metric), capture.metadata().source, true);
        if (!filters.empty()) {
            text += "Filters: ";
            for (const auto filter : filters) {
                text += filter;
                text += ", ";
            }
            text.resize(text.size() - 2);
            text += '\n';
        }
    }
    text += "Example: etl2md query CAPTURE --view ";
    text += view;
    if (!metric.empty()) {
        text += " --metric ";
        text += metric;
    }
    if (starter.rule) {
        text += " --rule ";
        text += finding_rule_name(*starter.rule);
        if (*starter.rule == FindingRule::cpu_function_share) {
            text += " --symbols local --symbol-root SYMBOL_ROOT";
        }
    }
    if (const auto pid = starter.filter.pid) {
        text += " --pid " + std::to_string(*pid);
    }
    if (const auto pid = starter.filter.header_pid) {
        text += " --header-pid " + std::to_string(*pid);
    }
    if (const auto id = starter.filter.perf_event) {
        text += " --perf-event " + std::to_string(*id);
    }
    if (!starter.group_by.empty()) {
        text += " --group-by ";
        for (const auto &group : starter.group_by) {
            text += group_field_name(group);
            text += ',';
        }
        text.pop_back();
        if (starter.view == View::cpu_hotspots) {
            text += " --symbols local --symbol-root SYMBOL_ROOT";
        }
    }
    if (!starter.metrics.empty()) {
        text += " --metrics ";
        for (const auto measure : starter.metrics) {
            text += query_measure_name(measure);
            text += ',';
        }
        text.pop_back();
    }
    if (!starter.sort_keys.empty()) {
        text += " --sort ";
        text += group_sort_field_name(starter.sort_keys.front().field);
        text += ":desc";
    } else if (starter.sort != QuerySort::native) {
        text += " --sort ";
        text += query_sort_name(starter.sort);
    }
    text += " --limit " + std::to_string(starter.limit) + "\n";
    return text;
}

std::string describe_query_capabilities(const CaptureSnapshot &capture, View view,
                                        const ViewCapabilities &capabilities) {
    std::string result = "# " + std::string(view_name(view)) + "\n";
    result += capabilities.available ? "Availability: available\n"
                                     : "Availability: unavailable in this capture\n";
    if (!capabilities.time_anchor.empty()) {
        result += "Time anchor: ";
        result += capabilities.time_anchor;
        result += '\n';
    }
    const auto list = [&](std::string_view label, std::span<const std::string_view> values) {
        if (values.empty()) {
            return;
        }
        result += label;
        for (auto i = values.begin(); i != values.end(); ++i) {
            if (i != values.begin()) {
                result += ", ";
            }
            result += *i;
        }
        result += '\n';
    };
    list("Filters: ", capabilities.filters);
    list("Measurements: ", capabilities.metrics);
    list("Ungrouped sort: ", capabilities.sorts);
    if (!capabilities.coverage.empty()) {
        result += "Coverage: ";
        for (auto i = capabilities.coverage.begin(); i != capabilities.coverage.end(); ++i) {
            if (i != capabilities.coverage.begin()) {
                result += " | ";
            }
            result += i->first;
            result += '=';
            result += std::to_string(i->second);
        }
        result += '\n';
    }
    const auto fields = query_group_dimensions(capture, view);
    if (!fields.empty()) {
        result += "Group by up to four dimensions: ";
        for (auto i = fields.begin(); i != fields.end(); ++i) {
            if (i != fields.begin()) {
                result += ", ";
            }
            result += *i;
        }
        result += ". Sort groups by count_asc or count_desc. For time_bucket, set bucket_ns.\n";
        result += "With time_bucket, use time_asc or time_desc to order by bucket start.\n";
        result += "Ordered sort keys (asc or desc, up to four): ";
        const auto sort_fields = query_group_sort_fields(capture, view);
        for (auto i = sort_fields.begin(); i != sort_fields.end(); ++i) {
            if (i != sort_fields.begin()) {
                result += ", ";
            }
            result += *i;
        }
        result += ". Unknown values sort last. Use time with time_bucket.\n";
        result += "Projected metrics (--metrics): ";
        const auto projected = group_projection_fields(capture, view);
        for (auto i = projected.begin(); i != projected.end(); ++i) {
            if (i != projected.begin()) {
                result += ", ";
            }
            result += query_measure_name(*i);
        }
        result += ".\n";
        result += "Coverage basis: records";
        if (view == View::usb_io || view == View::file_io || view == View::disk_io) {
            result += ", bytes";
        } else if (view == View::cpu_hotspots &&
                   capture.metadata().source == CaptureSource::perf) {
            result += ", period for one perf event";
        }
        result += ". min_percent uses the full selection. target_coverage keeps the smallest descending prefix.\n";
        if (view == View::usb_io || view == View::file_io || view == View::disk_io) {
            result += "I/O groups also support bytes_desc";
            if (view != View::disk_io || capture.metadata().source != CaptureSource::perf) {
                result += ", duration_desc, p99_asc and p99_desc";
                result += ". duration_stats adds exact duration ranks, checked sum and population moments";
            }
            result += ".\n";
        }
    }
    if (view == View::usb_io) {
        result +=
            "Transfers: control, control_ex, bulk_or_interrupt, isochronous. "
            "Status: success or failed.\n"
            "Handles are capture-local decimal strings. For a PID, first use "
            "events with header_pid and inspect a dispatch for device and "
            "pipe.\n"
            "Example: etl2md query usb.etl --view usb.io --sort duration_desc "
            "--limit 5\n";
    } else if (view == View::file_io || view == View::disk_io) {
        const bool file = view == View::file_io;
        if (!file && capture.metadata().source == CaptureSource::perf) {
            result += "Use inspect for the raw sector and "
                      "operation flags. Request lifetime correlation is unavailable.\n";
            return result;
        }
        if (file && capture.metadata().source == CaptureSource::perf) {
            result += "Operations: read, write or sync. Use inspect to see raw "
                      "arguments and return values. File paths need separate "
                      "descriptor lifetime evidence. To select one syscall, "
                      "use a perf_event marked file.io entry. Scope fd by "
                      "process and time when investigating one file.\n";
            return result + describe_perf_catalog(capture);
        }
        result +=
            file ? "Path uses substring matching. path_exact matches the recorded path verbatim. Operations: read, write or sync.\n"
                 : "Identity refers to the issuer.\n";
        if (file) {
            result +=
                "Example: etl2md query system.etli --storage disk --view "
                "file.io "
                "--path physical_part --operation write --sort duration_desc\n";
        }
    } else if (view == View::perf_metrics) {
        result += "Perf event attributes in capture order. Filter text by event name. "
                  "Use limit, max_bytes or max_tokens and the returned cursor to page. "
                  "The ID is the perf_event selector in sample and counter queries.\n"
                  "Example: etl2md query CAPTURE --view perf.metrics --text page-faults --limit 5\n";
    } else if (view == View::events) {
        result += "Grouped events can count distinct values with distinct_by. "
                  "Use tid for header TIDs and thread for resolved thread instances.\n";
        if (capture.metadata().source == CaptureSource::perf) {
            result += "Inspect E IDs for properties. "
                      "Use event_id=9 to restrict the selection to perf sample "
                      "records.\n";
            return result + describe_perf_catalog(capture);
        }
        result += "Use inspect to discover properties.\n";
    } else if (view == View::cpu_hotspots || view == View::cpu_functions ||
               view == View::cpu_calltree) {
        if (capture.metadata().stack_budget_exceeded) {
            result += "Stack correlation exceeded its budget. Use cpu.hotspots "
                      "for addresses or cpu.functions for module offsets.\n";
        }
        if (capture.metadata().source == CaptureSource::perf) {
            if (view == View::cpu_hotspots) {
                result += "Sort: period_desc to rank by the selected event's "
                          "sampled period.\n"
                          "Example: etl2md query cpu.perf.data --view "
                          "cpu.hotspots --perf-event 1 --sort period_desc\n";
            }
            return result + describe_perf_catalog(capture);
        }
        result += "Example: etl2md query system.etli --storage disk --view "
                  "cpu.hotspots --thread T9\n";
    } else if (view == View::offcpu_hotspots || view == View::offcpu_calltree) {
        result += "Uses observed switch-out callchains and complete intervals selected by switch-in time. "
                  "CPU refers to switch-in. Off-CPU time is blocked time plus ready time.\n";
    } else if (view == View::scheduler_wakeups || view == View::scheduler_migrations) {
        result += "Lists observed Linux scheduler tracepoints. CPU and header IDs refer to the emitter; "
                  "PID, TID and instance filters refer to the affected thread.\n";
    } else if (view == View::scheduler_blocked) {
        result += "Selects by the observed wakeup. Duration spans the waiting switch-out and wakeup. "
                  "The CPU filter refers to switch-out.\n";
    } else if (view == View::scheduler_running ||
               view == View::scheduler_ready) {
        result += view == View::scheduler_running ? "Running intervals contribute their overlap.\n"
                                                  : "Completed waits are assigned to switch-in. Use duration_desc for the longest waits.\n";
    } else if (view == View::timeline) {
        result +=
            "Options: metric, bucket_ns, bucket_alignment, threshold and histogram_bounds. "
            "Selection alignment starts buckets at the selected window. Sort accepts ordered field/order keys. "
            "Histograms use up to eight increasing inclusive bounds in the unit of each scalar observation. "
            "Filters and sort fields depend on the metric. "
            "File metrics accept file.io filters except operation, which the metric selects. "
            "usb.transfer.ns accepts usb.io filters. Disk metrics select an operation and accept disk_device. "
            "Time is a half-open window in nanoseconds.\nAvailable metrics:\n";
        for (const auto metric : timeline_metrics) {
            if (timeline_metric_available(capture, metric)) {
                result += "- ";
                result += timeline_metric_name(metric);
                result += " (sort: ";
                const auto fields = timeline_sort_fields(metric);
                for (auto i = fields.begin(); i != fields.end(); ++i) {
                    if (i != fields.begin()) {
                        result += ", ";
                    }
                    result += *i;
                }
                result += "; group by: ";
                const auto groups = timeline_group_fields(capture, metric);
                for (auto i = groups.begin(); i != groups.end(); ++i) {
                    if (i != groups.begin()) {
                        result += ", ";
                    }
                    result += *i;
                }
                result += "; project: ";
                const auto projected = timeline_projection_fields(metric);
                for (auto i = projected.begin(); i != projected.end(); ++i) {
                    if (i != projected.begin()) {
                        result += ", ";
                    }
                    result += query_measure_name(*i);
                }
                const auto measurement = timeline_measurement(metric);
                result += "; unit: ";
                result += measurement.unit;
                result += "; time: ";
                result += measurement.time_anchor;
                if (metric == TimelineMetric::perf_stat_delta) {
                    result += "; requires: perf_event";
                }
                if (timeline_rss_member(metric)) {
                    result += "; requires group_by: process, property:mm_id";
                }
                if (!timeline_process_memory_field(metric).empty()) {
                    result += "; requires: pid";
                }
                result += ')';
                result += '\n';
            }
        }
        if (timeline_metric_available(capture, TimelineMetric::perf_stat_delta)) {
            return result + describe_perf_catalog(capture);
        }
    } else if (view == View::findings || view == View::diagnose) {
        if (view == View::diagnose) {
            result += "Runs rules that can apply the selected time, identity and ETW path filters. "
                      "Use header_pid for DXGI or futex waits and perf_event for CPU samples. ";
        }
        result += "Options: rule, threshold, min_samples and bucket_ns where "
                  "applicable on findings. "
                  "Available rules and threshold units:\n";
        for (const auto rule : finding_rules) {
            if (view == View::diagnose && rule == FindingRule::dxgi_present_spike) {
                continue;
            }
            if (finding_rule_available(capture, rule)) {
                result += "- ";
                result += finding_rule_name(rule);
                result += " (";
                result += finding_rule_unit(rule);
                result += "): ";
                result += finding_rule_basis(rule);
                result += ". ";
                result += finding_rule_limitation(rule);
                if (view == View::diagnose || finding_is_present(rule)) {
                    result += " Filters:";
                    for (const auto field : diagnosis_filters(capture.metadata().source, rule)) {
                        result += ' ';
                        result += field;
                    }
                    result += '.';
                } else if (finding_is_usb(rule)) {
                    result += " Filters: time, cpu, usb_provider, usb_device, usb_pipe, usb_transfer";
                    result += rule == FindingRule::usb_latency ? ", usb_status." : ".";
                } else if (finding_rss_metric(rule)) {
                    result += " Filters:";
                    for (const auto field : rss_growth_filters) {
                        result += ' ';
                        result += field;
                    }
                    result += '.';
                } else if (rule == FindingRule::futex_wait_latency) {
                    result += " Filters:";
                    for (const auto field : futex_wait_filters) {
                        result += ' ';
                        result += field;
                    }
                    result += '.';
                }
                result += '\n';
            }
        }
    } else if (view == View::stack) {
        result += "Provide a capture-local stack instance ID.\n";
    } else if (view == View::overview || view == View::providers) {
        result += "Use query with this view for capture-level event counts and "
                  "coverage.\n";
    }
    return result;
}

QueryFollowup query_followup(const QueryResult &result) {
    if (result.items.empty()) {
        return {};
    }
    const auto &item = result.items.front();
    if (const auto *usb = std::get_if<UsbOperation>(&item)) {
        return {usb->started.sequence, usb->completed.sequence};
    }
    if (const auto *file = std::get_if<FileOperation>(&item)) {
        constexpr std::uint64_t padding = 1'000'000;
        const auto end = file->completed.ns == unknown_time
                             ? file->started.ns
                             : file->completed.ns;
        return {file->started.sequence, file->completed.sequence,
                file->context.thread,
                file->started.ns - std::min(padding, file->started.ns),
                std::min(end, unknown_time - padding - 1) + padding};
    }
    if (const auto *disk = std::get_if<DiskOperation>(&item)) {
        return {disk->started.sequence, disk->completed.sequence};
    }
    if (const auto *group = std::get_if<GroupRow>(&item)) {
        return {0, group->rank_evidence ? group->rank_evidence : group->representative};
    }
    if (const auto *hotspot = std::get_if<HotspotRow>(&item)) {
        return {0, hotspot->evidence};
    }
    if (const auto *function = std::get_if<FunctionRow>(&item)) {
        return {0, function->evidence};
    }
    if (const auto *node = std::get_if<CallTreeRow>(&item)) {
        return {0, node->evidence};
    }
    if (const auto *running = std::get_if<ScheduledInterval>(&item)) {
        return {running->first.sequence, running->last.sequence};
    }
    if (const auto *ready = std::get_if<ReadyInterval>(&item)) {
        return {ready->latency.first.sequence, ready->latency.last.sequence};
    }
    if (const auto *notice = std::get_if<SchedulerNoticeRow>(&item)) {
        return {0, notice->time.sequence};
    }
    if (const auto *offcpu = std::get_if<OffcpuRow>(&item)) {
        return {.start_event = offcpu->evidence.start.sequence,
                .end_event = offcpu->evidence.end.sequence,
                .intermediate_event = offcpu->evidence.wakeup.sequence};
    }
    if (result.findings) {
        if (const auto *spike = std::get_if<PresentFinding>(&item)) {
            return {spike->first.sequence, spike->last.sequence, 0,
                    spike->first.ns, spike->last.ns};
        }
        if (const auto *growth = std::get_if<RssFinding>(&item)) {
            return {growth->first.sequence, growth->last.sequence, 0,
                    growth->first.ns, growth->last.ns + 1};
        }
        if (const auto *burst = std::get_if<PageFaultFinding>(&item)) {
            return {burst->first.sequence, burst->last.sequence, 0, burst->first.ns, burst->last.ns + 1};
        }
        if (const auto *wait = std::get_if<FutexFinding>(&item)) {
            return {wait->first.sequence, wait->last.sequence, 0, wait->first.ns, wait->last.ns + 1};
        }
        if (const auto *ready = std::get_if<ReadyFinding>(&item)) {
            return {ready->summary.p99_first_evidence, ready->summary.p99_last_evidence};
        }
        if (const auto *burst = std::get_if<TimelineRow>(&item)) {
            return {burst->first_observed_evidence,
                    burst->last_observed_evidence == burst->first_observed_evidence
                        ? 0 : burst->last_observed_evidence,
                    0, burst->start, burst->end};
        }
    }
    return {};
}

std::optional<RelatedCpuQuery> related_cpu_query(const CaptureSnapshot &capture,
                                                const EventFilter &filter,
                                                const QueryFollowup &followup) {
    const auto from = std::max(followup.from_ns, filter.from_ns.value_or(0));
    const auto to = std::min(followup.to_ns, filter.to_ns.value_or(unknown_time));
    if (followup.thread == 0 || from >= to || capture.profile_samples() == 0) {
        return std::nullopt;
    }
    const bool group_by_metric = std::ranges::count_if(capture.metadata().perf_metrics,
        [](const auto &metric) { return metric.samples != 0; }) > 1;
    return RelatedCpuQuery{from, to, group_by_metric};
}

Result<View> parse_view(std::string_view value) {
    if (value == "events") {
        return View::events;
    }
    if (value == "perf.metrics") {
        return View::perf_metrics;
    }
    if (value == "providers") {
        return View::providers;
    }
    if (value == "overview") {
        return View::overview;
    }
    if (value == "processes") {
        return View::processes;
    }
    if (value == "threads") {
        return View::threads;
    }
    if (value == "modules") {
        return View::modules;
    }
    if (value == "cpu.hotspots") {
        return View::cpu_hotspots;
    }
    if (value == "cpu.functions") {
        return View::cpu_functions;
    }
    if (value == "cpu.calltree") {
        return View::cpu_calltree;
    }
    if (value == "scheduler.running") {
        return View::scheduler_running;
    }
    if (value == "scheduler.ready") {
        return View::scheduler_ready;
    }
    if (value == "scheduler.blocked") {
        return View::scheduler_blocked;
    }
    if (value == "scheduler.wakeups") {
        return View::scheduler_wakeups;
    }
    if (value == "scheduler.migrations") {
        return View::scheduler_migrations;
    }
    if (value == "offcpu.hotspots") {
        return View::offcpu_hotspots;
    }
    if (value == "offcpu.calltree") {
        return View::offcpu_calltree;
    }
    if (value == "disk.io") {
        return View::disk_io;
    }
    if (value == "timeline") {
        return View::timeline;
    }
    if (value == "findings") {
        return View::findings;
    }
    if (value == "diagnose") {
        return View::diagnose;
    }
    if (value == "file.io") {
        return View::file_io;
    }
    if (value == "usb.io") {
        return View::usb_io;
    }
    if (value == "stack") {
        return View::stack;
    }
    return std::unexpected("VIEW_UNAVAILABLE: use overview, providers, "
                           "processes, threads, modules, events, CPU views "
                           "or scheduler views");
}

std::string_view view_name(View view) {
    switch (view) {
    case View::overview:
        return "overview";
    case View::providers:
        return "providers";
    case View::processes:
        return "processes";
    case View::threads:
        return "threads";
    case View::modules:
        return "modules";
    case View::events:
        return "events";
    case View::perf_metrics:
        return "perf.metrics";
    case View::cpu_hotspots:
        return "cpu.hotspots";
    case View::cpu_functions:
        return "cpu.functions";
    case View::cpu_calltree:
        return "cpu.calltree";
    case View::scheduler_running:
        return "scheduler.running";
    case View::scheduler_ready:
        return "scheduler.ready";
    case View::scheduler_blocked:
        return "scheduler.blocked";
    case View::scheduler_wakeups:
        return "scheduler.wakeups";
    case View::scheduler_migrations:
        return "scheduler.migrations";
    case View::offcpu_hotspots:
        return "offcpu.hotspots";
    case View::offcpu_calltree:
        return "offcpu.calltree";
    case View::disk_io:
        return "disk.io";
    case View::file_io:
        return "file.io";
    case View::usb_io:
        return "usb.io";
    case View::timeline:
        return "timeline";
    case View::findings:
        return "findings";
    case View::diagnose:
        return "diagnose";
    case View::stack:
        return "stack";
    }
    return {};
}

PropertyMatch match_module(const CaptureSnapshot &capture, const Event &event,
                           const EventFilter &filter) {
    if (!filter.module) {
        return PropertyMatch::yes;
    }
    if (event.profile_state != ProfileState::decoded) {
        return PropertyMatch::no;
    }
    const auto id = capture.module_for(event, event.sample.instruction_pointer);
    if (id == 0) {
        return PropertyMatch::unknown;
    }
    return id == *filter.module ? PropertyMatch::yes : PropertyMatch::no;
}

PropertyMatch match_symbol(const CaptureSnapshot &capture, const Event &event,
                           const EventFilter &filter) {
    if (!filter.symbol && !filter.function_rva) {
        return PropertyMatch::yes;
    }
    if (event.profile_state != ProfileState::decoded) {
        return PropertyMatch::no;
    }
    const auto key =
        capture.symbol_address(event, event.sample.instruction_pointer);
    const auto &index = capture.symbols();
    const auto *symbol = index ? index->at(key) : nullptr;
    if (!symbol) {
        return PropertyMatch::unknown;
    }
    return (!filter.function_rva || symbol->function_rva == *filter.function_rva) &&
           (!filter.symbol || symbol->name.find(*filter.symbol) != std::string::npos)
               ? PropertyMatch::yes
               : PropertyMatch::no;
}

std::span<const Event> select_time(std::span<const Event> events,
                                   const EventFilter &filter) {
    const auto start = filter.from_ns
                           ? std::ranges::lower_bound(events, *filter.from_ns,
                                                      {}, &Event::time_ns)
                           : events.begin();
    const auto end =
        filter.to_ns
            ? std::ranges::lower_bound(start, events.end(), *filter.to_ns, {},
                                       &Event::time_ns)
        : filter.from_ns
            ? std::ranges::lower_bound(start, events.end(), unknown_time, {},
                                       &Event::time_ns)
            : events.end();
    return {start, end};
}

SchedulerNoticeRow decode_scheduler_notice(const CaptureSnapshot &capture, const Event &event,
                                          SchedulerNoticeKind kind) {
    SchedulerNoticeRow row{.kind = kind, .time = {event.time_ns, event.sequence}, .context = {},
                           .emitter_tid = event.header_tid, .cpu = event.cpu,
                           .from_cpu = {}, .to_cpu = {}};
    for (const auto &property : capture.properties(event)) {
        const auto *uns = std::get_if<std::uint64_t>(&property.value);
        const auto *sig = std::get_if<std::int64_t>(&property.value);
        const auto value = uns ? *uns : sig && *sig >= 0 ? static_cast<std::uint64_t>(*sig) : UINT64_MAX;
        const auto name = capture.property_name(property);
        if (name == "pid" && value > 0 && value <= INT32_MAX) {
            row.tid = static_cast<std::uint32_t>(value);
        } else if (value < UINT16_MAX) {
            if (name == "orig_cpu") {
                row.from_cpu = static_cast<std::uint16_t>(value);
            } else if (name == "target_cpu" || name == "dest_cpu") {
                row.to_cpu = static_cast<std::uint16_t>(value);
            }
        }
    }
    if (row.tid != unknown_os_id && event.time_ns != unknown_time) {
        const auto &identities = capture.identities();
        row.context.thread = identities.at(EntityKind::thread, row.tid, row.time);
        if (const auto *thread = identities.by_id(EntityKind::thread, row.context.thread)) {
            row.context.process = thread->owner_instance;
            row.pid = thread->owner_pid;
        }
    }
    return row;
}

bool matches(const Event &event, const EventFilter &filter) {
    return (!(filter.from_ns || filter.to_ns) ||
            event.time_ns != unknown_time) &&
           (!filter.from_ns || event.time_ns >= *filter.from_ns) &&
           (!filter.to_ns || event.time_ns < *filter.to_ns) &&
           matches_value(event.provider, filter.provider) &&
           matches_value(event.header_pid, filter.header_pid) &&
           matches_value(event.header_tid, filter.header_tid) &&
           matches_value(event.cpu, filter.cpu) &&
           matches_value(event.event_id, filter.event_id) &&
           matches_value(event.source_event, filter.perf_event) &&
           matches_value(event.level, filter.level) &&
           matches_value(event.opcode, filter.opcode) &&
           matches_value(event.sequence, filter.sequence) &&
           (!filter.sample_tid ||
            (event.profile_state == ProfileState::decoded &&
             event.sample.thread_id == *filter.sample_tid));
}

PropertyMatch match_context(const CaptureSnapshot &capture, const Event &event,
                            const EventFilter &filter) {
    if (!filter.process && !filter.thread && !filter.pid && !filter.tid) {
        return PropertyMatch::yes;
    }
    const auto context = capture.context(event);
    const auto &model = capture.identities();
    const auto *process = model.by_id(EntityKind::process, context.process);
    const auto *thread = model.by_id(EntityKind::thread, context.thread);
    if ((process && (!matches_value(context.process, filter.process) ||
                     !matches_value(process->os_id, filter.pid))) ||
        (thread && (!matches_value(context.thread, filter.thread) ||
                    !matches_value(thread->os_id, filter.tid)))) {
        return PropertyMatch::no;
    }
    if (((filter.process || filter.pid) && !process) ||
        ((filter.thread || filter.tid) && !thread)) {
        return PropertyMatch::unknown;
    }
    return PropertyMatch::yes;
}

bool matches_stack(const CaptureSnapshot &capture, const Event &event,
                   const EventFilter &filter) {
    if (!filter.stack) {
        return true;
    }
    const auto *link = capture.stacks().for_sample(event.sequence);
    return link && link->stack == *filter.stack;
}

namespace {

bool overlaps(const Lifetime &instance, const EventFilter &filter) {
    if (filter.to_ns && instance.first.ns >= *filter.to_ns) {
        return false;
    }
    if (!filter.from_ns) {
        return true;
    }
    if (instance.end && *instance.end == instance.first) {
        return instance.first.ns >= *filter.from_ns;
    }
    return !instance.end || instance.end->ns >= *filter.from_ns;
}

class EventCandidates {
  public:
    EventCandidates(const CaptureSnapshot &capture, const EventFilter &filter,
                    bool samples_only, bool newest_first)
        : events_(capture.events()), window_(select_time(events_, filter)),
          samples_only_(samples_only) {
        if (!window_.empty()) {
            const auto first =
                static_cast<std::size_t>(window_.data() - events_.data());
            const auto all_samples = capture.profile_event_indices();
            const auto start = std::ranges::lower_bound(all_samples, first);
            const auto end = std::ranges::lower_bound(start, all_samples.end(),
                                                      first + window_.size());
            samples_ = {start, end};
            if (newest_first) {
                const auto untimed = std::ranges::lower_bound(window_, unknown_time, {}, &Event::time_ns);
                const auto timed = static_cast<std::size_t>(untimed - window_.begin());
                // Reverse the time index only. Events without time stay last.
                newest_count_ = samples_only_
                    ? static_cast<std::size_t>(std::ranges::lower_bound(samples_, first + timed) - samples_.begin())
                    : timed;
            }
        }
    }

    [[nodiscard]] std::size_t size() const {
        return samples_only_ ? samples_.size() : window_.size();
    }

    [[nodiscard]] std::size_t sample_count() const { return samples_.size(); }

    [[nodiscard]] const Event &operator[](std::size_t index) const {
        if (index < newest_count_) {
            index = newest_count_ - 1 - index;
        }
        return samples_only_ ? events_[samples_[index]] : window_[index];
    }

  private:
    std::span<const Event> events_;
    std::span<const Event> window_;
    std::span<const std::size_t> samples_;
    std::size_t newest_count_{};
    bool samples_only_{};
};

} // namespace

bool selects_event(const CaptureSnapshot &capture, const Event &event,
                   const EventFilter &filter, QueryResult &result) {
    if (!matches(event, filter) || !matches_stack(capture, event, filter)) {
        return false;
    }
    const auto context = match_context(capture, event, filter);
    if (context == PropertyMatch::no) {
        return false;
    }
    const auto payload = match_properties(capture, event, filter);
    if (payload == PropertyMatch::no) {
        return false;
    }
    const auto module = match_module(capture, event, filter);
    const auto symbol = match_symbol(capture, event, filter);
    if (module == PropertyMatch::no || symbol == PropertyMatch::no) {
        return false;
    }
    const bool unresolved = context == PropertyMatch::unknown ||
                            module == PropertyMatch::unknown ||
                            symbol == PropertyMatch::unknown;
    const bool undecidable = payload == PropertyMatch::unknown;
    result.unresolved_context_events += unresolved;
    result.undecidable_events += undecidable;
    return !unresolved && !undecidable;
}

bool time_only(EventFilter filter) {
    filter.from_ns.reset();
    filter.to_ns.reset();
    return filter == EventFilter{};
}

namespace {

constexpr std::size_t bits_per_word = 64;
constexpr std::size_t words_per_block = 64;
constexpr std::size_t max_cached_candidates = 16uz * 1024 * 1024;

void append_event_page(const EventCandidates &candidates,
                       std::span<const std::uint64_t> masks,
                       std::span<const std::size_t> ranks, std::size_t limit,
                       QueryResult &result) {
    if (result.offset >= result.matched_items) {
        return;
    }
    const auto block = std::ranges::upper_bound(ranks, result.offset) - 1;
    auto skip = result.offset - *block;
    auto word =
        static_cast<std::size_t>(block - ranks.begin()) * words_per_block;
    for (; word < masks.size() && result.items.size() < limit; ++word) {
        auto mask = masks[word];
        const auto matches_here = static_cast<std::size_t>(std::popcount(mask));
        if (skip >= matches_here) {
            skip -= matches_here;
            continue;
        }
        while (skip != 0) {
            mask &= mask - 1;
            --skip;
        }
        while (mask != 0 && result.items.size() < limit) {
            const auto bit = static_cast<std::size_t>(std::countr_zero(mask));
            result.items.emplace_back(candidates[word * bits_per_word + bit]);
            mask &= mask - 1;
        }
    }
}

} // namespace

struct QueryExecution {
    static Result<QueryResult> run(const CaptureSnapshot &capture,
                                   const QuerySpec &spec, std::stop_token stop,
                                   EventPageCache *cache,
                                   const SampleVisitor *visitor);
};

Result<QueryResult> execute_query(const CaptureSnapshot &capture,
                                  const QuerySpec &spec, std::stop_token stop,
                                  EventPageCache *cache) {
    return QueryExecution::run(capture, spec, stop, cache, nullptr);
}

Result<QueryResult> QueryExecution::run(const CaptureSnapshot &capture,
                                        const QuerySpec &spec,
                                        std::stop_token stop,
                                        EventPageCache *cache,
                                        const SampleVisitor *visitor) {
    if (view_name(spec.view).empty() || spec.filter.from_ns == unknown_time ||
        spec.filter.to_ns == unknown_time ||
        (spec.filter.from_ns && spec.filter.to_ns &&
         *spec.filter.from_ns >= *spec.filter.to_ns)) {
        return std::unexpected(
            "INVALID_FILTER: expected a valid view and [from_ns, to_ns) range");
    }
    if (spec.limit == 0 || spec.limit > 500 || spec.max_bytes == 0 ||
        spec.max_bytes > max_page_bytes || spec.max_tokens == 0 ||
        spec.max_tokens > max_page_tokens) {
        return std::unexpected("INVALID_BUDGET: limit 1..500, max_bytes "
                               "1..65536, max_tokens 1..8000");
    }
    const auto valid_field = [](std::string_view field) {
        return !field.empty() && field.size() <= 512 &&
               field.find('\0') == std::string_view::npos;
    };
    if (spec.fields.size() > 32 || spec.filter.search_fields.size() > 32 ||
        spec.filter.where.size() > 32 ||
        (!spec.filter.search_fields.empty() && !spec.filter.text) ||
        (spec.filter.text &&
         (spec.filter.text->empty() || spec.filter.text->size() > 1024)) ||
        (spec.view != View::events &&
         (!spec.fields.empty() || spec.all_properties)) ||
        !std::ranges::all_of(spec.fields, valid_field) ||
        !std::ranges::all_of(spec.filter.search_fields, valid_field)) {
        return std::unexpected(
            "INVALID_FILTER: invalid property projection or search scope");
    }
    for (const auto &predicate : spec.filter.where) {
        if (!valid_field(predicate.field) ||
            property_operator_name(predicate.op).empty() ||
            ((predicate.op == PropertyOperator::exists) ==
             predicate.value.has_value())) {
            return std::unexpected(
                "INVALID_FILTER: invalid property predicate");
        }
    }
    const bool functions = spec.view == View::cpu_functions;
    const bool cpu_view = spec.view == View::cpu_hotspots ||
                          spec.view == View::cpu_calltree || functions;
    const auto &filter = spec.filter;
    const bool perf = capture.metadata().source == CaptureSource::perf;
    const bool cpu_timeline = spec.view == View::timeline &&
                              spec.metric == TimelineMetric::cpu_samples;
    const bool event_timeline =
        spec.view == View::timeline &&
        (spec.metric.value_or(TimelineMetric::events) == TimelineMetric::events ||
         spec.metric == TimelineMetric::perf_stat_delta);
    const bool rss_timeline = spec.view == View::timeline && spec.metric &&
                              timeline_rss_member(*spec.metric).has_value();
    const bool file_timeline = spec.view == View::timeline && spec.metric &&
                               timeline_source_view(*spec.metric) == View::file_io;
    const bool sync_finding = spec.view == View::findings &&
                              spec.rule == FindingRule::file_sync_latency;
    const bool etw_path_finding = !perf && (spec.view == View::diagnose || sync_finding ||
        (spec.view == View::findings && spec.rule == FindingRule::file_write_rate));
    const bool syscall_view = perf && (spec.view == View::file_io || file_timeline || sync_finding);
    if (spec.view == View::providers && !query_view_available(capture, spec.view)) {
        return std::unexpected(
            "VIEW_UNAVAILABLE: see describe for perf event attributes");
    }
    if (perf && (filter.provider || filter.level || filter.opcode)) {
        return std::unexpected("INVALID_FILTER: perf does not have ETW "
                               "providers, levels or opcodes");
    }
    if (filter.perf_event) {
        const auto *metric = capture.perf_metric(*filter.perf_event);
        if (syscall_view && (!metric || !is_perf_file_entry(*metric))) {
            return std::unexpected("INVALID_FILTER: file.io requires a supported "
                                   "syscall entry perf event ID; see describe");
        }
        if (!metric || !(syscall_view || spec.view == View::events ||
                         event_timeline || rss_timeline || cpu_view || cpu_timeline ||
                         spec.view == View::diagnose ||
                         (spec.view == View::findings &&
                          ((spec.rule && finding_is_cpu(*spec.rule)) ||
                           spec.rule == FindingRule::page_fault_burst ||
                           (spec.rule && finding_rss_metric(*spec.rule)))))) {
            return std::unexpected("INVALID_FILTER: use a perf event ID from "
                                   "describe on events or CPU queries");
        }
    }
    const bool mixed_perf_samples = perf && (cpu_view || cpu_timeline) &&
        !filter.perf_event &&
        std::ranges::count_if(capture.metadata().perf_metrics,
                              [](const auto &metric) { return metric.samples != 0; }) > 1;
    const bool separated_by_metric = spec.view == View::cpu_hotspots &&
        std::ranges::any_of(spec.group_by, [](const auto &field) {
            return field.dimension == GroupDimension::metric ||
                   field.dimension == GroupDimension::event;
        });
    if (mixed_perf_samples &&
        (!separated_by_metric || group_sorts_by_period(spec) ||
         spec.coverage.measure() == CoverageMeasure::period)) {
        return std::unexpected("INVALID_FILTER: select one perf_event from "
                               "describe to rank CPU samples by period");
    }
    if (cpu_view && capture.profile_samples() == 0) {
        return std::unexpected(
            "VIEW_UNAVAILABLE: capture has no decodable CPU samples");
    }
    if (spec.max_depth == 0 || spec.max_depth > 64) {
        return std::unexpected(
            "INVALID_ARGUMENT: max_depth must be within 1..64");
    }
    const auto &stacks = capture.stacks();
    if (spec.view == View::cpu_calltree && !query_view_available(capture, spec.view)) {
        return std::unexpected(
            capture.metadata().stack_budget_exceeded
                ? "VIEW_UNAVAILABLE: stack correlation exceeded its budget"
                : "VIEW_UNAVAILABLE: no CPU samples with a usable callchain");
    }
    const bool module_view = spec.view == View::modules;
    const bool entity_view = spec.view == View::processes ||
                             spec.view == View::threads || module_view;
    const bool running = spec.view == View::scheduler_running;
    const bool ready = spec.view == View::scheduler_ready;
    const bool blocked = spec.view == View::scheduler_blocked;
    const bool offcpu = spec.view == View::offcpu_hotspots || spec.view == View::offcpu_calltree;
    const bool scheduled = running || ready || blocked || offcpu;
    const bool scheduler_notices = spec.view == View::scheduler_wakeups || spec.view == View::scheduler_migrations;
    const bool disk_io = spec.view == View::disk_io;
    const bool file_io = spec.view == View::file_io;
    const bool usb_io = spec.view == View::usb_io;
    const bool usb_timeline = spec.view == View::timeline && spec.metric && timeline_is_usb(*spec.metric);
    const bool usb_finding = spec.view == View::findings && spec.rule && finding_is_usb(*spec.rule);
    const bool disk_timeline = spec.view == View::timeline && spec.metric &&
                               timeline_source_view(*spec.metric) == View::disk_io;
    const bool io = disk_io || file_io || usb_io;
    const bool grouped = !spec.group_by.empty();
    if (spec.duration_stats && (!grouped || !io || (disk_io && perf))) {
        return std::unexpected(
            "INVALID_ARGUMENT: duration_stats requires grouped I/O with duration support");
    }
    const bool weighted_tree = spec.view == View::cpu_calltree && calltree_sorts_by_period(spec.sort);
    const bool period_sort = group_sorts_by_period(spec);
    if (period_sort && (!perf || (spec.view != View::cpu_hotspots && !weighted_tree && !functions))) {
        return std::unexpected(
            "INVALID_ARGUMENT: period_desc requires a perf CPU ranking or call tree");
    }
    if ((weighted_tree || (functions && period_sort)) && filter.perf_event) {
        const auto *metric = capture.perf_metric(*filter.perf_event);
        if (!metric->samples || !metric->has_period()) {
            return std::unexpected("INVALID_FILTER: select a sampled perf event with periods from describe");
        }
    }
    if (const auto valid = validate_groups(capture, spec); !valid) {
        return std::unexpected(valid.error());
    }
    if (const auto valid = validate_projection(capture, spec); !valid) {
        return std::unexpected(valid.error());
    }
    if (grouped && (spec.all_properties || !spec.fields.empty())) {
        return std::unexpected("INVALID_ARGUMENT: grouped rows use group dimensions instead of event projection");
    }
    const bool grouped_time = std::ranges::any_of(spec.group_by, [](const auto &field) {
        return field.dimension == GroupDimension::time_bucket;
    });
    if (spec.view != View::timeline &&
        !query_sort_supported(capture, spec.view, spec.sort, grouped, grouped_time)) {
        return std::unexpected("INVALID_ARGUMENT: sort unavailable for this selection; see describe");
    }
    if ((!usb_io && !usb_timeline && !usb_finding && (filter.usb_device || filter.usb_pipe || filter.usb_provider ||
                     filter.usb_transfer || filter.usb_failed)) ||
        (!file_io && filter.file_operation) ||
        (!file_io && !file_timeline && !etw_path_finding && filter.path)) {
        return std::unexpected("INVALID_FILTER: USB filters require usb.io, a USB timeline metric or a USB finding; "
                               "operation requires file.io; path requires a file query or ETW diagnosis");
    }
    if ((!disk_io && !disk_timeline && filter.disk_device) || (!disk_io && filter.disk_operation)) {
        return std::unexpected("INVALID_FILTER: disk_device requires disk.io or a disk timeline metric; "
                               "disk_operation requires disk.io");
    }
    if ((!file_io && !file_timeline && !sync_finding && filter.file_status) ||
        (!disk_io && !disk_timeline && filter.disk_status)) {
        return std::unexpected("INVALID_FILTER: status selector requires a matching I/O view, timeline metric or file sync finding");
    }
    if (filter.path_exact && (perf || (!file_io && !file_timeline && !etw_path_finding) || filter.path_exact->empty() ||
                             filter.path_exact->size() > 4096 ||
                             filter.path_exact->find('\0') != std::string::npos)) {
        return std::unexpected("INVALID_FILTER: path_exact requires a recorded ETW file path of 1..4096 bytes");
    }
    if (filter.path && (filter.path->empty() || filter.path->size() > 1024 ||
                        filter.path->find('\0') != std::string::npos)) {
        return std::unexpected(
            "INVALID_FILTER: path must contain 1..1024 bytes");
    }
    if (filter.fd && (!syscall_view || *filter.fd > INT32_MAX)) {
        return std::unexpected("INVALID_FILTER: fd requires perf file.io or a perf file timeline metric "
                               "and a descriptor from 0 to 2147483647");
    }
    if ((spec.view != View::timeline && spec.metric) ||
        (spec.view != View::timeline && spec.view != View::findings &&
         !grouped_time && spec.bucket_ns)) {
        return std::unexpected("INVALID_ARGUMENT: metric requires timeline. "
                               "Bucket width requires timeline, findings or time_bucket");
    }
    if (spec.bucket_alignment && spec.view != View::timeline) {
        return std::unexpected("INVALID_ARGUMENT: bucket alignment requires timeline");
    }
    if (!spec.histogram_bounds.empty() && spec.view != View::timeline) {
        return std::unexpected("INVALID_ARGUMENT: histogram bounds require timeline");
    }
    if (spec.view != View::findings &&
        (spec.rule || spec.min_samples || (spec.threshold && spec.view != View::timeline))) {
        return std::unexpected("INVALID_ARGUMENT: rule, threshold and sample "
                               "minimum require findings");
    }
    if ((usb_io || usb_timeline || usb_finding) &&
        (filter.process || filter.thread || filter.pid || filter.tid)) {
        return std::unexpected(
            "INVALID_FILTER: USB transfers have no per-process attribution; query "
            "events with header_pid, inspect a dispatch, then filter usb.io "
            "by usb_device or usb_pipe");
    }
    if ((scheduled || disk_io || file_io || usb_io) &&
        (filter.provider || filter.header_pid || filter.header_tid ||
         filter.event_id || filter.level || filter.opcode || filter.sequence ||
         filter.sample_tid || (!file_io && filter.text) || filter.symbol ||
         filter.stack || filter.module || !filter.where.empty() ||
         !filter.search_fields.empty())) {
        return std::unexpected(
            "INVALID_FILTER: " + std::string(view_name(spec.view)) +
            (usb_io ? " accepts time, CPU, device, pipe, transfer and status "
                      "filters; see describe"
             : file_io
                 ? " accepts time, CPU, identity and operation filters; see describe"
                 : " accepts time, CPU and identity filters only"));
    }
    if (disk_io && !query_view_available(capture, spec.view)) {
        return std::unexpected(
            "VIEW_UNAVAILABLE: no decoded disk I/O completions");
    }
    if (file_io && !query_view_available(capture, spec.view)) {
        return std::unexpected(
            "VIEW_UNAVAILABLE: no decoded file read, write or sync requests; "
            "use an ETL or V5 index with FileIo events");
    }
    if (usb_io && !query_view_available(capture, spec.view)) {
        return std::unexpected("VIEW_UNAVAILABLE: no decoded UCX or USBPORT "
                               "transfer completions");
    }
    if (running && !query_view_available(capture, spec.view)) {
        return std::unexpected(
            capture.scheduler().limited()
                ? "VIEW_UNAVAILABLE: no bounded CSwitch intervals within the "
                  "retention budget"
                : "VIEW_UNAVAILABLE: no bounded CSwitch intervals");
    }
    if (ready && !query_view_available(capture, spec.view)) {
        return std::unexpected("VIEW_UNAVAILABLE: capture has no ReadyThread "
                               "or CSwitch Ready records");
    }
    if (blocked && !query_view_available(capture, spec.view)) {
        return std::unexpected("VIEW_UNAVAILABLE: no verified blocked switch-out and wakeup pairs");
    }
    if (offcpu && !query_view_available(capture, spec.view)) {
        return std::unexpected("VIEW_UNAVAILABLE: no complete off-CPU intervals with switch-out callchains");
    }
    if (scheduler_notices && !query_view_available(capture, spec.view)) {
        return std::unexpected("VIEW_UNAVAILABLE: capture lacks the Linux scheduler tracepoint catalog for this view");
    }
    if (scheduler_notices &&
        (filter.event_id || filter.sequence || filter.sample_tid || filter.text || filter.stack ||
         filter.module || filter.symbol || !filter.search_fields.empty() || !spec.fields.empty() ||
         spec.all_properties)) {
        return std::unexpected("INVALID_FILTER: use describe for scheduler tracepoint filters and inspect for event properties");
    }
    if (entity_view &&
        (filter.provider || filter.header_pid || filter.header_tid ||
         filter.cpu || filter.event_id || filter.level || filter.opcode ||
         filter.sequence || filter.sample_tid || filter.text || filter.symbol ||
         !filter.where.empty() || filter.stack ||
         (!module_view && filter.module) ||
         (spec.view != View::threads && (filter.thread || filter.tid)))) {
        return std::unexpected("INVALID_FILTER: entity views accept time and "
                               "identity filters only");
    }
    if (spec.view == View::stack &&
        (!filter.stack || filter.from_ns || filter.to_ns || filter.provider ||
         filter.header_pid || filter.header_tid || filter.cpu ||
         filter.event_id || filter.level || filter.opcode || filter.sequence ||
         filter.sample_tid || filter.text || !filter.where.empty() ||
         filter.process || filter.thread || filter.pid || filter.tid ||
         filter.module || filter.symbol)) {
        return std::unexpected(
            "INVALID_FILTER: the stack view accepts only a stack ID");
    }
    const auto *stack_path =
        filter.stack ? stacks.path(*filter.stack) : nullptr;
    if (filter.symbol && !valid_field(*filter.symbol)) {
        return std::unexpected("INVALID_FILTER: invalid symbol name");
    }
    if (filter.function_rva && (!cpu_view || !filter.module)) {
        return std::unexpected("INVALID_FILTER: function_rva requires a CPU view and a module instance");
    }
    if ((filter.symbol || filter.function_rva) && !capture.symbols()) {
        return std::unexpected("VIEW_UNAVAILABLE: local symbols are disabled");
    }
    if (filter.stack && !stack_path) {
        return std::unexpected(
            "STACK_NOT_FOUND: stack ID is absent from the capture");
    }
    if (filter.module && !capture.modules().by_id(*filter.module)) {
        return std::unexpected(
            "MODULE_NOT_FOUND: module ID is absent from the capture");
    }
    const auto &identities = capture.identities();
    if ((filter.process &&
         !identities.by_id(EntityKind::process, *filter.process)) ||
        (filter.thread &&
         !identities.by_id(EntityKind::thread, *filter.thread))) {
        return std::unexpected(
            "ENTITY_NOT_FOUND: identity is absent from the capture");
    }
    auto prefix = cursor_prefix(capture, spec);
    const auto offset = page_offset(spec.cursor, prefix);
    if (!offset) {
        return std::unexpected(offset.error());
    }
    QueryResult result{.items = {}, .offset = *offset, .cursor_prefix = prefix};
    result.items.reserve(spec.limit);
    const auto add_item = [&](const auto &item) {
        if (result.matched_items++ >= *offset &&
            result.items.size() < spec.limit) {
            result.items.emplace_back(item);
        }
    };
    const auto complete = [&]() -> Result<QueryResult> {
        if (*offset != 0 && *offset >= result.matched_items) {
            return std::unexpected("INVALID_CURSOR: position outside results");
        }
        return std::move(result);
    };

    if (spec.view == View::perf_metrics) {
        if (!query_view_available(capture, spec.view)) {
            return std::unexpected("VIEW_UNAVAILABLE: capture has no perf event attributes");
        }
        auto rest = filter;
        rest.text.reset();
        if (rest != EventFilter{}) {
            return std::unexpected("INVALID_FILTER: perf.metrics accepts text only");
        }
        const auto &metrics = capture.metadata().perf_metrics;
        for (std::size_t index = 0; index < metrics.size(); ++index) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            if (!filter.text || contains_text(metrics[index].name, *filter.text)) {
                add_item(PerfMetricRow{static_cast<std::uint32_t>(index + 1)});
            }
        }
        return complete();
    }
    if (offcpu) {
        if (const auto selected = populate_offcpu(capture, spec, result, stop); !selected) {
            return std::unexpected(selected.error());
        }
        return complete();
    }
    if (scheduler_notices) {
        Groups groups;
        for (const auto &event : select_time(capture.events(), filter)) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            const auto *metric = capture.perf_metric(event.source_event);
            const auto kind = metric ? scheduler_notice_kind(spec.view, *metric) : std::nullopt;
            if (!kind || !matches(event, filter)) {
                continue;
            }
            const auto payload = match_properties(capture, event, filter);
            result.undecidable_events += payload == PropertyMatch::unknown;
            if (payload != PropertyMatch::yes) {
                continue;
            }
            const auto row = decode_scheduler_notice(capture, event, *kind);
            if (!matches_operation(row, filter, result)) {
                continue;
            }
            if (grouped) {
                ++result.matched_events;
                if (const auto added = groups.add(group_key(spec, row), {.evidence = event.sequence}); !added) {
                    return std::unexpected(added.error());
                }
            } else {
                add_item(row);
            }
        }
        if (grouped) {
            if (const auto page = groups.page(capture, spec, result, stop); !page) {
                return std::unexpected(page.error());
            }
        }
        return complete();
    }

    if (spec.view == View::timeline) {
        if (const auto selected =
                populate_timeline(capture, spec, result, stop);
            !selected) {
            return std::unexpected(selected.error());
        }
        return complete();
    }
    if (spec.view == View::findings) {
        if (const auto selected =
                populate_findings(capture, spec, result, stop);
            !selected) {
            return std::unexpected(selected.error());
        }
        return complete();
    }
    if (spec.view == View::diagnose) {
        if (const auto diagnosis = populate_diagnosis(capture, spec, result, stop); !diagnosis) {
            return std::unexpected(diagnosis.error());
        }
        return complete();
    }
    if (spec.view == View::stack) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        for (std::size_t index = 0; index < stack_path->frames.size();
             ++index) {
            add_item(StackFrameRow{stack_path->frames[index], index});
        }
        return complete();
    }

    if (usb_io) {
        std::vector<const UsbOperation *> ranked;
        Groups groups;
        const auto operations = capture.usb().operations();
        const auto from = filter.from_ns.value_or(0);
        const auto to = filter.to_ns.value_or(unknown_time);
        const auto time = [](const UsbOperation &row) {
            return row.completed.ns;
        };
        for (auto it = std::ranges::lower_bound(operations, from, {}, time);
             it != operations.end() && time(*it) < to; ++it) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            const auto failed = usb_failed(*it);
            if (!matches_usb_filters(*it, failed, filter, result)) {
                continue;
            }
            auto &summary = result.usb_summary;
            summary.paired += it->requested_bytes.has_value();
            summary.known_transfers += it->transferred_bytes.has_value();
            summary.requested_bytes += it->requested_bytes.value_or(0);
            summary.transferred_bytes += it->transferred_bytes.value_or(0);
            summary.failed += failed;
            ++result.selected_operations;
            if (grouped) {
                const auto status = failed ? IoStatus::failed : IoStatus::success;
                if (const auto added = observe_io_group(groups, group_key(spec, *it, status), *it, status); !added) {
                    return std::unexpected(added.error());
                }
            } else if (ranked_io(spec.sort)) {
                ranked.push_back(&*it);
            } else {
                add_item(*it);
            }
        }
        if (grouped) {
            if (const auto page = groups.page(capture, spec, result, stop); !page) {
                return std::unexpected(page.error());
            }
        } else if (ranked_io(spec.sort)) {
            page_ranked_io(ranked, spec, result);
        }
        return complete();
    }
    if (scheduled || disk_io || file_io) {
        const auto from = filter.from_ns.value_or(0);
        const auto to = filter.to_ns.value_or(unknown_time);
        const auto matches_identity = [&](const auto &row) {
            return matches_operation(row, filter, result);
        };
        if (file_io) {
            const auto &files = capture.files();
            const auto operations = files.operations();
            const auto time = [](const FileOperation &row) {
                return row.started.ns;
            };
            const auto first =
                std::ranges::lower_bound(operations, from, {}, time);
            const auto last = std::ranges::lower_bound(
                std::ranges::subrange(first, operations.end()), to, {}, time);
            if (!grouped && !ranked_io(spec.sort) && !filter.path && !filter.path_exact &&
                !filter.file_operation && !filter.file_status && !filter.text && !filter.cpu &&
                !filter.tid && !filter.pid && !filter.thread &&
                !filter.process && !filter.perf_event && !filter.fd) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                result.matched_items = static_cast<std::size_t>(last - first);
                result.selected_operations = result.matched_items;
                result.file_summary = files.summarize(
                    static_cast<std::size_t>(first - operations.begin()),
                    static_cast<std::size_t>(last - operations.begin()));
                if (*offset < result.matched_items) {
                    const auto count =
                        std::min(spec.limit, result.matched_items - *offset);
                    // Both values are bounded by last - first for this range.
                    using Difference = std::iter_difference_t<decltype(first)>;
                    const auto page = first + static_cast<Difference>(*offset);
                    result.items.insert(result.items.end(), page,
                                        page + static_cast<Difference>(count));
                }
                return complete();
            }
            std::vector<const FileOperation *> ranked;
            Groups groups;
            for (auto it = first; it != last; ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if ((filter.file_operation && *filter.file_operation != it->kind) ||
                    !matches_file_filters(files, *it, filter, result)) {
                    continue;
                }
                result.file_summary.count(*it);
                ++result.selected_operations;
                if (grouped) {
                    const auto status = io_status(*it);
                    if (const auto added = observe_io_group(groups, group_key(files, spec, *it, status),
                                                             *it, status); !added) {
                        return std::unexpected(added.error());
                    }
                } else if (ranked_io(spec.sort)) {
                    ranked.push_back(&*it);
                } else {
                    add_item(*it);
                }
            }
            if (grouped) {
                if (const auto page = groups.page(capture, spec, result, stop); !page) {
                    return std::unexpected(page.error());
                }
            } else if (ranked_io(spec.sort)) {
                page_ranked_io(ranked, spec, result);
            }
            return complete();
        }
        if (disk_io) {
            std::vector<const DiskOperation *> ranked;
            Groups groups;
            const auto operations = capture.disk().operations();
            const auto time = [](const DiskOperation &row) {
                return row.completed.ns;
            };
            for (auto it = std::ranges::lower_bound(operations, from, {}, time);
                 it != operations.end() && time(*it) < to; ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if (!matches_disk_filters(*it, filter, result)) {
                    continue;
                }
                result.disk_summary.paired += it->started.ns != unknown_time;
                if (it->has_transfer && it->kind == DiskOperationKind::read) {
                    result.disk_summary.read_bytes += it->bytes;
                    ++result.disk_summary.known_transfers;
                } else if (it->has_transfer && it->kind == DiskOperationKind::write) {
                    result.disk_summary.written_bytes += it->bytes;
                    ++result.disk_summary.known_transfers;
                }
                if (it->has_completion_status()) {
                    ++result.disk_summary.known_status;
                    result.disk_summary.failed += it->completion_error != 0;
                }
                ++result.selected_operations;
                if (grouped) {
                    const auto status = io_status(*it);
                    if (const auto added = observe_io_group(groups, group_key(spec, *it, status), *it, status); !added) {
                        return std::unexpected(added.error());
                    }
                } else if (ranked_io(spec.sort)) {
                    ranked.push_back(&*it);
                } else {
                    add_item(*it);
                }
            }
            if (grouped) {
                if (const auto page = groups.page(capture, spec, result, stop); !page) {
                    return std::unexpected(page.error());
                }
            } else if (ranked_io(spec.sort)) {
                page_ranked_io(ranked, spec, result);
            }
            return complete();
        }
        if (blocked) {
            const auto intervals = capture.scheduler().blocked_intervals();
            const auto time = [](const ScheduledInterval &row) { return row.last.ns; };
            std::vector<const ScheduledInterval *> ranked;
            for (auto it = std::ranges::lower_bound(intervals, from, {}, time);
                 it != intervals.end() && time(*it) < to; ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if (matches_identity(*it)) {
                    if (spec.sort == QuerySort::duration_desc) {
                        ranked.push_back(&*it);
                    } else {
                        add_item(*it);
                    }
                }
            }
            if (spec.sort == QuerySort::duration_desc) {
                result.matched_items = ranked.size();
                const auto first = std::min(result.offset, ranked.size());
                const auto last = first + std::min(spec.limit, ranked.size() - first);
                std::partial_sort(ranked.begin(), ranked.begin() + static_cast<std::ptrdiff_t>(last),
                                  ranked.end(), [](const auto *lhs, const auto *rhs) {
                    const auto a = lhs->last.ns - lhs->first.ns;
                    const auto b = rhs->last.ns - rhs->first.ns;
                    return a != b ? a > b : lhs->last < rhs->last;
                });
                for (auto i = first; i < last; ++i) {
                    result.items.emplace_back(*ranked[i]);
                }
            }
            return complete();
        }
        if (ready) {
            const bool ranked = spec.sort == QuerySort::duration_desc;
            std::vector<ReadyObservation> durations;
            ReadySummary summary;
            const auto intervals = capture.scheduler().ready_intervals();
            const auto time = [](const ReadyInterval &row) {
                return row.latency.last.ns;
            };
            const auto first =
                std::ranges::lower_bound(intervals, from, {}, time);
            for (auto it = first; it != intervals.end() && time(*it) < to;
                 ++it) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if (!matches_identity(it->latency)) {
                    continue;
                }
                const auto ns = it->latency.last.ns - it->latency.first.ns;
                durations.push_back(
                    {ns, static_cast<std::size_t>(it - intervals.begin())});
                if (ns > std::numeric_limits<std::uint64_t>::max() -
                             summary.total_ns) {
                    summary.total_overflow = true;
                } else {
                    summary.total_ns += ns;
                }
                if (!ranked) {
                    add_item(*it);
                }
            }
            if (!durations.empty()) {
                const auto ranks = ready_ranks(durations);
                const auto &p99 = intervals[ranks.p99.index].latency;
                summary.p50_ns = ranks.p50;
                summary.p95_ns = ranks.p95;
                summary.p99_ns = ranks.p99.ns;
                summary.max_ns = ranks.max;
                summary.p99_first_evidence = p99.first.sequence;
                summary.p99_last_evidence = p99.last.sequence;
                result.ready_summary = summary;
            }
            if (ranked) {
                result.matched_items = durations.size();
                const auto first_rank = std::min(result.offset, durations.size());
                const auto last_rank = first_rank + std::min(spec.limit, durations.size() - first_rank);
                std::partial_sort(durations.begin(), durations.begin() + static_cast<std::ptrdiff_t>(last_rank),
                                  durations.end(), [](const auto &a, const auto &b) {
                    return a.ns != b.ns ? a.ns > b.ns : a.index < b.index;
                });
                for (auto rank = first_rank; rank < last_rank; ++rank) {
                    result.items.emplace_back(intervals[durations[rank].index]);
                }
            }
            return complete();
        }
        for (auto row : capture.scheduler().intervals()) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            if (row.first.ns >= to) {
                break;
            }
            if (row.last.ns <= from || !matches_identity(row)) {
                continue;
            }
            row.first.ns = std::max(row.first.ns, from);
            row.last.ns = std::min(row.last.ns, to);
            add_item(row);
        }
        return complete();
    }

    if (module_view) {
        std::uint32_t id = 0;
        for (const auto &module : capture.modules().modules()) {
            ++id;
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            const auto start = module.image.time.ns;
            if (matches_value(id, filter.module) &&
                matches_value(module.process, filter.process) &&
                matches_value(module.image.pid, filter.pid) &&
                (!filter.to_ns || start < *filter.to_ns) &&
                (!filter.from_ns || !module.end ||
                 module.end->ns >= *filter.from_ns)) {
                add_item(ModuleRow{id});
            }
        }
        return complete();
    }
    if (entity_view) {
        const auto kind = spec.view == View::processes ? EntityKind::process
                                                       : EntityKind::thread;
        std::uint32_t id = 0;
        for (const auto &instance : identities.lifetimes(kind)) {
            ++id;
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            if (!overlaps(instance, filter)) {
                continue;
            }
            if (kind == EntityKind::process) {
                if (!matches_value(id, filter.process) ||
                    !matches_value(instance.os_id, filter.pid)) {
                    continue;
                }
            } else if (!matches_value(id, filter.thread) ||
                       !matches_value(instance.os_id, filter.tid) ||
                       !matches_value(instance.owner_pid, filter.pid) ||
                       !matches_value(instance.owner_instance,
                                      filter.process)) {
                continue;
            }
            add_item(EntityRow{kind, id});
        }
        return complete();
    }

    const bool newest_first = spec.view == View::events && !grouped && spec.sort == QuerySort::time_desc;
    const EventCandidates candidates(capture, filter,
                                     cpu_view || filter.sample_tid ||
                                         filter.stack || filter.module ||
                                         filter.symbol, newest_first);
    if (spec.view == View::events && !grouped && time_only(filter)) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        result.matched_items = candidates.size();
        result.matched_events = candidates.size();
        result.matched_samples = candidates.sample_count();
        for (auto pos = *offset;
             pos < candidates.size() && result.items.size() < spec.limit;
             ++pos) {
            result.items.emplace_back(candidates[pos]);
        }
        return complete();
    }
    if (spec.view == View::events && !grouped && cache && !filter.sequence &&
        candidates.size() <= max_cached_candidates) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        if (cache->capture_ != &capture ||
            cache->revision_ != capture.revision() ||
            cache->filter_ != filter || cache->newest_first_ != newest_first) {
            EventPageCache prepared;
            prepared.capture_ = &capture;
            prepared.revision_ = capture.revision();
            prepared.filter_ = filter;
            prepared.newest_first_ = newest_first;
            prepared.matches_.resize((candidates.size() + bits_per_word - 1) /
                                     bits_per_word);
            constexpr auto block_size = bits_per_word * words_per_block;
            prepared.block_ranks_.reserve((candidates.size() + block_size - 1) /
                                          block_size);
            auto &summary = prepared.summary_;
            for (std::size_t index = 0; index < candidates.size(); ++index) {
                if (index % block_size == 0) {
                    if (stop.stop_requested()) {
                        return std::unexpected("CANCELLED: query cancelled");
                    }
                    prepared.block_ranks_.push_back(summary.matched_items);
                }
                const auto &event = candidates[index];
                if (selects_event(capture, event, filter, summary)) {
                    const auto word = index / bits_per_word;
                    const auto bit = index % bits_per_word;
                    prepared.matches_[word] |= std::uint64_t{1} << bit;
                    ++summary.matched_items;
                    summary.matched_samples +=
                        event.profile_state == ProfileState::decoded;
                }
            }
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            summary.matched_events = summary.matched_items;
            *cache = std::move(prepared);
        }
        result.matched_items = cache->summary_.matched_items;
        result.matched_events = cache->summary_.matched_events;
        result.matched_samples = cache->summary_.matched_samples;
        result.unresolved_context_events =
            cache->summary_.unresolved_context_events;
        result.undecidable_events = cache->summary_.undecidable_events;
        append_event_page(candidates, cache->matches_, cache->block_ranks_,
                          spec.limit, result);
        return complete();
    }

    std::map<ProviderId, std::size_t> providers;
    std::map<std::pair<std::uint32_t, std::uint64_t>, HotspotRow> hotspots;
    std::map<std::tuple<StackScope, SymbolAddress, std::uint64_t, bool>,
             FunctionRow>
        function_counts;
    std::map<std::uint32_t, PathSamples> frequencies;
    Groups groups;
    LifetimeIndex::LookupCache lifetime_cache;
    std::size_t stack_hint = 0;
    const auto add_period = [&](std::optional<std::uint64_t> period) -> Result<void> {
        if (period && *period > UINT64_MAX - result.selected_period) {
            return std::unexpected("VALUE_OVERFLOW: selected perf periods exceed uint64");
        }
        result.selected_period += period.value_or(0);
        result.known_period_samples += period.has_value();
        return {};
    };
    const auto consume = [&](const Event &event) -> Result<void> {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        if (!selects_event(capture, event, filter, result)) {
            return {};
        }
        ++result.matched_events;
        const SampleStack *link = nullptr;
        if (event.profile_state == ProfileState::decoded) {
            ++result.matched_samples;
            if (cpu_view && !visitor) {
                link = stacks.for_sample(event.sequence, stack_hint);
                if (link) {
                    ++result.samples_with_stacks;
                    result.fragment_samples += link->fragment;
                }
            }
        }
        if (visitor) {
            return (*visitor)(event);
        }
        if (grouped) {
            const auto period = cpu_view && !mixed_perf_samples
                                    ? capture.perf_period(event) : std::nullopt;
            if (const auto added = add_period(period); !added) {
                return std::unexpected(added.error());
            }
            bool has_source_line = false;
            GroupValue distinct;
            auto *selected = spec.distinct_by ? &distinct : nullptr;
            const auto key = group_key(capture, spec, event, &lifetime_cache, &has_source_line, selected);
            return groups.add(key, {.evidence = event.sequence, .period = period, .has_source_line = has_source_line},
                              selected);
        }
        if (spec.view == View::events) {
            add_item(event);
        } else if (spec.view == View::providers) {
            ++providers[event.provider];
            if (providers.size() > max_group_count) {
                return std::unexpected(
                    "BUDGET_EXCEEDED: too many distinct providers");
            }
        } else if (functions) {
            const auto ip = event.sample.instruction_pointer;
            auto location = capture.symbol_address(event, ip);
            const auto &index = capture.symbols();
            const auto *symbol = index ? index->at(location) : nullptr;
            StackScope scope{};
            if (const auto *image = capture.modules().by_id(location.module)) {
                scope.process = image->process;
            } else {
                const auto ctx = capture.context(event);
                scope = {ctx.process, ctx.process ? 0 : ctx.thread,
                         (ctx.process || ctx.thread) ? 0 : event.sequence};
            }
            if (symbol) {
                location.rva = symbol->function_rva;
                ++result.samples_with_symbols;
            }
            const auto key = std::tuple{
                scope, location, location.module ? 0 : ip, symbol != nullptr};
            auto entry =
                function_counts
                    .try_emplace(key, FunctionRow{scope, location, ip, 0,
                                                  event.sequence,
                                                  link ? link->stack : 0,
                                                  symbol != nullptr})
                    .first;
            if (function_counts.size() > max_group_count) {
                return std::unexpected("BUDGET_EXCEEDED: too many distinct "
                                       "sampled functions or addresses");
            }
            auto &row = entry->second;
            ++row.count;
            row.samples_with_source_lines += symbol && !symbol->file.empty() && symbol->line != 0;
            const auto period = period_sort ? capture.perf_period(event) : std::nullopt;
            const bool known = period.has_value();
            const bool had_period = row.period.has_value();
            if (known) {
                if (const auto added = add_period(period); !added) {
                    return std::unexpected(added.error());
                }
                row.period = row.period.value_or(0) + *period;
                ++row.known_periods;
            }
            if ((known && !had_period) || (link && row.stack == 0 && (!had_period || known))) {
                row.ip = ip;
                row.evidence = event.sequence;
                row.stack = link ? link->stack : 0;
            }
        } else if (spec.view == View::cpu_hotspots) {
            const auto key = std::pair{event.sample.thread_id,
                                       event.sample.instruction_pointer};
            auto entry =
                hotspots
                    .try_emplace(key, HotspotRow{.sample = event.sample,
                                                 .evidence = event.sequence})
                    .first;
            if (hotspots.size() > max_group_count) {
                return std::unexpected("BUDGET_EXCEEDED: too many distinct "
                                       "sampled thread/address pairs");
            }
            ++entry->second.count;
            if (const auto period = capture.perf_period(event)) {
                if (const auto added = add_period(period); !added) {
                    return std::unexpected(added.error());
                }
                entry->second.period =
                    entry->second.period.value_or(0) + *period;
            }
            if (link && entry->second.stack == 0) {
                entry->second.evidence = event.sequence;
                entry->second.stack = link->stack;
            }
        } else if (spec.view == View::cpu_calltree && link) {
            auto &frequency =
                frequencies
                    .try_emplace(link->stack,
                                 PathSamples{.stack = link->stack,
                                             .first_sample = event.sequence})
                    .first->second;
            ++frequency.count;
            if (weighted_tree) {
                const auto period = capture.perf_period(event);
                if (const auto added = add_period(period); !added) {
                    return std::unexpected(added.error());
                }
                if (period && frequency.period.known == 0) {
                    frequency.first_period_sample = event.sequence;
                }
                frequency.period.sum += period.value_or(0);
                frequency.period.known += period.has_value();
            }
        }
        return {};
    };
    for (std::size_t index = 0; index < candidates.size(); ++index) {
        if (const auto consumed = consume(candidates[index]); !consumed) {
            return std::unexpected(consumed.error());
        }
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: query cancelled");
    }
    if (visitor) {
        return complete();
    }
    if (grouped) {
        if (const auto page = groups.page(capture, spec, result, stop); !page) {
            return std::unexpected(page.error());
        }
    } else if (spec.view == View::overview) {
        add_item(result.matched_events);
    } else if (spec.view == View::cpu_calltree) {
        std::vector<PathSamples> paths;
        paths.reserve(frequencies.size());
        for (const auto &entry : frequencies) {
            paths.push_back(entry.second);
        }
        const auto tree = build_calltree(stacks, paths, spec.max_depth, stop, spec.sort);
        if (!tree) {
            return std::unexpected(tree.error());
        }
        result.depth_limited_samples = tree->depth_limited_samples;
        for (const auto &row : tree->rows) {
            add_item(row);
        }
    } else if (functions) {
        std::vector<const FunctionRow *> ranked;
        ranked.reserve(function_counts.size());
        const auto before = [period_sort](const FunctionRow &left, const FunctionRow &right) {
            if (period_sort && left.period != right.period) {
                return left.period > right.period;
            }
            return left.count > right.count;
        };
        for (const auto &entry : function_counts) {
            const auto &function = entry.second;
            ranked.push_back(&function);
            if (function.resolved && (!result.leading_resolved_function ||
                before(function, *result.leading_resolved_function))) {
                result.leading_resolved_function = function;
            }
        }
        std::ranges::stable_sort(ranked, [&](const auto *left, const auto *right) {
            return before(*left, *right);
        });
        for (const auto *row : ranked) {
            add_item(*row);
        }
    } else if (spec.view == View::cpu_hotspots) {
        std::vector<const HotspotRow *> ranked;
        ranked.reserve(hotspots.size());
        for (const auto &[key, row] : hotspots) {
            ranked.push_back(&row);
        }
        page_ranked(ranked, spec.limit, result, [&](const auto *left, const auto *right) {
            if (period_sort && left->period != right->period) {
                return left->period > right->period;
            }
            if (left->count != right->count) {
                return left->count > right->count;
            }
            return std::tie(left->sample.thread_id,
                            left->sample.instruction_pointer) <
                   std::tie(right->sample.thread_id,
                            right->sample.instruction_pointer);
        });
    } else {
        for (const auto &[provider, count] : providers) {
            add_item(ProviderRow{.provider = provider, .count = count});
        }
    }
    return complete();
}

Result<QueryResult> visit_samples(const CaptureSnapshot &capture,
                                  const EventFilter &filter,
                                  const SampleVisitor &visitor,
                                  std::stop_token stop) {
    QuerySpec spec{};
    spec.view = View::cpu_hotspots;
    spec.filter = filter;
    return QueryExecution::run(capture, spec, stop, nullptr, &visitor);
}

} // namespace etl2md
