#include "markdown_parts.hpp"
#include "../query/calltree.hpp"
#include "../query/capabilities.hpp"
#include "../query/grouping.hpp"
#include "../query/projection.hpp"
#include "page_budget.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>

namespace etl2md {
namespace markdown {

static std::string_view sampled_period_unit(const CaptureSnapshot &capture, const EventFilter &filter) {
    if (filter.perf_event) {
        if (const auto *metric = capture.perf_metric(*filter.perf_event)) {
            return metric->period_unit();
        }
    }
    const auto &metrics = capture.metadata().perf_metrics;
    const auto sampled = std::ranges::find_if(metrics, [](const auto &metric) { return metric.samples != 0; });
    return sampled == metrics.end() ? "N/A" : sampled->period_unit();
}

void append_histogram_bounds(std::string &text, std::span<const std::uint64_t> bounds) {
    text += "Histogram upper bounds (inclusive, in metric units): ";
    for (std::size_t index = 0; index < bounds.size(); ++index) {
        if (index != 0) {
            text += ", ";
        }
        append_number(text, bounds[index]);
    }
    text += ". Counts follow those bounds, then values above the final bound.\n";
}

void append_histogram_counts(std::string &text, std::span<const std::uint64_t> counts) {
    text += " | ";
    if (counts.empty()) {
        text += "N/A";
        return;
    }
    for (std::size_t index = 0; index < counts.size(); ++index) {
        if (index != 0) {
            text += " / ";
        }
        append_number(text, counts[index]);
    }
}

void append_statistic(std::string &text, double value) {
    char buffer[96];
    auto end = std::to_chars(buffer, buffer + sizeof(buffer), value,
                             std::chars_format::fixed, 3)
                   .ptr;
    while (end != buffer && end[-1] == '0') {
        --end;
    }
    if (end != buffer && end[-1] == '.') {
        --end;
    }
    text.append(buffer, end);
}

void append_escaped(std::string &text, std::string_view value) {
    for (const auto byte : value) {
        const auto ch = static_cast<unsigned char>(byte);
        if (ch < 32 || ch == 127) {
            constexpr std::string_view hex = "0123456789abcdef";
            text += "\\x";
            text += hex[ch >> 4];
            text += hex[ch & 15];
        } else if (std::string_view("&<>|\\`*_[]~").find(byte) !=
                   std::string_view::npos) {
            text += "&#";
            append_number(text, ch);
            text += ';';
        } else {
            text += byte;
        }
    }
}

void append_property(std::string &text, const PropertyValue &property) {
    std::visit(
        [&](const auto &value) {
            using Value = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<Value, std::string>) {
                append_escaped(text, value);
            } else if constexpr (std::is_same_v<Value, bool>) {
                text += value ? "true" : "false";
            } else {
                append_number(text, value);
            }
        },
        property);
}

void append_identity(std::string &text, char prefix, std::uint64_t id) {
    if (id == 0) {
        text += "N/A";
    } else {
        text += prefix;
        append_number(text, id);
    }
}

void format_footer(std::string &text, std::string &cursor, std::size_t matched,
                   std::size_t offset, std::size_t count,
                   std::string_view cursor_prefix) {
    const auto position = offset + count;
    cursor.clear();
    if (position < matched) {
        cursor = cursor_prefix;
        append_number(cursor, position);
    }
    text = "\nMatched: ";
    append_number(text, matched);
    text += " | Returned: ";
    append_number(text, count);
    if (cursor.empty()) {
        text += " | Has more: false\n";
    } else {
        text += " | Has more: true\nNext cursor: ";
        text += cursor;
        text += '\n';
    }
}

bool append_filters(std::string &text, const EventFilter &filter) {
    text += "\nFilters:";
    const auto append_filter = [&](std::string_view name, const auto &value) {
        if (value) {
            text += ' ';
            text += name;
            text += '=';
            append_number(text, *value);
        }
    };
    const auto filters_start = text.size();
    append_filter("from_ns", filter.from_ns);
    append_filter("to_ns", filter.to_ns);
    append_filter("header_pid", filter.header_pid);
    append_filter("header_tid", filter.header_tid);
    append_filter("sample_tid", filter.sample_tid);
    append_filter("cpu", filter.cpu);
    append_filter("event_id", filter.event_id);
    append_filter("perf_event", filter.perf_event);
    append_filter("level", filter.level);
    append_filter("opcode", filter.opcode);
    append_filter("sequence", filter.sequence);
    append_filter("pid", filter.pid);
    append_filter("tid", filter.tid);
    append_filter("disk_device", filter.disk_device);
    if (filter.disk_operation) {
        text += " disk_operation=";
        text += disk_operation_name(*filter.disk_operation);
    }
    if (filter.disk_status) {
        text += " disk_status=";
        text += io_status_name(*filter.disk_status);
    }
    append_filter("usb_device", filter.usb_device);
    append_filter("usb_pipe", filter.usb_pipe);
    if (filter.usb_provider) {
        text += " usb_provider=";
        text += usb_provider_name(*filter.usb_provider);
    }
    append_filter("fd", filter.fd);
    if (filter.usb_transfer) {
        text += " usb_transfer=";
        text += usb_transfer_name(*filter.usb_transfer);
    }
    if (filter.usb_failed) {
        text +=
            *filter.usb_failed ? " usb_status=failed" : " usb_status=success";
    }
    if (filter.file_operation) {
        text += " operation=";
        text += file_operation_name(*filter.file_operation);
    }
    if (filter.file_status) {
        text += " file_status=";
        text += io_status_name(*filter.file_status);
    }
    if (filter.path) {
        text += " path=\"";
        append_escaped(text, *filter.path);
        text += '"';
    }
    if (filter.path_exact) {
        text += " path_exact=\"";
        append_escaped(text, *filter.path_exact);
        text += '"';
    }
    if (filter.process) {
        text += " process=";
        append_identity(text, 'P', *filter.process);
    }
    if (filter.thread) {
        text += " thread=";
        append_identity(text, 'T', *filter.thread);
    }
    if (filter.stack) {
        text += " stack=";
        append_identity(text, 'S', *filter.stack);
    }
    if (filter.module) {
        text += " module=";
        append_identity(text, 'M', *filter.module);
    }
    if (filter.symbol) {
        text += " symbol=\"";
        append_escaped(text, *filter.symbol);
        text += '"';
    }
    append_filter("function_rva", filter.function_rva);
    if (filter.provider) {
        text += " provider=" + provider_text(*filter.provider);
    }
    if (filter.text) {
        text += " text=\"";
        append_escaped(text, *filter.text);
        text += '"';
        for (const auto &field : filter.search_fields) {
            text += " search_field=";
            append_escaped(text, field);
        }
    }
    for (const auto &predicate : filter.where) {
        text += " where ";
        append_escaped(text, predicate.field);
        text += ' ';
        text += property_operator_name(predicate.op);
        if (predicate.value) {
            text += ' ';
            append_property(text, *predicate.value);
        }
    }
    return text.size() != filters_start;
}

void append_projection_header(std::string &text, const QuerySpec &spec) {
    if (std::ranges::find(spec.metrics, QueryMeasure::share) != spec.metrics.end()) {
        text += "\nShare is relative to the full selection by ";
        text += coverage_measure_name(spec.coverage.measure());
        text += ".\n";
    }
    const bool timeline = spec.view == View::timeline;
    std::string separators = "|";
    text += "\n|";
    if (timeline) {
        text += " Start (ns) | End (ns) |";
        separators += "---:|---:|";
    }
    if (!spec.group_by.empty()) {
        text += " Group |";
        separators += "---|";
    }
    for (const auto measure : spec.metrics) {
        text += ' ';
        text += projection_label(measure, spec);
        text += " |";
        separators += "---:|";
    }
    for (const auto component : projection_components(spec)) {
        if (component) {
            text += ' ';
            text += projection_label(*component, spec);
            text += " |";
            separators += "---:|";
        }
    }
    if (timeline && !spec.histogram_bounds.empty()) {
        text += " Histogram counts |";
        separators += "---:|";
    }
    if (timeline && spec.metric &&
        timeline_has_evidence_pair(*spec.metric)) {
        text += spec.metric == TimelineMetric::dxgi_present_interval_ns ? " Previous Present |"
              : spec.metric == TimelineMetric::dxgkrnl_render_dma_ns ? " DMA start |"
              : spec.metric == TimelineMetric::usb_transfer_ns ? " Dispatch evidence |"
              : timeline_is_usb_cadence(*spec.metric) ? " Previous completion |"
              : spec.metric == TimelineMetric::scheduler_busy_ns ? " Switch-in evidence |"
              : spec.metric == TimelineMetric::ready_ns ? " Ready evidence |" : " Request evidence |";
        separators += "---|";
    }
    text += " Evidence |\n";
    text += separators;
    text += "---|\n";
}

void append_histogram_counts(std::string &row, const TimelineRow &bucket) {
    if (bucket.histogram_counts.empty()) {
        return;
    }
    markdown::append_histogram_counts(row, bucket.outside_scheduler_retention
                                               ? std::span<const std::uint64_t>{} : bucket.histogram_counts);
}

void append_projection_cell(std::string &row, ProjectedMetric value) {
    row += " | ";
    if (const auto *integer = std::get_if<std::uint64_t>(&value)) {
        append_number(row, *integer);
    } else if (const auto *decimal = std::get_if<double>(&value)) {
        append_statistic(row, *decimal);
    } else {
        row += std::get<MetricAbsent>(value) == MetricAbsent::overflow ? "Overflow" : "N/A";
    }
}

void append_file_io_table(std::string &text, bool perf) {
    if (perf) {
        text += "\n\n| Start (ns) | Operation | Requested bytes | Returned "
                "bytes | End (ns) | Elapsed (ns) | Errno | CPU | Issuing "
                "TID | PID | Thread | Process | FD | Entry evidence | Exit "
                "evidence |\n"
                "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|"
                "---:|---|---|\n";
    } else {
        text += "\n\n| Start (ns) | Operation | Requested bytes | Transferred "
                "bytes | End (ns) | Elapsed (ns) | NTSTATUS | CPU | Issuing TID | PID "
                "| Thread | Process | Path | Path evidence | Start evidence | Completion "
                "evidence |\n"
                "|---:|---|---:|---:|---:|---:|---|---:|---:|---:|---|---|---|"
                "---|---|---|\n";
    }
}

void append_io_group_table(std::string &text, const QuerySpec &spec) {
    if (!spec.metrics.empty()) {
        append_projection_header(text, spec);
        return;
    }
    const bool duration_stats = group_needs_duration_stats(spec);
    if (duration_stats) {
        text += "\nDuration statistics use known durations only. Variance is "
                "population variance (ns²). An overflowing sum is marked Overflow.";
    }
    text += "\n\n| Group | Operations | Known status | Failures | Known bytes | "
            "Observed bytes | Known durations | p50 (ns) | p95 (ns) | p99 (ns) | "
            "Max (ns) | P99 evidence | Max evidence |";
    if (duration_stats) {
        text += " Missing durations | Sum (ns) | Min (ns) | Mean (ns) | "
                "Variance (ns²) | Stddev (ns) | p90 (ns) | p99.9 (ns) | "
                "Min evidence | P90 evidence | P99.9 evidence |";
    }
    text += "\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|";
    if (duration_stats) {
        text += "---:|---:|---:|---:|---:|---:|---:|---:|---|---|---|";
    }
    text += '\n';
}

} // namespace markdown

using namespace markdown;

namespace {

void append_symbol(std::string &text, std::string_view name) {
    // Preserve the literal template spelling without expanding each operator
    // or underscore into a numeric entity. A pipe can split a Markdown table
    // cell even inside a code span.
    const bool code_span = name.find_first_of("<>") != std::string_view::npos &&
        name.find_first_of("`|") == std::string_view::npos &&
        name.front() != ' ' && name.back() != ' ' &&
        std::ranges::none_of(name, [](unsigned char ch) { return ch < 32 || ch == 127; });
    if (code_span) {
        text += '`';
        text += name;
        text += '`';
    } else {
        append_escaped(text, name);
    }
}

std::string_view payload_name(PayloadState state) {
    switch (state) {
    case PayloadState::opaque:
        return "opaque";
    case PayloadState::no_payload:
        return "empty";
    case PayloadState::partial:
        return "partial";
    case PayloadState::decoded:
        return "decoded";
    case PayloadState::budget_exceeded:
        return "budget";
    case PayloadState::specialized:
        return "sample";
    }
    return {};
}

void append_scope(std::string &text, const StackScope &scope) {
    if (scope.process) {
        append_identity(text, 'P', scope.process);
    } else if (scope.thread) {
        append_identity(text, 'T', scope.thread);
    } else {
        append_identity(text, 'E', scope.sample);
    }
}

std::string_view transition_name(Transition transition) {
    switch (transition) {
    case Transition::unknown:
        return "unknown";
    case Transition::start:
        return "start";
    case Transition::end:
        return "end-only";
    case Transition::rundown_start:
        return "rundown-start";
    case Transition::rundown_end:
        return "rundown-end-only";
    }
    return "unknown";
}

void append_time(std::string &text, std::uint64_t value) {
    if (value == unknown_time) {
        text += "N/A";
    } else {
        append_number(text, value);
    }
}

void append_address(std::string &text, std::uint64_t value) {
    char buffer[16];
    const auto result =
        std::to_chars(buffer, buffer + sizeof(buffer), value, 16);
    text += "0x";
    text.append(buffer, result.ptr);
}

void append_percentage(std::string &text, std::uint32_t bps) {
    append_number(text, bps / 100U);
    text += '.';
    if (bps % 100U < 10U) {
        text += '0';
    }
    append_number(text, bps % 100U);
    text += '%';
}

void append_source(std::string &text, const ResolvedSymbol *symbol) {
    if (symbol && symbol->line != 0) {
        append_escaped(text, symbol->file);
        text += ':';
        append_number(text, symbol->line);
    } else {
        text += "N/A";
    }
    if (symbol) {
        for (const auto &frame : symbol->inlines) {
            text += ", inline ";
            append_symbol(text, frame.name);
            if (frame.line != 0) {
                text += " at ";
                append_escaped(text, frame.file);
                text += ':';
                append_number(text, frame.line);
            }
        }
    }
}

void append_offcpu_source(std::string &text, const ResolvedSymbol *symbol) {
    if (symbol && !symbol->outer_file.empty() && symbol->outer_line != 0) {
        append_escaped(text, symbol->outer_file);
        text += ':';
        append_number(text, symbol->outer_line);
    } else {
        append_source(text, symbol);
    }
}

void append_blocked_coverage(std::string &text, const SchedulerIndex &scheduler) {
    text += "Capture-wide blocked pairs: ";
    append_number(text, scheduler.blocked_intervals().size());
    text += " | Wakeups retained: ";
    append_number(text, scheduler.ready_retained());
    text += '/';
    append_number(text, scheduler.ready_records());
    text += " | Switches retained: ";
    append_number(text, scheduler.retained());
    text += '/';
    append_number(text, scheduler.records());
    text += ".\n";
}

void append_function(std::string &text, const CaptureSnapshot &capture,
                     std::uint32_t module, const ResolvedSymbol *symbol) {
    if (symbol) {
        append_symbol(text, symbol->name);
        return;
    }
    text += "N/A";
    if (capture.metadata().source == CaptureSource::perf && capture.symbols()) {
        const auto reason = capture.symbols()->reason(module);
        text += " (";
        append_escaped(text, module == 0 ? "unresolved mapping"
                             : reason.empty() ? "address outside the symbol cache"
                                              : reason);
        text += ')';
    }
}

void append_futex_coverage(std::string &text, const FutexCoverage &coverage) {
    text += "Attempts: ";
    append_number(text, coverage.attempts);
    text += ". Other returns: ";
    append_number(text, coverage.other_returns);
    text += ". Unknown entries or returns: ";
    append_number(text, coverage.unknown_entries + coverage.unknown_returns);
    text += ". Unpaired: ";
    append_number(text, coverage.unpaired);
    text += '.';
    if (coverage.pairing_censored) {
        text += " Capture loss or unusable tracepoint identity prevents pairing.";
    }
}

void append_header(std::string &text, const CaptureSnapshot &capture,
                   const QuerySpec &spec, const QueryResult &result,
                   std::string_view artifact) {
    text += "# ";
    text += view_name(spec.view);
    text += "\nCapture revision: ";
    text += capture.revision();
    if (!artifact.empty()) {
        text += "\nArtifact: ";
        text += artifact;
    }
    const bool has_filters = append_filters(text, spec.filter);
    const auto &filter = spec.filter;
    const auto entity_view = spec.view == View::processes ||
                             spec.view == View::threads ||
                             spec.view == View::modules;
    const bool ready = spec.view == View::scheduler_ready;
    const bool blocked = spec.view == View::scheduler_blocked;
    const bool notices = spec.view == View::scheduler_wakeups || spec.view == View::scheduler_migrations;
    const bool offcpu = spec.view == View::offcpu_hotspots || spec.view == View::offcpu_calltree;
    const bool scheduled = spec.view == View::scheduler_running || ready || blocked || offcpu;
    const bool disk_io = spec.view == View::disk_io;
    const bool file_io = spec.view == View::file_io;
    const bool usb_io = spec.view == View::usb_io;
    const bool timeline = spec.view == View::timeline;
    const bool findings = spec.view == View::findings || spec.view == View::diagnose;
    if (!has_filters) {
        text += entity_view              ? " all observed instances"
                : scheduled              ? " all observed intervals"
                : disk_io                ? " all observed disk completions"
                : file_io                ? " all observed file requests"
                : usb_io                 ? " all decoded USB completions"
                : (timeline || findings) ? " complete capture window"
                : spec.view == View::perf_metrics ? " all perf event attributes"
                                         : " all retained headers";
    }
    if (spec.view != View::perf_metrics) {
        text += "\nTime: ns from capture start; range [from_ns, to_ns).";
    }
    const bool perf = capture.metadata().source == CaptureSource::perf;
    if (perf) {
        text += "\nQuality: perf reported losses=";
        append_number(text, capture.metadata().source_lost_samples);
        text += ", unsupported or partial records=";
        append_number(text, capture.metadata().source_unsupported_records);
    } else {
        text += "\nQuality: ETL events lost=";
        append_number(text, capture.metadata().events_lost);
        text += ", buffers lost=";
        append_number(text, capture.metadata().buffers_lost);
    }
    text += ", unknown times=";
    append_number(text, capture.unknown_timestamps());
    text += ", time inversions=";
    append_number(text, capture.time_inversions());
    text += ".\n";
    if (const auto retained = scheduler_retained_through(capture, spec)) {
        text += "Scheduler retention limit (ns): ";
        append_number(text, *retained);
        text += ". Later intervals can be missing because of the retention budget.\n";
    }
    const bool cpu_view = spec.view == View::cpu_hotspots ||
                          spec.view == View::cpu_calltree ||
                          spec.view == View::cpu_functions;
    if (perf && cpu_view) {
        for (const auto &metric : capture.metadata().perf_metrics) {
            if ((filter.perf_event &&
                 capture.perf_metric(*filter.perf_event) == &metric) ||
                (!filter.perf_event && metric.samples != 0)) {
                text += "Perf event: ";
                append_escaped(text, metric.name);
                text += '\n';
                break;
            }
        }
    }
    if (!offcpu && (scheduled || notices || disk_io || file_io || usb_io)) {
        text += ready     ? "Selected completed ready intervals: "
                : blocked ? "Selected completed blocked intervals: "
                : disk_io ? "Selected disk completions: "
                : file_io ? (capture.metadata().source == CaptureSource::perf
                                 ? "Selected file operations: "
                                 : "Selected file requests: ")
                : usb_io  ? "Selected USB completions: "
                : notices ? "Selected scheduler tracepoints: "
                          : "Selected scheduled intervals: ";
        append_number(text, disk_io || file_io || usb_io
                                ? result.selected_operations
                                : notices && !spec.group_by.empty() ? result.matched_events : result.matched_items);
        text += "\n";
    } else if (!offcpu && !cpu_view && !entity_view && !timeline && !findings &&
               spec.view != View::stack) {
        text += "Selected event headers: ";
        append_number(text, result.matched_events);
        text += "\n";
    }
    const auto sort = group_sort(spec);
    if (!spec.sort_keys.empty()) {
        text += "Sort: ";
        for (auto i = spec.sort_keys.begin(); i != spec.sort_keys.end(); ++i) {
            if (i != spec.sort_keys.begin()) {
                text += ", ";
            }
            text += group_sort_field_name(i->field);
            text += i->order == SortOrder::asc ? ":asc" : ":desc";
        }
        text += '\n';
    } else if (sort != QuerySort::native) {
        text += "Sort: ";
        text += query_sort_name(sort);
        text += "\n";
    }
    if (!spec.group_by.empty()) {
        text += "Grouped by ";
        for (auto i = spec.group_by.begin(); i != spec.group_by.end(); ++i) {
            if (i != spec.group_by.begin()) {
                text += ", ";
            }
            append_escaped(text, group_field_name(*i));
        }
        text += ". ";
        if (spec.bucket_ns) {
            text += "Bucket width from capture origin (ns): ";
            append_number(text, *spec.bucket_ns);
            text += ". ";
        }
        if (timeline) {
            text += "Only populated bucket/group pairs are shown. N/A is an unknown group value.";
        } else if (disk_io || file_io || usb_io) {
            text += "Percentiles use nearest rank over known paired durations. "
                    "Status counts use the recorded completion code.";
        } else {
            text += "Each selected record belongs to one group. N/A is an unknown value.";
        }
        text += '\n';
        if (spec.distinct_by) {
            text += "Distinct counts use ";
            append_escaped(text, group_field_name(*spec.distinct_by));
            text += " and exclude missing values.\n";
        }
        if (spec.coverage.min_percent_bps) {
            text += "Minimum group share: ";
            append_percentage(text, *spec.coverage.min_percent_bps);
            text += " of the selected ";
            text += coverage_measure_name(spec.coverage.measure());
            text += ".\n";
        }
    }
    if (blocked || notices || offcpu || spec.sort != QuerySort::native || !spec.group_by.empty() ||
        spec.filter.path || spec.filter.path_exact || spec.filter.usb_device || spec.filter.usb_pipe) {
        const auto next = query_followup(result);
        for (const auto event : {next.start_event, next.intermediate_event,
                                 next.end_event == next.start_event ? 0 : next.end_event}) {
            if (event != 0) {
                text += "Inspect: `etl2md inspect FILE --id ";
                append_identity(text, 'E', event);
                text += "` (match the capture and storage used above).\n";
            }
        }
        const auto cpu = related_cpu_query(capture, filter, next);
        if (cpu) {
            text +=
                "Related CPU: `etl2md query FILE --view cpu.hotspots --thread ";
            append_identity(text, 'T', next.thread);
            text += " --from-ns ";
            append_number(text, cpu->from_ns);
            text += " --to-ns ";
            append_number(text, cpu->to_ns);
            if (filter.cpu) {
                text += " --cpu ";
                append_number(text, *filter.cpu);
            }
            if (cpu->group_by_metric) {
                text += " --group-by metric --sort count_desc";
            }
            text += " --limit 10`.\n";
        }
    }
    if (filter.usb_pipe) {
        text += "Pipe filter undecidable: ";
        append_number(text, result.undecidable_events);
        text += "\n";
    }
    if (spec.view != View::diagnose &&
        (filter.fd || filter.path || filter.path_exact || filter.text || !filter.where.empty())) {
        text += filter.fd ? "File filter undecidable: "
                : (file_io || (spec.metric && timeline_source_view(*spec.metric) == View::file_io))
                    ? "Path filter undecidable: "
                    : "Property filter undecidable: ";
        append_number(text, result.undecidable_events);
        text += "\n";
    }
    if (filter.file_status || filter.disk_status) {
        text += "Status filter undecidable: ";
        append_number(text, result.status_undecidable_events);
        text += "\n";
    }
    const bool rss_timeline = spec.metric && timeline_rss_member(*spec.metric);
    if ((filter.process || filter.thread || filter.pid || filter.tid ||
         filter.module || filter.symbol || rss_timeline) &&
        !entity_view && spec.view != View::diagnose) {
        text += rss_timeline ? "RSS process identity unresolved: " : "Identity filter unresolved: ";
        append_number(text, result.unresolved_context_events);
        text += "\n";
    }
    if (capture.metadata().lifecycle_budget_exceeded) {
        text += "Identity coverage: unavailable after exceeding the lifetime "
                "budget.\n";
    }
    if (spec.view == View::overview || spec.view == View::modules ||
        filter.module) {
        text += "Image events: ";
        append_number(text, capture.metadata().image_records);
        text += " | Unsupported: ";
        append_number(text, capture.metadata().unsupported_images);
        text += " | Cataloged mappings: ";
        append_number(text, capture.modules().modules().size());
        text += "\n";
    }
    if (!scheduled && !disk_io && !file_io && !usb_io && !timeline &&
        !findings && capture.metadata().image_budget_exceeded) {
        text +=
            "Module coverage: unavailable after exceeding the image budget.\n";
    }
    if (!scheduled && !disk_io && !file_io && !usb_io && !timeline &&
        !findings && capture.metadata().stack_budget_exceeded) {
        text += perf
                    ? "Stack coverage: perf callchains exceeded their budget.\n"
                    : "Stack coverage: unavailable after exceeding the "
                      "StackWalk budget.\n";
    }
    if (cpu_view || spec.view == View::overview) {
        text += "Capture-wide stack coverage: ";
        append_number(text, capture.stacks().linked());
        text += '/';
        append_number(text, capture.profile_samples());
        text += perf ? " linked samples. Retained perf callchains="
                     : " linked samples. Inline StackWalk records=";
        append_number(text, capture.metadata().stack_walks);
        if (perf) {
            text += ", rejected leaf matches=";
            append_number(text, capture.stacks().rejected());
            text += ".\n";
        } else {
            text += ", malformed or unsupported=";
            append_number(text, capture.metadata().malformed_walks);
            text += ", cached references=";
            append_number(text, capture.metadata().stack_references);
            text += ", cache definitions=";
            append_number(text, capture.metadata().stack_definitions);
            text += ", malformed or unsupported cache records=";
            append_number(text, capture.metadata().malformed_cache_records);
            text += ", keyed samples linked=";
            append_number(text, capture.stacks().keyed());
            text += ", samples with joined kernel/user stacks=";
            append_number(text, capture.stacks().joined());
            text += ", unresolved cache references at unique sample keys=";
            append_number(text, capture.stacks().unresolved_refs());
            text += ", ambiguous samples=";
            append_number(text, capture.stacks().ambiguous());
            text += ", samples without a matching leaf and PID=";
            append_number(text, capture.stacks().rejected());
            text += ".\n";
            if (capture.metadata().raw_clock_hz == 0 &&
                (capture.metadata().stack_walks > 0 ||
                 capture.metadata().stack_references > 0)) {
                text +=
                    "StackWalk association requires a supported raw clock.\n";
            }
        }
    }
    if (cpu_view) {
        text += "Selected decoded CPU samples: ";
        append_number(text, result.matched_samples);
        text += "\nCapture-wide sample decode coverage: ";
        append_number(text, capture.profile_samples());
        text += '/';
        append_number(text, capture.profile_candidates());
        text += "\nSelected samples with stack: ";
        append_number(text, result.samples_with_stacks);
        text += '/';
        append_number(text, result.matched_samples);
        text += " (fragment=";
        append_number(text, result.fragment_samples);
        text += ").\n";
    }
    if (spec.view == View::cpu_functions) {
        text += "Selected samples with a function: ";
        append_number(text, result.samples_with_symbols);
        text += '/';
        append_number(text, result.matched_samples);
        if (const auto &symbols = capture.symbols()) {
            text += "\nLocal symbol lookups: ";
            append_number(text, symbols->resolved.size());
            text += '/';
            append_number(text, symbols->attempted);
            text += " resolved addresses";
            if (symbols->limited) {
                text += " (budget reached)";
            }
            text += ".\n";
        } else {
            text += "\nLocal symbols: disabled.\n";
        }
    }
    if (std::ranges::find(spec.group_by, GroupDimension::source_line, &GroupField::dimension) != spec.group_by.end()) {
        text += "Selected samples with a source line: ";
        append_number(text, result.samples_with_source_lines);
        text += '/';
        append_number(text, result.matched_samples);
        text += ". Unresolved lines remain in the N/A group.\n";
    }
    if (spec.view == View::overview) {
        text += "Capture-wide payloads:";
        for (std::size_t index = 0; index < capture.payload_counts().size();
             ++index) {
            text += ' ';
            text += payload_name(static_cast<PayloadState>(index));
            text += '=';
            append_number(text, capture.payload_counts()[index]);
        }
        text += "\n";
        text += "Capture-wide identities: processes=";
        append_number(
            text, capture.identities().lifetimes(EntityKind::process).size());
        text += ", threads=";
        append_number(
            text, capture.identities().lifetimes(EntityKind::thread).size());
        text += "\n";
    }
    if (!spec.group_by.empty() && (spec.view == View::events || cpu_view)) {
        if (!spec.metrics.empty()) {
            append_projection_header(text, spec);
            return;
        }
        text += "\n| Group | Count |";
        if (spec.distinct_by) {
            text += " Known values | Missing values | Distinct values |";
        }
        if (cpu_view && perf) {
            text += " Known periods | Period sum |";
        }
        text += " Evidence |\n|---|---:|";
        if (spec.distinct_by) {
            text += "---:|---:|---:|";
        }
        if (cpu_view && perf) {
            text += "---:|---:|";
        }
        text += "---|\n";
        return;
    }
    switch (spec.view) {
    case View::perf_metrics:
        text += "\n\n| Perf event | Name | Samples | Timed stat deltas | Period unit | File I/O entry | RSS |\n"
                "|---:|---|---:|---:|---|---|---|\n";
        break;
    case View::events:
        text += "\n";
        text +=
            perf ? "| Event | Time (ns) | Record type | Perf event | PID | TID "
                   "| CPU | "
                   "Payload bytes | Sample IP | Sample period | Stack | "
                   "Process | Thread | Payload |"
                 : "| Event | Time (ns) | Provider | ID | Version | Opcode | "
                   "Level | Header PID | Header TID | CPU | Payload bytes | "
                   "Sample "
                   "TID | Sample IP | Stack | Process | Thread | Payload |";
        if (filter.sequence && !capture.modules().modules().empty()) {
            text += " Sample module |";
        }
        if (filter.sequence && capture.symbols()) {
            text += " Sample function | Sample source |";
        }
        if (filter.sequence && !capture.switch_out_callchain(*filter.sequence).empty()) {
            text += " Switch-out callchain (leaf first) |";
        }
        if (spec.all_properties) {
            text += " Properties |";
        }
        for (const auto &field : spec.fields) {
            text += ' ';
            append_escaped(text, field);
            text += " |";
        }
        text += perf ? "\n|---|---:|---:|---|---:|---:|---:|---:|---|---:|---|-"
                       "--|---|---|"
                     : "\n|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:"
                       "|---:|"
                       "---|---|---|---|---|";
        if (filter.sequence && !capture.modules().modules().empty()) {
            text += "---|";
        }
        if (filter.sequence && capture.symbols()) {
            text += "---|---|";
        }
        if (filter.sequence && !capture.switch_out_callchain(*filter.sequence).empty()) {
            text += "---|";
        }
        for (std::size_t index = 0;
             index < spec.fields.size() + spec.all_properties; ++index) {
            text += "---|";
        }
        text += "\n";
        break;
    case View::providers:
        text += "\n| Provider | Events |\n|---|---:|\n";
        break;
    case View::processes:
    case View::threads:
        text +=
            perf ? "Lifecycle bounds use observed perf records. Initial "
                   "metadata "
                   "can establish an instance at the capture boundary.\n\n"
                 : "Lifecycle bounds use observed ETL records. Rundown start "
                   "marks the first "
                   "observation, and end-only records provide a single "
                   "observation.\n\n";
        if (spec.view == View::processes) {
            text += "| Process | PID | Image | First (ns) | Origin | End (ns) "
                    "| End kind | Evidence |\n"
                    "|---|---:|---|---:|---|---:|---|---|\n";
        } else {
            text += "| Thread | TID | Owner PID | Process | First (ns) | "
                    "Origin | End (ns) | End kind | Evidence |\n"
                    "|---|---:|---:|---|---:|---|---:|---|---|\n";
        }
        break;
    case View::modules:
        text += "Module intervals begin at the first observed load or rundown. "
                "System mappings use PID 0.\n\n"
                "| Module | Process | PID | Base | Size | Image path | "
                "First (ns) | Origin | End (ns) | ";
        text += perf ? "File offset | ELF build ID | "
                     : "PE timestamp | PE checksum | ";
        text += "Evidence |\n"
                "|---|---|---:|---|---:|---|---:|---|---:|---|---|---|\n";
        break;
    case View::overview:
        text +=
            "\n| Retained | Selected | Duration (ns) | CPUs | Pointer bytes "
            "| Buffers read | Header metadata records |\n"
            "|---:|---:|---:|---:|---:|---:|---:|\n";
        break;
    case View::cpu_hotspots:
        if (perf) {
            text += "Known periods: ";
            append_number(text, result.known_period_samples);
            text += '/';
            append_number(text, result.matched_samples);
            text += " | Period sum: ";
            append_number(text, result.selected_period);
            text += "\n\n| Sample TID | Instruction pointer | Samples | Period "
                    "sum | Evidence | Stack |\n"
                    "|---:|---|---:|---:|---|---|\n";
            break;
        }
        text +=
            "Grouping: sampled TID and virtual address within the selected "
            "scope. "
            "Use a process or thread instance filter to isolate reused IDs. "
            "Counts include idle samples if present.\n\n"
            "| Sample TID | Instruction pointer | Samples | Evidence | Stack "
            "|\n"
            "|---:|---|---:|---|---|\n";
        break;
    case View::cpu_functions:
        text +=
            "\nCounts are self samples per function within one loaded image. "
            "Unresolved samples retain a module offset or a scoped virtual "
            "address.\n";
        if (spec.sort == QuerySort::period_desc) {
            text += "Known periods: ";
            append_number(text, result.known_period_samples);
            text += '/';
            append_number(text, result.matched_samples);
            text += " | Period unit: ";
            text += sampled_period_unit(capture, spec.filter);
            text += " | Selected period sum: ";
            if (result.known_period_samples) {
                append_number(text, result.selected_period);
            } else {
                text += "N/A";
            }
            text += ". Period sums use known self samples only.\n";
        }
        text += "\n| Scope | Module | Location | Function | Sample source | Samples |";
        if (spec.sort == QuerySort::period_desc) {
            text += " Period sum | Known periods |";
        }
        text += " Evidence | Stack |\n|---|---|---|---|---|---:|";
        if (spec.sort == QuerySort::period_desc) {
            text += "---:|---:|";
        }
        text += "---|---|\n";
        break;
    case View::cpu_calltree:
        text += "Order: oldest retained frame to sampled leaf. Scope: process, "
                "thread, "
                "or sample ID when the address space is unresolved. Counts are "
                "samples.\n"
                "Depth-limited samples: ";
        append_number(text, result.depth_limited_samples);
        if (calltree_sorts_by_period(spec.sort)) {
            text += "\nKnown periods among samples with stacks: ";
            append_number(text, result.known_period_samples);
            text += '/';
            append_number(text, result.samples_with_stacks);
            text += " | Period unit: ";
            text += sampled_period_unit(capture, spec.filter);
            text += ". Period sums use known weights only.";
        }
        text += "\n\n| Node | Parent | Depth | Scope | Address | Inclusive | Self |";
        if (calltree_sorts_by_period(spec.sort)) {
            text += " Inclusive period | Known inclusive periods | Self period | Known self periods |";
        }
        text += " Evidence | Stack |\n|---:|---:|---:|---|---|---:|---:|";
        if (calltree_sorts_by_period(spec.sort)) {
            text += "---:|---:|---:|---:|";
        }
        text += "---|---|\n";
        break;
    case View::offcpu_hotspots:
    case View::offcpu_calltree: {
        const auto &summary = *result.offcpu_summary;
        text += "Selection uses switch-in time and the entire observed off-CPU interval. CPU refers to switch-in.\n";
        text += "Intervals with both bounds: ";
        append_number(text, summary.observed.intervals);
        text += " | With switch-out callchain: ";
        append_number(text, summary.attributed.intervals);
        text += " | Switch-out unavailable: ";
        append_number(text, summary.missing_switch_out);
        text += ".\nOff-CPU attributed (ns): ";
        append_number(text, summary.attributed.total_ns());
        text += " / ";
        append_number(text, summary.observed.total_ns());
        text += " | Blocked: ";
        append_number(text, summary.attributed.blocked_ns);
        text += " | Ready: ";
        append_number(text, summary.attributed.ready_ns);
        if (spec.view == View::offcpu_calltree) {
            text += ".\nIntervals with depth limited: ";
            append_number(text, summary.depth_limited);
            text += ".\n\n| Node | Parent | Depth | Scope | Module | Address | Intervals | Inclusive (ns) | Self (ns) | Blocked (ns) | Ready (ns) | Switch-out | Wakeup | Switch-in |";
            if (capture.symbols()) {
                text += " Module offset | Function | Source |";
            }
            text += "\n|---:|---:|---:|---|---|---|---:|---:|---:|---:|---:|---|---|---|";
        } else {
            text += ".\n\n| Scope | Module | Leaf address | Frames | Intervals | Off-CPU (ns) | Blocked (ns) | Ready (ns) | Switch-out | Wakeup | Switch-in |";
            if (capture.symbols()) {
                text += " Resolved frame | First resolved function | Source |";
            }
            text += "\n|---|---|---|---:|---:|---:|---:|---:|---|---|---|";
        }
        if (capture.symbols()) {
            text += "---|---|---|";
        }
        text += '\n';
        break;
    }
    case View::scheduler_wakeups:
    case View::scheduler_migrations:
        text += "Selection uses tracepoint time. CPU and header filters refer to the emitter. "
                "Target CPU is reported by the tracepoint.\n\n"
                "| Time (ns) | Event | Affected TID | Affected PID | Thread | Process | Emitter TID | Emitter CPU | ";
        if (spec.view == View::scheduler_migrations) {
            text += "Source CPU | Destination CPU | Evidence |\n"
                    "|---:|---|---:|---:|---|---|---:|---:|---:|---:|---|\n";
        } else {
            text += "Target CPU | Evidence |\n|---:|---|---:|---:|---|---|---:|---:|---:|---|\n";
        }
        break;
    case View::scheduler_blocked: {
        const auto &scheduler = capture.scheduler();
        text += "Selection uses wakeup time. Duration is the entire observed wait from switch-out to wakeup. "
                "CPU refers to switch-out.\n";
        append_blocked_coverage(text, scheduler);
        text += "\n| Switch-out (ns) | Wakeup (ns) | Blocked (ns) | CPU | TID | PID | Thread | Process | Switch-out evidence | Wakeup evidence |\n"
                "|---:|---:|---:|---:|---:|---:|---|---|---|---|\n";
        break;
    }
    case View::scheduler_running: {
        const auto &scheduler = capture.scheduler();
        text +=
            perf
                ? "Observed scheduled intervals, clipped to the requested time "
                  "range.\n"
                  "sched_switch records: "
                : "Observed scheduled intervals, clipped to the requested "
                  "time range. DPC/ISR time can contribute.\nCSwitch records: ";
        append_number(text, scheduler.records());
        text += " | Bounded intervals: ";
        append_number(text, scheduler.intervals().size());
        text += " | Unusable records: ";
        append_number(text, scheduler.malformed());
        text += " | Chain gaps: ";
        append_number(text, scheduler.gaps());
        text += " | CPUs with unmeasured capture edges: ";
        append_number(text, scheduler.observed_cpus());
        if (scheduler.limited()) {
            text += " | Retained records before budget: ";
            append_number(text, scheduler.retained());
        }
        text += ".\n\n| Start (ns) | End (ns) | Scheduled (ns) | CPU | TID | "
                "PID | Thread | Process | ";
        text += perf ? "Start sched_switch | End sched_switch |\n"
                     : "Start CSwitch | End CSwitch |\n";
        text += "|---:|---:|---:|---:|---:|---:|---|---|---|---|\n";
        break;
    }
    case View::scheduler_ready: {
        const auto &scheduler = capture.scheduler();
        text += "Selection uses switch-in time; durations cover each entire "
                "observed interval. Quantiles use nearest rank.\n";
        text += perf ? "Capture-wide scheduler wakeups: "
                     : "Capture-wide ReadyThread records: ";
        append_number(text, scheduler.ready_records());
        text += " | Retained: ";
        append_number(text, scheduler.ready_retained());
        text += " | Ignored or unusable: ";
        append_number(text, scheduler.ready_ignored());
        text += " | Censored or ambiguous: ";
        append_number(text, scheduler.ready_censored());
        text += perf ? ".\nCapture-wide intervals from runnable switch-out: "
                     : ".\nCapture-wide intervals from CSwitch Ready: ";
        append_number(text, scheduler.ready_from_switch());
        text += " | Observed Ready switches: ";
        append_number(text, scheduler.ready_switch_records());
        if (scheduler.ready_switch_skipped() != 0) {
            text += " | Ready switches skipped by budget: ";
            append_number(text, scheduler.ready_switch_skipped());
        }
        text += ".\nReady latency (ns): ";
        if (const auto &summary = result.ready_summary) {
            text += "total=";
            if (summary->total_overflow) {
                text += "N/A";
            } else {
                append_number(text, summary->total_ns);
            }
            text += " | p50=";
            append_number(text, summary->p50_ns);
            text += " | p95=";
            append_number(text, summary->p95_ns);
            text += " | p99=";
            append_number(text, summary->p99_ns);
            text += " | max=";
            append_number(text, summary->max_ns);
        } else {
            text += "N/A";
        }
        text +=
            ".\n\n| Ready (ns) | Switch in (ns) | Ready latency (ns) | "
            "Blocked (ns) | Wait reason (code) | CPU | TID | PID | Thread | "
            "Process | Blocked since | Ready source | Ready evidence | Switch "
            "in |\n"
            "|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---|---|---|---|"
            "\n";
        break;
    }
    case View::disk_io: {
        const auto &disk = capture.disk();
        const bool perf = capture.metadata().source == CaptureSource::perf;
        text += perf
                    ? "Linux block completion records can describe partial "
                      "requests. Time and CPU refer to completion. Request "
                      "latency and issuing identity require a request ID.\n"
                    : "Time and CPU filters use the completion event. Issuing "
                      "identity uses the observed start.\n";
        text += "Capture-wide disk event candidates: ";
        append_number(text, disk.candidates());
        text += " | Undecoded or unusable: ";
        append_number(text, disk.undecoded());
        if (disk.omitted() != 0) {
            text += " | Records omitted by budget: ";
            append_number(text, disk.omitted());
        }
        text += " | Retained completions: ";
        append_number(text, disk.operations().size());
        if (disk.limited()) {
            text += " | Disk retention or correlation budget reached";
        }
        text += ".\nPaired starts in selection: ";
        append_number(text, result.disk_summary.paired);
        text += " | Read bytes: ";
        append_number(text, result.disk_summary.read_bytes);
        text += " | Written bytes: ";
        append_number(text, result.disk_summary.written_bytes);
        if (perf) {
            text += " | Known transfers: ";
            append_number(text, result.disk_summary.known_transfers);
            text += " | Known status: ";
            append_number(text, result.disk_summary.known_status);
            text += " | Failed completions: ";
            append_number(text, result.disk_summary.failed);
            if (!spec.group_by.empty()) {
                text += '.';
                append_io_group_table(text, spec);
                break;
            }
            text += ".\n\n| Completed (ns) | Operation | Device | Completed "
                    "bytes | Error | Elapsed (ns) | CPU | Completion evidence |\n"
                    "|---:|---|---|---:|---:|---:|---:|---|\n";
            break;
        }
        if (!spec.group_by.empty()) {
            text += '.';
            append_io_group_table(text, spec);
            break;
        }
        text +=
            ".\n\n| Completed (ns) | Operation | Disk | Completed bytes | "
            "Start (ns) | Elapsed (ns) | CPU | Issuing TID | PID | Thread | "
            "Process | Start evidence | Completion evidence |\n"
            "|---:|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|---|\n";
        break;
    }
    case View::usb_io: {
        const auto &usb = capture.usb();
        const auto &summary = result.usb_summary;
        text += "UCX and USBPORT control, bulk/interrupt and isochronous "
                "transfers. "
                "Time and CPU filters select by completion.\n"
                "Capture-wide USB transfer candidates: ";
        append_number(text, usb.seen());
        text += " | Unsupported or unusable: ";
        append_number(text, usb.undecoded());
        text += " | Records omitted: ";
        append_number(text, usb.omitted());
        text += " | Dispatches without a verified pair: ";
        append_number(text, usb.unmatched_starts());
        text += ".\nPaired completions: ";
        append_number(text, summary.paired);
        text += " | Observed failures: ";
        append_number(text, summary.failed);
        text += " | Known transfers: ";
        append_number(text, summary.known_transfers);
        text += ".\nRequested bytes for paired completions: ";
        if (summary.paired != 0) {
            append_number(text, summary.requested_bytes);
        } else {
            text += "N/A";
        }
        text += " | Observed transferred bytes: ";
        if (summary.known_transfers != 0) {
            append_number(text, summary.transferred_bytes);
        } else {
            text += "N/A";
        }
        if (!spec.group_by.empty()) {
            text += '.';
            append_io_group_table(text, spec);
            break;
        }
        text +=
            ".\n\n| Completed (ns) | Provider | Transfer | Requested bytes | "
            "Transferred bytes | Elapsed (ns) | CPU | USBD status | "
            "NTSTATUS | ";
        if (usb.has_isochronous()) {
            text += "Iso packets | Iso packet errors | ";
        }
        text += "Dispatch evidence | Completion evidence | Device handle | "
                "Pipe handle |\n"
                "|---:|---|---|---:|---:|---:|---:|---:|---:|";
        if (usb.has_isochronous()) {
            text += "---:|---:|";
        }
        text += "---|---|---:|---:|\n";
        break;
    }
    case View::file_io: {
        const auto &files = capture.files();
        const bool perf = capture.metadata().source == CaptureSource::perf;
        text += perf
                    ? "Linux syscall time, CPU and identity refer to entry. "
                      "Bytes returned by a syscall describe logical I/O.\n"
                    : "Time, CPU and issuing identity are taken at the request. "
                      "Transferred bytes are shown for successful paired results.\n";
        text += "Capture-wide file event candidates: ";
        append_number(text, files.seen());
        text += " | Undecoded or unusable: ";
        append_number(text, files.undecoded());
        text += " | Records omitted: ";
        append_number(text, files.omitted());
        if (perf) {
            text += " | Exits without a verified entry: ";
            append_number(text, files.unmatched_exits());
            if (files.pairing_censored()) {
                text += " | Pairing withheld after loss or unusable syscall identity";
            }
        } else {
            text += " | Path records without retained text: ";
            append_number(text, files.paths_omitted());
        }
        if (files.correlation_limited()) {
            text += " | File retention or correlation budget reached";
        }
        const auto &summary = result.file_summary;
        text += ".\nPaired completions: ";
        append_number(text, summary.paired);
        text += " | Known transfers: ";
        append_number(text, summary.known_reads + summary.known_writes);
        if (perf) {
            text += " | Observed failures: ";
            append_number(text, summary.failed);
            text += " | Known requests with a byte count: ";
            append_number(text, summary.requested_read.known + summary.requested_written.known);
        } else {
            text += " | Known paths: ";
            append_number(text, summary.named);
        }
        text += ".\nRequested bytes";
        if (perf) {
            text += " for known counts";
        }
        text += " (read/write): ";
        const auto append_requested = [&](const FileRequestTotal &total) {
            if (perf && total.known == 0) {
                text += "N/A";
            } else if (total.wraps != 0) {
                text += "Overflow";
            } else {
                append_number(text, total.bytes);
            }
        };
        append_requested(summary.requested_read);
        text += " / ";
        append_requested(summary.requested_written);
        text += " | Observed transferred bytes (read/write): ";
        if (summary.known_reads != 0) {
            append_number(text, summary.transferred_read);
        } else {
            text += "N/A";
        }
        text += " / ";
        if (summary.known_writes != 0) {
            append_number(text, summary.transferred_written);
        } else {
            text += "N/A";
        }
        if (!spec.group_by.empty()) {
            text += '.';
            append_io_group_table(text, spec);
            break;
        }
        text += '.';
        append_file_io_table(text, perf);
        break;
    }
    case View::findings: {
        const auto &summary = *result.findings;
        const auto rule = *spec.rule;
        text += "Rule: ";
        text += finding_rule_name(rule);
        text += " | Inclusive threshold: ";
        append_number(text, summary.threshold);
        text += ' ';
        text += finding_rule_unit(rule);
        text += " | Minimum observations: ";
        append_number(text, summary.minimum);
        text += "\nEffective window (ns): [";
        append_number(text, summary.window.from);
        text += ", ";
        append_number(text, summary.window.to);
        text += ") | Observations: ";
        append_number(text, summary.observations);
        text += " | Candidates: ";
        append_number(text, summary.candidates);
        if (rule == FindingRule::usb_failures) {
            text += " | Failed completions: ";
            append_number(text, summary.usb_failed_completions);
        } else if (summary.counter) {
            text += " | Without a timed delta: ";
            append_number(text, summary.counter->no_delta);
            text += " | Clipped: ";
            append_number(text, summary.counter->clipped);
            text += " | Incomplete running time: ";
            append_number(text, summary.counter->incomplete_running);
        } else {
            text += rule == FindingRule::usb_latency ? " | Without a paired start: "
                  : rule == FindingRule::file_sync_latency ? " | Without a measured duration: "
                                                    : " | Below minimum: ";
            append_number(text, summary.below_minimum);
        }
        text += ".\n";
        if (result.matched_items == 0) {
            text += "No candidates met both the threshold and observation "
                    "minimum.\n";
        }
        text += "Causal attribution: undetermined.\n";
        switch (rule) {
        case FindingRule::ready_p99:
            text += "Ready latency observed on completed pairs. Nearest-rank "
                    "percentiles use the selected switch-in window. "
                    "Capture-wide censored or ambiguous ReadyThread notices: ";
            append_number(text, capture.scheduler().ready_censored());
            if (capture.scheduler().ready_records() !=
                    capture.scheduler().ready_retained() ||
                capture.scheduler().ready_switch_skipped() != 0) {
                text += " | Ready retention budget reached";
            }
            text += ".\nSelected P99 (ns): ";
            if (result.ready_summary) {
                append_number(text, result.ready_summary->p99_ns);
            } else {
                text += "N/A";
            }
            text +=
                ".\n\n| Pairs | P50 (ns) | P95 (ns) | P99 (ns) | Max (ns) | "
                "P99 ready evidence | P99 switch-in evidence |\n"
                "|---:|---:|---:|---:|---:|---|---|\n";
            break;
        case FindingRule::cpu_function_share:
            text += "Symbolized samples: ";
            append_number(text, summary.symbolized_samples);
            text += '/';
            append_number(text, summary.observations);
            text += ". ";
            text += finding_rule_limitation(rule);
            text += "\n\n| Scope | Module | Location | Function | Sample source | Samples | Evidence | Stack |\n"
                    "|---|---|---|---|---|---:|---|---|\n";
            break;
        case FindingRule::cpu_hotspot_share:
            text += "Peak sampled group: ";
            append_number(text, summary.hotspot_samples);
            text += " of ";
            append_number(text, summary.observations);
            text += " timed samples";
            if (summary.observations != 0) {
                text += " (";
                append_statistic(text,
                                 static_cast<double>(summary.hotspot_samples) *
                                     10'000.0 /
                                     static_cast<double>(summary.observations));
                text += " basis points)";
            }
            text += ". Grouping uses sampled TID and virtual address. "
                    "Use instance filters when IDs may have been reused. "
                    "Capture-wide decoded samples: ";
            append_number(text, capture.profile_samples());
            text += '/';
            append_number(text, capture.profile_candidates());
            text += ".\n\n| Sample TID | Instruction pointer | Samples | "
                    "Evidence | Stack |\n"
                    "|---:|---|---:|---|---|\n";
            break;
        case FindingRule::disk_write_rate:
        case FindingRule::file_write_rate:
            text += "Bucket width (ns): ";
            append_number(text, summary.window.width);
            text +=
                ". Write rate uses transferred bytes and the actual bucket duration. ";
            text += rule == FindingRule::disk_write_rate
                ? "Disk writes are assigned to completion time.\n"
                : "File writes are assigned to request time. Logical writes can differ from device traffic.\n";
            text += "Changing the bucket width changes which bursts are visible.\n";
            if (rule == FindingRule::disk_write_rate &&
                (capture.disk().limited() || capture.disk().omitted() ||
                 capture.disk().undecoded())) {
                text += "Disk evidence coverage is partial. See disk.io for "
                        "counts.\n";
            }
            if (rule == FindingRule::file_write_rate &&
                (capture.files().correlation_limited() || capture.files().omitted() ||
                 capture.files().undecoded())) {
                text += "File evidence coverage is partial. See file.io for counts.\n";
            }
            text += "\n| Start (ns) | End (ns) | Writes | Bytes | Bytes/s | ";
            text += rule == FindingRule::disk_write_rate
                ? "First completion | Last completion |\n"
                : "First measured request | Last measured completion |\n";
            text += "|---:|---:|---:|---:|---:|---|---|\n";
            break;
        case FindingRule::usb_latency:
            text += "Paired durations use dispatch and completion timestamps. "
                    "Completion time selects the window. Matches are ordered by duration. "
                    "Capture-wide undecoded or omitted USB records: ";
            append_number(text, capture.usb().undecoded() + capture.usb().omitted());
            text += ".\n\n| Completed (ns) | Elapsed (ns) | CPU | Device | Pipe | "
                    "Dispatch evidence | Completion evidence |\n"
                    "|---:|---:|---:|---:|---:|---|---|\n";
            break;
        case FindingRule::usb_failures:
            text += "Completion time selects the window. The threshold applies to the total failed completions. "
                    "Rows are in completion order. A dispatch is optional. "
                    "Capture-wide undecoded or omitted USB records: ";
            append_number(text, capture.usb().undecoded() + capture.usb().omitted());
            text += ".\n\n| Completed (ns) | CPU | Device | Pipe | USBD status | NTSTATUS | "
                    "Dispatch evidence | Completion evidence |\n"
                    "|---:|---:|---:|---:|---|---|---|---|\n";
            break;
        case FindingRule::file_sync_latency:
            text += "Request time selects the window. Paired requests are ordered by "
                    "duration. The minimum applies to measured pairs in the selection.";
            if (capture.files().correlation_limited() || capture.files().omitted() ||
                capture.files().undecoded() || capture.files().pairing_censored()) {
                text += " File evidence coverage is partial. See file.io for counts.";
            }
            append_file_io_table(text, capture.metadata().source == CaptureSource::perf);
            break;
        case FindingRule::dxgi_present_spike:
            text += "The threshold applies to a single interval. The observation minimum "
                    "applies per PID, process instance and swap-chain address over the selection. "
                    "The later call selects the window. Test calls are excluded.\n"
                    "\n| Previous Present (ns) | Present (ns) | Interval (ns) | PID | Process | "
                    "Swap chain | Paired observations | Previous Present | Evidence |\n"
                    "|---:|---:|---:|---:|---|---:|---:|---|---|\n";
            break;
        case FindingRule::dxgi_relative_spike:
            text += "The threshold applies to the nearest-rank median of each eligible swap chain. "
                    "Intervals are ranked by elapsed time. The later call selects the window. Test calls are excluded.\n";
            if (result.relative_present_peak) {
                const auto &peak = *result.relative_present_peak;
                text += "Longest eligible interval (ns): ";
                append_number(text, peak.last.ns - peak.first.ns);
                text += " | Its median (ns): ";
                append_number(text, peak.median_ns);
                text += '\n';
            }
            text += "\n| Previous Present (ns) | Present (ns) | Interval (ns) | PID | Process | Swap chain | "
                    "Paired observations | Median (ns) | Threshold (ns) | Previous Present | Evidence |\n"
                    "|---:|---:|---:|---:|---|---:|---:|---:|---:|---|---|\n";
            break;
        case FindingRule::rss_anon_growth:
        case FindingRule::rss_file_growth:
        case FindingRule::rss_shared_growth:
            text += "Largest rise from an earlier observed minimum within each process, mm_id "
                    "and perf event. Both updates are inside the selected window. "
                    "The observation minimum applies per series.\n"
                    "\n| Process | mm_id | Perf event | Low time (ns) | Peak time (ns) | "
                    "Low (bytes) | Peak (bytes) | Growth (bytes) | Observed | Low evidence | Peak evidence |\n"
                    "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|\n";
            break;
        case FindingRule::page_fault_burst:
            text += "Threshold uses whole reading intervals with equal, positive enabled and running times. "
                    "Each interval has one closing read and is attributed to its original counter scope.\n"
                    "\n| Perf event | Start (ns) | Read (ns) | Faults | Previous read | Evidence |\n"
                    "|---:|---:|---:|---:|---|---|\n";
            break;
        case FindingRule::futex_wait_latency:
            append_futex_coverage(text, *summary.futex);
            if (result.longest_futex_wait) {
                const auto &wait = *result.longest_futex_wait;
                text += " Longest paired wait (ns): ";
                append_number(text, wait.last.ns - wait.first.ns);
                text += " at ";
                append_address(text, wait.address);
                text += '.';
            }
            text += " The entry time selects the window.\n\n| Entry (ns) | Return (ns) | Wait (ns) | PID | TID | Address | Entry evidence | Return evidence |\n"
                    "|---:|---:|---:|---:|---:|---|---|---|\n";
            break;
        }
        break;
    }
    case View::diagnose:
        text += "Rules use their versioned defaults and appear in registry order. "
                "An observation meets its rule threshold. Causal attribution is undetermined.\n"
                "Rules that cannot apply the selected identity or path are omitted.\n"
                "Measured gives the summary statistic or the first finding in the rule's order.\n"
                "To investigate a row in the CLI, use `etl2md query FILE --view findings --rule RULE` "
                "with the same time window and applicable filters. For CPU samples attributed to functions, "
                "use `--view cpu.functions --limit 3` with the same CPU filters.\n\n"
                "| Rule | State | Threshold | Minimum | Observations | Matches | Measured | Evidence | Measurement and limitation |\n"
                "|---|---|---:|---:|---:|---:|---:|---|---|\n";
        break;
    case View::timeline: {
        const auto &window = *result.timeline;
        const auto metric = spec.metric.value_or(TimelineMetric::events);
        text += "Metric: ";
        text += timeline_metric_name(metric);
        text += " | Bucket width (ns): ";
        append_number(text, window.width);
        if (spec.bucket_alignment == TimelineAlignment::selection) {
            text += " | Bucket origin (ns): ";
            append_number(text, window.from);
        }
        text += " | Effective window (ns): [";
        append_number(text, window.from);
        text += ", ";
        append_number(text, window.to);
        text += ")\n";
        switch (metric) {
        case TimelineMetric::events:
            text += "One count per retained event with a known timestamp.\n";
            break;
        case TimelineMetric::cpu_samples:
            text += "One count per decoded CPU sample.\n";
            break;
        case TimelineMetric::scheduled_ns:
            text += "Scheduled intervals contribute their overlap with each "
                    "bucket, including idle unless filtered. ";
            if (std::ranges::find(spec.metrics, QueryMeasure::busy_percent) != spec.metrics.end() ||
                std::ranges::find(spec.metrics, QueryMeasure::coverage_percent) != spec.metrics.end() ||
                std::ranges::find(spec.sort_keys, GroupSortField::busy_percent, &GroupSortKey::field) != spec.sort_keys.end()) {
                text += "Busy and coverage percentages use the entire bucket. "
                        "Coverage includes observed idle. Capture losses can hide switches within a covered interval. ";
            }
            text += "Capture-wide chain gaps: ";
            append_number(text, capture.scheduler().gaps());
            if (capture.scheduler().limited()) {
                text += " | Switch retention budget reached";
            }
            text += ".\n";
            break;
        case TimelineMetric::scheduler_busy_ns:
            text += "Only verified non-idle scheduler intervals contribute time inside each bucket. "
                    "Sums across CPUs may exceed the bucket width. Raw TIDs can be reused. "
                    "For totals, the evidence pair shows the longest observed interval in the group.\n";
            break;
        case TimelineMetric::ready_ns:
            text += "Completed ready latency is assigned to switch-in time. ";
            text += "Capture-wide censored or ambiguous ReadyThread notices: ";
            append_number(text, capture.scheduler().ready_censored());
            if (capture.scheduler().ready_records() !=
                    capture.scheduler().ready_retained() ||
                capture.scheduler().ready_switch_skipped() != 0) {
                text += " | Ready retention budget reached";
            }
            text += ".\n";
            break;
        case TimelineMetric::blocked_ns:
            text += "Complete blocked intervals are assigned to wakeup time. CPU refers to switch-out.\n";
            append_blocked_coverage(text, capture.scheduler());
            break;
        case TimelineMetric::offcpu_ns:
            text += "Whole off-CPU intervals are assigned to switch-in time. CPU refers to switch-in. "
                    "Observed counts rows with a verified switch-out; records also count ready intervals without one.\n";
            break;
        case TimelineMetric::futex_wait_ns:
            text += "Successful FUTEX_WAIT and FUTEX_WAIT_BITSET pairs. Entry time selects the bucket. "
                    "Duration is measured from entry to return.\n";
            if (result.futex_timeline_coverage) {
                append_futex_coverage(text, *result.futex_timeline_coverage);
                text += '\n';
            }
            break;
        case TimelineMetric::disk_read_bytes:
        case TimelineMetric::disk_write_bytes:
        case TimelineMetric::disk_read_ns:
        case TimelineMetric::disk_write_ns:
        case TimelineMetric::disk_flush_ns:
            text += timeline_disk_latency(metric)
                ? "Whole disk latencies (ns) are assigned to completion time. "
                  "Observed counts completions with a verified start.\n"
                : "Transferred bytes are assigned to disk completion time.\n";
            if (capture.disk().limited() || capture.disk().omitted() ||
                capture.disk().undecoded()) {
                text += "Disk evidence coverage is partial. See disk.io for "
                        "counts.\n";
            }
            break;
        case TimelineMetric::file_read_bytes:
        case TimelineMetric::file_write_bytes:
        case TimelineMetric::file_read_ns:
        case TimelineMetric::file_write_ns:
        case TimelineMetric::file_sync_ns:
            if (timeline_file_latency(metric)) {
                text += "Whole latencies (ns) are assigned to file request time. "
                        "Observed counts requests with a timed completion.\n";
            } else {
                text += "Known transferred bytes are assigned to file request time. "
                        "Observed counts requests with known transferred bytes.\n";
            }
            if (capture.files().omitted() || capture.files().undecoded() ||
                capture.files().correlation_limited()) {
                text += "File evidence coverage is partial. See file.io for "
                        "counts.\n";
            }
            break;
        case TimelineMetric::usb_transfer_ns:
            text += "Whole USB latencies (ns) are assigned to completion time. "
                    "Observed counts completions with a verified dispatch. Status counts use all selected completions.\n";
            break;
        case TimelineMetric::usb_completion_interval_ns:
            text += "Intervals between selected completions on the same provider, device and pipe are assigned "
                    "to the later completion. The previous completion can precede the window. "
                    "Completions without a known device and pipe are excluded.\n";
            break;
        case TimelineMetric::usb_completion_overlap_ns:
            text += "Intervals between selected completions on the same provider, device and pipe are clipped "
                    "to each bucket. Both edges must be observed; evidence may be outside the window. "
                    "Observed counts positive intersections. Sum is covered time per pipe; group by pipe to read coverage.\n";
            break;
        case TimelineMetric::dxgi_present_interval_ns: {
            const auto &coverage = capture.presents().coverage();
            text += "Intervals between DXGI Present starts are assigned to the later event. "
                    "Pairs use one PID, swap-chain address and process instance when available. "
                    "The previous start can precede the window. Test calls are excluded.\n"
                    "Capture-wide DXGI starts/tests/unusable/omitted: ";
            append_number(text, coverage.starts);
            text += '/';
            append_number(text, coverage.tests);
            text += '/';
            append_number(text, coverage.unusable);
            text += '/';
            append_number(text, coverage.omitted);
            text += " | Intervals without verified process instance: ";
            append_number(text, coverage.unverified_intervals);
            text += '/';
            append_number(text, coverage.intervals);
            text += ".\n";
            break;
        }
        case TimelineMetric::dxgkrnl_render_dma_ns:
        case TimelineMetric::dxgkrnl_render_active_ns: {
            const auto &coverage = capture.gpu_render().coverage();
            text += metric == TimelineMetric::dxgkrnl_render_active_ns
                ? "Union of observed render DMA intervals in each window. "
                  "The active percentage uses the effective window width. "
                  "Records count contiguous pieces of the union clipped to the window. "
                  "Identity, CPU and field filters use the matched queue submission.\n"
                : "Render DMA start to completion interrupt. Time selects the interrupt; "
                  "identity, CPU and field filters use the matched queue submission. "
                  "Durations can overlap across engines; sums are packet time.\n";
            text += "Capture-wide render completions/paired/unattributed: ";
            append_number(text, coverage.completions);
            text += '/';
            append_number(text, coverage.paired);
            text += '/';
            append_number(text, coverage.unattributed);
            text += " | DxgKrnl records undecoded/omitted: ";
            append_number(text, coverage.undecoded);
            text += '/';
            append_number(text, coverage.omitted);
            text += ".\n";
            break;
        }
        case TimelineMetric::perf_stat_delta:
            if (const auto *counter = capture.perf_metric(spec.filter.perf_event.value_or(0))) {
                text += "Counter: ";
                append_escaped(text, counter->name);
                text += " (";
                text += counter->stat_unit();
                text += ").\n";
            }
            text += "Whole deltas are assigned to the closing round without multiplex scaling. "
                    "Observed counts verified differences and records counts timed readings.\n";
            break;
        case TimelineMetric::rss_file_bytes:
        case TimelineMetric::rss_anon_bytes:
        case TimelineMetric::rss_shared_bytes:
            text += "Resident memory in bytes at recorded RSS updates. "
                    "Only updates of the current process are attributed. "
                    "Statistics are over observations rather than time spent at a value.\n";
            break;
        case TimelineMetric::windows_working_set_pages:
        case TimelineMetric::windows_private_working_set_pages:
        case TimelineMetric::windows_commit_pages:
            text += "Pages observed for the measured PID in the ETW memory snapshot. "
                    "Statistics weight each observation equally. Use a window within one process lifetime.\n";
            break;
        }
        if (!spec.histogram_bounds.empty()) {
            append_histogram_bounds(text, spec.histogram_bounds);
        }
        if (!spec.metrics.empty()) {
            append_projection_header(text, spec);
            break;
        }
        text += "\n| Start (ns) | End (ns) | ";
        if (!spec.group_by.empty()) {
            text += "Group | ";
        }
        text += "Records | Observed | ";
        if (!timeline_is_memory_gauge(metric)) {
            text += "Sum | ";
        }
        text += "Min | Mean | Max | ";
        if (timeline_has_rate(metric)) {
            text += "Rate (/s) | ";
        } else if (metric == TimelineMetric::dxgkrnl_render_active_ns) {
            text += "Observed active (%) | ";
        }
        const auto keys = timeline_sort_keys(spec);
        std::size_t extra_columns = 0;
        for (const auto key : keys) {
            if (timeline_quantile(key.field)) {
                text += group_sort_field_name(key.field);
                text += " | ";
                ++extra_columns;
            } else if (key.field == GroupSortField::failures) {
                text += "Known status | Failures | ";
                extra_columns += 2;
            } else if (key.field == GroupSortField::busy_percent) {
                text += "Observed busy (%) | Scheduler coverage (%) | ";
                extra_columns += 2;
            } else if (key.field == GroupSortField::above_threshold || key.field == GroupSortField::at_or_above_threshold) {
                text += key.field == GroupSortField::above_threshold ? "Above " : "At least ";
                append_number(text, *spec.threshold);
                text += " | ";
                ++extra_columns;
            }
        }
        if (!spec.histogram_bounds.empty()) {
            text += "Histogram counts | ";
            ++extra_columns;
        }
        if (!keys.empty()) {
            if (timeline_has_evidence_pair(metric)) {
                text += metric == TimelineMetric::dxgi_present_interval_ns ? "Previous Present | "
                      : metric == TimelineMetric::dxgkrnl_render_dma_ns ? "DMA start | "
                      : metric == TimelineMetric::usb_transfer_ns ? "Rank dispatch | "
                      : timeline_is_usb_cadence(metric) ? "Previous completion | "
                      : metric == TimelineMetric::scheduler_busy_ns ? "Switch-in evidence | "
                      : metric == TimelineMetric::ready_ns ? "Rank ready | " : "Rank request | ";
            }
            text += "Rank evidence | ";
        }
        text += "First evidence | Last evidence |\n|---:|---:|";
        if (!spec.group_by.empty()) {
            text += "---|";
        }
        text += "---:|---:|---:|---:|---:|";
        if (!timeline_is_memory_gauge(metric)) {
            text += "---:|";
        }
        if (timeline_has_rate(metric) || metric == TimelineMetric::dxgkrnl_render_active_ns) {
            text += "---:|";
        }
        for (std::size_t i = 0; i < extra_columns; ++i) {
            text += "---:|";
        }
        if (!keys.empty()) {
            if (timeline_has_evidence_pair(metric)) {
                text += "---|";
            }
            text += "---|";
        }
        text += "---|---|\n";
        break;
    }
    case View::stack:
        if (const auto *path =
                capture.stacks().path(spec.filter.stack.value_or(0))) {
            text += "Scope: ";
            append_scope(text, path->scope);
            text += " | Raw PID: ";
            append_number(text, path->raw_pid);
            text += " | Reference sample: ";
            append_identity(text, 'E', path->first_sample);
            text += perf ? " | Callchain sample: " : " | StackWalk: ";
            append_identity(text, 'E', path->first_walk);
            if (path->first_definition != 0) {
                text += " | Cache definition: ";
                append_identity(text, 'E', path->first_definition);
            }
            if (path->first_user_walk != 0) {
                text += " | User StackWalk: ";
                append_identity(text, 'E', path->first_user_walk);
            }
            if (path->first_user_definition != 0) {
                text += " | User cache definition: ";
                append_identity(text, 'E', path->first_user_definition);
            }
            if (const auto *link =
                    capture.stacks().for_sample(path->first_sample);
                link && link->fragment) {
                text += " | Fragment: another StackWalk record was present";
            }
            text += "\n";
        }
        text += "Order: youngest frame first.\n";
        if (capture.symbols()) {
            text += "Symbols use the reference sample's context.\n\n"
                    "| Frame | Address | Module | RVA | Function | Source |\n"
                    "|---:|---|---|---|---|---|\n";
        } else {
            text += "\n| Frame | Address |\n|---:|---|\n";
        }
        break;
    }
}

void append_row(std::string &row, const QueryItem &item, const QueryResult &result,
                const CaptureSnapshot &capture, const QuerySpec &spec) {
    const auto cell = [&](std::uint64_t value) {
        row += " | ";
        append_number(row, value);
    };
    const auto schedule_context = [&](const auto &interval) {
        cell(interval.cpu);
        if (interval.tid == unknown_os_id) {
            row += " | N/A";
        } else {
            cell(interval.tid);
        }
        if (interval.pid == unknown_os_id) {
            row += " | N/A";
        } else {
            cell(interval.pid);
        }
        row += " | ";
        append_identity(row, 'T', interval.context.thread);
        row += " | ";
        append_identity(row, 'P', interval.context.process);
    };
    if (const auto *metric_row = std::get_if<PerfMetricRow>(&item)) {
        const auto &metric = *capture.perf_metric(metric_row->id);
        row += "| ";
        append_number(row, metric_row->id);
        row += " | ";
        append_escaped(row, metric.name);
        cell(metric.samples);
        cell(metric.timed_stat_deltas);
        row += " | ";
        row += metric.samples != 0 && metric.has_period() ? metric.period_unit() : "N/A";
        row += is_perf_file_entry(metric) ? " | yes" : " | N/A";
        row += metric.rss_members != 0 ? " | yes" : " | N/A";
    } else if (const auto *event = std::get_if<Event>(&item)) {
        row += "| E";
        append_number(row, event->sequence);
        row += " | ";
        append_time(row, event->time_ns);
        if (capture.metadata().source == CaptureSource::perf) {
            cell(event->event_id);
            const auto *metric = capture.perf_metric(event->source_event);
            row += " | ";
            if (metric) {
                append_number(row, event->source_event);
                row += ' ';
                append_escaped(row, metric->name);
            } else {
                row += "N/A";
            }
            const auto optional_cell = [&](auto value, auto missing) {
                if (value == missing) {
                    row += " | N/A";
                } else {
                    cell(value);
                }
            };
            optional_cell(event->header_pid, unknown_os_id);
            optional_cell(event->header_tid, unknown_os_id);
            optional_cell(event->cpu, UINT16_MAX);
            cell(event->payload_bytes);
            row += " | ";
            if (event->profile_state == ProfileState::decoded) {
                append_address(row, event->sample.instruction_pointer);
            } else {
                row += "N/A";
            }
            if (const auto period = capture.perf_period(*event)) {
                cell(*period);
            } else {
                row += " | N/A";
            }
        } else {
            row += " | " + provider_text(event->provider);
            cell(event->event_id);
            cell(event->version);
            cell(event->opcode);
            cell(event->level);
            cell(event->header_pid);
            cell(event->header_tid);
            cell(event->cpu);
            cell(event->payload_bytes);
            if (event->profile_state == ProfileState::decoded) {
                cell(event->sample.thread_id);
                row += " | ";
                append_address(row, event->sample.instruction_pointer);
            } else if (event->profile_state == ProfileState::unsupported) {
                row += " | N/A | Unsupported sample layout";
            } else {
                row += " | N/A | N/A";
            }
        }
        row += " | ";
        const auto *link = capture.stacks().for_sample(event->sequence);
        append_identity(row, 'S', link ? link->stack : 0);
        const auto context = capture.context(*event);
        row += " | ";
        append_identity(row, 'P', context.process);
        row += " | ";
        append_identity(row, 'T', context.thread);
        row += " | ";
        row += payload_name(event->payload_state);
        if (spec.filter.sequence && !capture.modules().modules().empty()) {
            const auto address = event->sample.instruction_pointer;
            const auto id = event->profile_state == ProfileState::decoded
                                ? capture.module_for(*event, address)
                                : 0;
            row += " | ";
            append_identity(row, 'M', id);
            if (const auto *module = capture.modules().by_id(id)) {
                row += " + ";
                append_address(row, address - module->image.base);
            }
        }
        if (spec.filter.sequence && capture.symbols()) {
            const auto key =
                event->profile_state == ProfileState::decoded
                    ? capture.symbol_address(*event,
                                             event->sample.instruction_pointer)
                    : SymbolAddress{};
            const auto *symbol = capture.symbols()->at(key);
            row += " | ";
            append_function(row, capture, key.module, symbol);
            row += " | ";
            append_source(row, symbol);
        }
        if (spec.filter.sequence) {
            if (const auto *path = capture.switch_out_path(event->sequence)) {
                const auto &frames = path->frames;
                row += " | ";
                const auto shown = std::min(spec.max_depth, frames.size());
                for (std::size_t i = 0; i < shown; ++i) {
                    if (i != 0) {
                        row += ", ";
                    }
                    append_address(row, frames[i]);
                    if (const auto &symbols = capture.symbols(); symbols && path->first_sample_ns != unknown_time) {
                        if (const auto *symbol = symbols->at(capture.symbol_address(*path, frames[i]))) {
                            row += " (";
                            append_symbol(row, symbol->name);
                            if (symbol->line != 0 || symbol->outer_line != 0) {
                                row += " at ";
                                append_offcpu_source(row, symbol);
                            }
                            row += ')';
                        }
                    }
                }
                if (shown < frames.size()) {
                    row += " (";
                    append_number(row, frames.size());
                    row += " frames total)";
                }
            }
        }
        if (spec.all_properties || !spec.fields.empty()) {
            const auto properties = capture.properties(*event);
            if (spec.all_properties) {
                row += " | ";
                bool first = true;
                for (const auto &property : properties) {
                    if (!first) {
                        row += "; ";
                    }
                    first = false;
                    append_escaped(row, capture.property_name(property));
                    row += '=';
                    append_property(row, property.value);
                }
                if (first) {
                    row += "N/A";
                }
            }
            for (const auto &name : spec.fields) {
                row += " | ";
                const auto found = std::ranges::find_if(
                    properties, [&](const Property &property) {
                        return capture.property_name(property) == name;
                    });
                if (found == properties.end()) {
                    row += "N/A";
                } else {
                    append_property(row, found->value);
                }
            }
        }
    } else if (const auto *provider = std::get_if<ProviderRow>(&item)) {
        row += "| " + provider_text(provider->provider);
        cell(provider->count);
    } else if (const auto *hotspot = std::get_if<HotspotRow>(&item)) {
        row += "| ";
        append_number(row, hotspot->sample.thread_id);
        row += " | ";
        append_address(row, hotspot->sample.instruction_pointer);
        cell(hotspot->count);
        if (capture.metadata().source == CaptureSource::perf) {
            if (hotspot->period) {
                cell(*hotspot->period);
            } else {
                row += " | N/A";
            }
        }
        row += " | E";
        append_number(row, hotspot->evidence);
        row += " | ";
        append_identity(row, 'S', hotspot->stack);
    } else if (const auto *function = std::get_if<FunctionRow>(&item)) {
        row += "| ";
        append_scope(row, function->scope);
        row += " | ";
        append_identity(row, 'M', function->location.module);
        row += " | ";
        append_address(row, function->location.module == 0
                                ? function->ip
                                : function->location.rva);
        row += " | ";
        const auto *symbol = function->sample_symbol(capture);
        append_function(row, capture, function->location.module, symbol);
        row += " | ";
        append_source(row, symbol);
        cell(function->count);
        if (spec.sort == QuerySort::period_desc) {
            if (function->period) {
                cell(*function->period);
            } else {
                row += " | N/A";
            }
            cell(function->known_periods);
        }
        row += " | ";
        append_identity(row, 'E', function->evidence);
        row += " | ";
        append_identity(row, 'S', function->stack);
    } else if (const auto *node = std::get_if<CallTreeRow>(&item)) {
        row += "| ";
        append_number(row, node->id);
        cell(node->parent);
        cell(node->depth);
        row += " | ";
        append_scope(row, node->scope);
        row += " | ";
        append_address(row, node->address);
        cell(node->inclusive);
        cell(node->self);
        if (calltree_sorts_by_period(spec.sort)) {
            const auto period = [&](const CallTreePeriod &weight, std::size_t count) {
                if (count == 0 || weight.known) {
                    cell(weight.sum);
                } else {
                    row += " | N/A";
                }
                cell(weight.known);
            };
            period(node->inclusive_period, node->inclusive);
            period(node->self_period, node->self);
        }
        row += " | ";
        append_identity(row, 'E', node->evidence);
        row += " | ";
        append_identity(row, 'S', node->stack);
    } else if (const auto *diagnosis = std::get_if<DiagnosisRow>(&item)) {
        row += "| ";
        row += finding_rule_name(diagnosis->rule);
        row += " | ";
        switch (diagnosis->state) {
        case DiagnosisState::observation: row += "Observation"; break;
        case DiagnosisState::threshold_not_met: row += "Threshold not met"; break;
        case DiagnosisState::insufficient: row += "Insufficient observations"; break;
        case DiagnosisState::missing: row += "Missing evidence"; break;
        case DiagnosisState::metric_needed: row += "Select a perf event"; break;
        }
        cell(diagnosis->summary.threshold);
        row += ' ';
        row += finding_rule_unit(diagnosis->rule);
        cell(diagnosis->summary.minimum);
        if (diagnosis->state == DiagnosisState::missing ||
            diagnosis->state == DiagnosisState::metric_needed) {
            row += " | N/A | N/A";
        } else {
            cell(diagnosis->summary.observations);
            cell(diagnosis->matches);
        }
        if (const auto *integer = std::get_if<std::uint64_t>(&diagnosis->measurement)) {
            cell(*integer);
        } else if (const auto *decimal = std::get_if<double>(&diagnosis->measurement)) {
            row += " | ";
            append_statistic(row, *decimal);
        } else {
            row += " | N/A";
        }
        row += " | ";
        append_identity(row, 'E', diagnosis->evidence);
        row += " | ";
        row += finding_rule_basis(diagnosis->rule);
        row += ". ";
        row += finding_rule_limitation(diagnosis->rule);
        if (diagnosis->rule == FindingRule::cpu_function_share && diagnosis->state != DiagnosisState::metric_needed) {
            row += " Symbolized: ";
            append_number(row, diagnosis->summary.symbolized_samples);
            row += '/';
            append_number(row, diagnosis->summary.observations);
            row += '.';
            if (diagnosis->leading_function) {
                const auto &function = *diagnosis->leading_function;
                row += " Leader: ";
                append_function(row, capture, function.location.module, function.sample_symbol(capture));
                row += " in ";
                append_identity(row, 'M', function.location.module);
                row += ".";
            }
        }
        if (diagnosis->rule == FindingRule::usb_failures &&
            (capture.usb().undecoded() || capture.usb().omitted())) {
            row += " Capture-wide undecoded or omitted USB records: ";
            append_number(row, capture.usb().undecoded() + capture.usb().omitted());
            row += '.';
        }
        if (diagnosis->unresolved_identity_count) {
            row += " Unresolved identities: ";
            append_number(row, diagnosis->unresolved_identity_count);
            row += '.';
        }
        if (diagnosis->undecidable_count) {
            row += " Undecidable filters: ";
            append_number(row, diagnosis->undecidable_count);
            row += '.';
        }
        if (diagnosis->present_spike) {
            const auto &spike = *diagnosis->present_spike;
            row += " PID ";
            append_number(row, spike.pid);
            row += ".";
            if (spike.median_ns) {
                row += " Interval ";
                append_number(row, spike.last.ns - spike.first.ns);
                row += " ns against median ";
                append_number(row, spike.median_ns);
                row += " ns in ";
                append_number(row, spike.observations);
                row += " pairs.";
            }
        }
        if (diagnosis->rss_growth) {
            const auto &growth = *diagnosis->rss_growth;
            row += " Process ";
            append_identity(row, 'P', growth.process);
            row += ".";
        }
        if (diagnosis->summary.futex) {
            row += ' ';
            append_futex_coverage(row, *diagnosis->summary.futex);
            if (diagnosis->longest_futex_wait) {
                const auto &wait = *diagnosis->longest_futex_wait;
                row += " Address ";
                append_address(row, wait.address);
                row += " between ";
                append_identity(row, 'E', wait.first.sequence);
                row += " and ";
                append_identity(row, 'E', wait.last.sequence);
                row += '.';
            }
        }
    } else if (const auto *spike = std::get_if<PresentFinding>(&item)) {
        row += "| ";
        append_number(row, spike->first.ns);
        cell(spike->last.ns);
        cell(spike->last.ns - spike->first.ns);
        cell(spike->pid);
        row += " | ";
        append_identity(row, 'P', spike->process);
        row += " | ";
        append_address(row, spike->swap_chain);
        cell(spike->observations);
        if (spike->median_ns) {
            cell(spike->median_ns);
            if (spike->relative_threshold_ns) {
                cell(*spike->relative_threshold_ns);
            } else {
                row += " | N/A";
            }
        }
        row += " | ";
        append_identity(row, 'E', spike->first.sequence);
        row += " | ";
        append_identity(row, 'E', spike->last.sequence);
    } else if (const auto *wait = std::get_if<FutexFinding>(&item)) {
        row += "| ";
        append_number(row, wait->first.ns);
        cell(wait->last.ns);
        cell(wait->last.ns - wait->first.ns);
        cell(wait->pid);
        cell(wait->tid);
        row += " | ";
        append_address(row, wait->address);
        row += " | ";
        append_identity(row, 'E', wait->first.sequence);
        row += " | ";
        append_identity(row, 'E', wait->last.sequence);
    } else if (const auto *growth = std::get_if<RssFinding>(&item)) {
        row += "| ";
        append_identity(row, 'P', growth->process);
        cell(growth->mm_id);
        cell(growth->perf_event);
        cell(growth->first.ns);
        cell(growth->last.ns);
        cell(growth->low_bytes);
        cell(growth->peak_bytes);
        cell(growth->growth_bytes());
        cell(growth->observations);
        row += " | ";
        append_identity(row, 'E', growth->first.sequence);
        row += " | ";
        append_identity(row, 'E', growth->last.sequence);
    } else if (const auto *burst = std::get_if<PageFaultFinding>(&item)) {
        row += "| ";
        append_number(row, burst->perf_event);
        cell(burst->first.ns);
        cell(burst->last.ns);
        cell(burst->faults);
        row += " | ";
        append_identity(row, 'E', burst->first.sequence);
        row += " | ";
        append_identity(row, 'E', burst->last.sequence);
    } else if (const auto *ready = std::get_if<ReadyFinding>(&item)) {
        row += "| ";
        append_number(row, ready->count);
        cell(ready->summary.p50_ns);
        cell(ready->summary.p95_ns);
        cell(ready->summary.p99_ns);
        cell(ready->summary.max_ns);
        row += " | ";
        append_identity(row, 'E', ready->summary.p99_first_evidence);
        row += " | ";
        append_identity(row, 'E', ready->summary.p99_last_evidence);
    } else if (const auto *burst = std::get_if<TimelineRow>(&item);
               spec.view == View::findings && burst) {
        row += "| ";
        append_number(row, burst->start);
        cell(burst->end);
        cell(burst->observed);
        cell(burst->sum);
        row += " | ";
        append_statistic(row,
                         static_cast<double>(burst->sum) * 1e9 /
                             static_cast<double>(burst->end - burst->start));
        row += " | ";
        append_identity(row, 'E', burst->first_observed_evidence);
        row += " | ";
        append_identity(row, 'E', burst->last_observed_evidence);
    } else if (const auto *bucket = std::get_if<TimelineRow>(&item)) {
        if (!spec.metrics.empty()) {
            row += "| ";
            append_number(row, bucket->start);
            cell(bucket->end);
            if (!spec.group_by.empty()) {
                row += " | ";
                append_escaped(row, bucket->group);
            }
            for (const auto measure : spec.metrics) {
                append_projection_cell(row, projected_value(measure, *bucket, spec));
            }
            for (const auto component : projection_components(spec)) {
                if (component) {
                    append_projection_cell(row, projected_value(*component, *bucket, spec));
                }
            }
            append_histogram_counts(row, *bucket);
            if (spec.metric && timeline_has_evidence_pair(*spec.metric)) {
                row += " | ";
                append_identity(row, 'E', bucket->rank_request);
            }
            row += " | ";
            append_identity(row, 'E', spec.metric == TimelineMetric::perf_stat_delta || bucket->rank_evidence
                                          ? bucket->rank_evidence : bucket->first_evidence);
            row += " |\n";
            return;
        }
        const auto metric = spec.metric.value_or(TimelineMetric::events);
        const bool rate = timeline_has_rate(metric);
        const bool gpu_active = metric == TimelineMetric::dxgkrnl_render_active_ns;
        const bool has_sum =
            !bucket->overflow &&
            (bucket->observed != 0 || ((rate || gpu_active) && bucket->records == 0));
        row += "| ";
        append_number(row, bucket->start);
        cell(bucket->end);
        if (!spec.group_by.empty()) {
            row += " | ";
            append_escaped(row, bucket->group);
        }
        if (bucket->outside_scheduler_retention) {
            row += " | N/A | N/A";
        } else {
            cell(bucket->records);
            cell(bucket->observed);
        }
        if (!timeline_is_memory_gauge(metric)) {
            if (has_sum) {
                cell(bucket->sum);
            } else {
                row += " | N/A";
            }
        }
        if (bucket->observed != 0) {
            cell(bucket->minimum);
            if (has_sum) {
                row += " | ";
                append_statistic(row,
                                 static_cast<double>(bucket->sum) /
                                     static_cast<double>(bucket->observed));
            } else {
                row += " | N/A";
            }
            cell(bucket->maximum);
        } else {
            row += " | N/A | N/A | N/A";
        }
        if (rate) {
            if (has_sum) {
                row += " | ";
                append_statistic(
                    row, static_cast<double>(bucket->sum) * 1e9 /
                             static_cast<double>(bucket->end - bucket->start));
            } else {
                row += " | N/A";
            }
        } else if (gpu_active) {
            append_projection_cell(row, projected_value(QueryMeasure::active_percent, *bucket, spec));
        }
        const auto keys = timeline_sort_keys(spec);
        for (const auto key : keys) {
            if (const auto index = timeline_quantile(key.field)) {
                if (bucket->observed) {
                    cell(bucket->quantiles[*index]);
                } else {
                    row += " | N/A";
                }
            } else if (key.field == GroupSortField::failures) {
                cell(bucket->known_status);
                if (bucket->known_status || bucket->records == 0) {
                    cell(bucket->failed);
                } else {
                    row += " | N/A";
                }
            } else if (key.field == GroupSortField::busy_percent) {
                append_projection_cell(row, projected_value(QueryMeasure::busy_percent, *bucket, spec));
                append_projection_cell(row, projected_value(QueryMeasure::coverage_percent, *bucket, spec));
            } else if (key.field == GroupSortField::above_threshold || key.field == GroupSortField::at_or_above_threshold) {
                const auto measure = key.field == GroupSortField::above_threshold ? QueryMeasure::above_threshold
                                                                                 : QueryMeasure::at_or_above_threshold;
                append_projection_cell(row, projected_value(measure, *bucket, spec));
            }
        }
        append_histogram_counts(row, *bucket);
        if (!keys.empty()) {
            if (timeline_has_evidence_pair(metric)) {
                row += " | ";
                append_identity(row, 'E', bucket->rank_request);
            }
            row += " | ";
            append_identity(row, 'E', bucket->rank_evidence);
        }
        row += " | ";
        append_identity(row, 'E', bucket->first_evidence);
        row += " | ";
        append_identity(row, 'E', bucket->last_evidence);
    } else if (const auto *group = std::get_if<GroupRow>(&item)) {
        row += "| ";
        append_escaped(row, group->label);
        if (!spec.metrics.empty()) {
            for (const auto measure : spec.metrics) {
                append_projection_cell(row, projected_value(measure, *group, spec, result));
            }
            for (const auto component : projection_components(spec)) {
                if (component) {
                    append_projection_cell(row, projected_value(*component, *group, spec, result));
                }
            }
            row += " | ";
            append_identity(row, 'E', group->rank_evidence ? group->rank_evidence : group->representative);
            row += " |\n";
            return;
        }
        cell(group->count);
        if (spec.view == View::events || spec.view == View::cpu_hotspots) {
            if (spec.distinct_by) {
                cell(group->distinct_known);
                cell(group->count - group->distinct_known);
                cell(group->distinct_count);
            }
            if (spec.view == View::cpu_hotspots &&
                capture.metadata().source == CaptureSource::perf) {
                cell(group->known_periods);
                if (group->known_periods) {
                    cell(group->period);
                } else {
                    row += " | N/A";
                }
            }
            row += " | ";
            append_identity(row, 'E', group->representative);
            row += " |\n";
            return;
        }
        cell(group->known_status);
        if (group->known_status != 0) {
            cell(group->failed);
        } else {
            row += " | N/A";
        }
        cell(group->known_bytes);
        if (group->known_bytes != 0) {
            cell(group->bytes);
        } else {
            row += " | N/A";
        }
        cell(group->durations);
        if (group->durations != 0) {
            cell(group->p50);
            cell(group->p95);
            cell(group->p99);
            cell(group->maximum);
        } else {
            row += " | N/A | N/A | N/A | N/A";
        }
        row += " | ";
        append_identity(row, 'E', group->p99_evidence);
        row += " | ";
        append_identity(row, 'E', group->evidence);
        if (group_needs_duration_stats(spec)) {
            cell(group->count - group->durations);
            if (const auto &stats = group->duration_stats) {
                if (stats->sum) {
                    cell(*stats->sum);
                } else {
                    row += " | Overflow";
                }
                cell(stats->minimum);
                for (const auto value : {stats->mean, stats->variance,
                                         std::sqrt(stats->variance)}) {
                    row += " | ";
                    append_statistic(row, value);
                }
                cell(stats->p90);
                cell(stats->p999);
                for (const auto evidence : {stats->min_evidence, stats->p90_evidence,
                                            stats->p999_evidence}) {
                    row += " | ";
                    append_identity(row, 'E', evidence);
                }
            } else {
                row += " | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A | N/A";
            }
        }
    } else if (const auto *usb = std::get_if<UsbOperation>(&item)) {
        row += "| ";
        append_number(row, usb->completed.ns);
        if (spec.view == View::findings) {
            if (spec.rule == FindingRule::usb_latency) {
                cell(usb->completed.ns - usb->started.ns);
            }
            cell(usb->cpu);
            cell(usb->device);
            if (usb->pipe != 0) {
                cell(usb->pipe);
            } else {
                row += " | N/A";
            }
            if (spec.rule == FindingRule::usb_failures) {
                row += " | ";
                append_address(row, usb->usbd_status);
                row += " | ";
                if (usb->nt_status) {
                    append_address(row, *usb->nt_status);
                } else {
                    row += "N/A";
                }
            }
            row += " | ";
            append_identity(row, 'E', usb->started.sequence);
            row += " | ";
            append_identity(row, 'E', usb->completed.sequence);
            row += " |\n";
            return;
        }
        row += usb->provider == UsbProvider::ucx ? " | UCX" : " | USBPORT";
        switch (usb->kind) {
        case UsbTransfer::control:
            row += " | Control";
            break;
        case UsbTransfer::control_ex:
            row += " | Control EX";
            break;
        case UsbTransfer::bulk_or_interrupt:
            row += " | Bulk/interrupt";
            break;
        case UsbTransfer::isochronous:
            row += " | Isochronous";
            break;
        }
        if (usb->requested_bytes) {
            cell(*usb->requested_bytes);
        } else {
            row += " | N/A";
        }
        if (usb->transferred_bytes) {
            cell(*usb->transferred_bytes);
        } else {
            row += " | N/A";
        }
        if (usb->started.ns != unknown_time) {
            cell(usb->completed.ns - usb->started.ns);
        } else {
            row += " | N/A";
        }
        cell(usb->cpu);
        row += " | ";
        append_address(row, usb->usbd_status);
        row += " | ";
        if (usb->nt_status) {
            append_address(row, *usb->nt_status);
        } else {
            row += "N/A";
        }
        if (capture.usb().has_isochronous()) {
            if (usb->packets) {
                cell(usb->packets->total);
                cell(usb->packets->errors);
            } else {
                row += " | N/A | N/A";
            }
        }
        row += " | ";
        append_identity(row, 'E', usb->started.sequence);
        row += " | ";
        append_identity(row, 'E', usb->completed.sequence);
        cell(usb->device);
        if (usb->pipe != 0) {
            cell(usb->pipe);
        } else {
            row += " | N/A";
        }
    } else if (const auto *file = std::get_if<FileOperation>(&item)) {
        const bool perf = capture.metadata().source == CaptureSource::perf;
        row += "| ";
        append_number(row, file->started.ns);
        row += file->kind == FileOperationKind::write ? " | Write"
               : file->kind == FileOperationKind::sync ? " | Sync"
                                                       : " | Read";
        if (file->has_request) {
            cell(file->requested);
        } else {
            row += " | N/A";
        }
        if (file->has_transfer) {
            cell(file->transferred);
        } else {
            row += " | N/A";
        }
        if (file->completed.ns != unknown_time) {
            cell(file->completed.ns);
            cell(file->completed.ns - file->started.ns);
            if (!file->status_known) {
                row += " | N/A";
            } else if (perf) {
                cell(file->status);
            } else {
                row += " | ";
                append_address(row, file->status);
            }
        } else {
            row += " | N/A | N/A | N/A";
        }
        schedule_context(*file);
        row += " | ";
        if (perf) {
            row += file->descriptor ? std::to_string(*file->descriptor) : "N/A";
        } else {
            const auto path = capture.files().path(file->path);
            append_escaped(row, path.empty() ? "N/A" : path);
            row += " | ";
            append_identity(row, 'E', file->name_evidence);
        }
        row += " | ";
        append_identity(row, 'E', file->started.sequence);
        row += " | ";
        append_identity(row, 'E', file->completed.sequence);
    } else if (const auto *disk = std::get_if<DiskOperation>(&item)) {
        row += "| ";
        append_number(row, disk->completed.ns);
        row += disk->kind == DiskOperationKind::read    ? " | Read"
               : disk->kind == DiskOperationKind::write ? " | Write"
                                                        : " | Flush";
        const bool perf = capture.metadata().source == CaptureSource::perf;
        if (perf) {
            cell(disk->disk >> 20);
            row += ':';
            append_number(row, disk->disk & ((1U << 20) - 1));
        } else {
            cell(disk->disk);
        }
        if (disk->kind == DiskOperationKind::flush || !disk->has_transfer) {
            row += " | N/A";
        } else {
            cell(disk->bytes);
        }
        if (perf) {
            row += " | ";
            row += disk->has_completion_status() ? std::to_string(disk->completion_error)
                                                : "N/A";
            row += " | N/A";
            if (disk->cpu == UINT16_MAX) {
                row += " | N/A";
            } else {
                cell(disk->cpu);
            }
            row += " | ";
            append_identity(row, 'E', disk->completed.sequence);
            row += " |\n";
            return;
        }
        if (disk->started.ns == unknown_time) {
            row += " | N/A | N/A";
        } else {
            cell(disk->started.ns);
            cell(disk->completed.ns - disk->started.ns);
        }
        schedule_context(*disk);
        row += " | ";
        append_identity(row, 'E', disk->started.sequence);
        row += " | ";
        append_identity(row, 'E', disk->completed.sequence);
    } else if (const auto *ready = std::get_if<ReadyInterval>(&item)) {
        const auto &interval = ready->latency;
        row += "| ";
        append_number(row, interval.first.ns);
        cell(interval.last.ns);
        cell(interval.last.ns - interval.first.ns);
        if (ready->blocked_since.ns == unknown_time) {
            row += " | N/A | N/A";
        } else {
            cell(interval.first.ns - ready->blocked_since.ns);
            cell(ready->wait_reason);
        }
        schedule_context(interval);
        row += " | ";
        append_identity(row, 'E', ready->blocked_since.sequence);
        if (capture.metadata().source == CaptureSource::perf) {
            row += ready->ready_from_switch ? " | Runnable switch-out"
                                            : " | Wakeup";
        } else {
            row += ready->ready_from_switch ? " | CSwitch Ready"
                                            : " | ReadyThread";
        }
        row += " | ";
        append_identity(row, 'E', interval.first.sequence);
        row += " | ";
        append_identity(row, 'E', interval.last.sequence);
    } else if (const auto *offcpu = std::get_if<OffcpuRow>(&item)) {
        const bool tree = spec.view == View::offcpu_calltree;
        row += "| ";
        if (tree) {
            append_number(row, offcpu->id);
            cell(offcpu->parent);
            cell(offcpu->depth);
            row += " | ";
        }
        append_scope(row, offcpu->scope);
        row += " | ";
        append_identity(row, 'M', offcpu->location.module);
        row += " | ";
        append_address(row, offcpu->address);
        if (!tree) {
            cell(offcpu->depth);
        }
        cell(offcpu->inclusive.intervals);
        cell(offcpu->inclusive.total_ns());
        if (tree) {
            cell(offcpu->self.total_ns());
        }
        cell(offcpu->inclusive.blocked_ns);
        cell(offcpu->inclusive.ready_ns);
        for (const auto id : {offcpu->evidence.start.sequence, offcpu->evidence.wakeup.sequence,
                              offcpu->evidence.end.sequence}) {
            row += " | ";
            append_identity(row, 'E', id);
        }
        if (const auto &symbols = capture.symbols()) {
            const auto location = tree || offcpu->representative.module == 0
                                      ? offcpu->location : offcpu->representative;
            const auto *symbol = symbols->at(location);
            row += " | ";
            if (location.module == 0) {
                row += "N/A";
            } else {
                if (!tree) {
                    append_identity(row, 'M', location.module);
                    row += " + ";
                }
                append_address(row, location.rva);
            }
            row += " | ";
            append_function(row, capture, location.module, symbol);
            row += " | ";
            append_offcpu_source(row, symbol);
        }
    } else if (const auto *notice = std::get_if<SchedulerNoticeRow>(&item)) {
        row += "| ";
        append_time(row, notice->time.ns);
        row += notice->kind == SchedulerNoticeKind::migration ? " | Migrate"
             : notice->kind == SchedulerNoticeKind::wakeup_new ? " | Wakeup new" : " | Wakeup";
        const auto known = [&](auto value, auto missing) {
            if (value == missing) {
                row += " | N/A";
            } else {
                cell(value);
            }
        };
        known(notice->tid, unknown_os_id);
        known(notice->pid, unknown_os_id);
        row += " | ";
        append_identity(row, 'T', notice->context.thread);
        row += " | ";
        append_identity(row, 'P', notice->context.process);
        known(notice->emitter_tid, unknown_os_id);
        known(notice->cpu, UINT16_MAX);
        if (notice->kind == SchedulerNoticeKind::migration) {
            known(notice->from_cpu.value_or(UINT16_MAX), UINT16_MAX);
        }
        known(notice->to_cpu.value_or(UINT16_MAX), UINT16_MAX);
        row += " | ";
        append_identity(row, 'E', notice->time.sequence);
    } else if (const auto *interval = std::get_if<ScheduledInterval>(&item)) {
        row += "| ";
        append_number(row, interval->first.ns);
        cell(interval->last.ns);
        cell(interval->last.ns - interval->first.ns);
        schedule_context(*interval);
        row += " | ";
        append_identity(row, 'E', interval->first.sequence);
        row += " | ";
        append_identity(row, 'E', interval->last.sequence);
    } else if (const auto *frame = std::get_if<StackFrameRow>(&item)) {
        row += "| ";
        append_number(row, frame->index);
        row += " | ";
        append_address(row, frame->address);
        if (const auto &symbols = capture.symbols()) {
            const auto *path = capture.stacks().path(spec.filter.stack.value_or(0));
            const auto key = path ? capture.symbol_address(*path, frame->address)
                                  : SymbolAddress{};
            row += " | ";
            append_identity(row, 'M', key.module);
            row += " | ";
            if (key.module != 0) {
                append_address(row, key.rva);
            } else {
                row += "N/A";
            }
            row += " | ";
            const auto *symbol = symbols->at(key);
            append_function(row, capture, key.module, symbol);
            row += " | ";
            append_source(row, symbol);
        }
    } else if (const auto *entry = std::get_if<ModuleRow>(&item)) {
        const auto &module = *capture.modules().by_id(entry->id);
        const auto &image = module.image;
        row += "| ";
        append_identity(row, 'M', entry->id);
        row += " | ";
        append_identity(row, 'P', module.process);
        cell(image.pid);
        row += " | ";
        append_address(row, image.base);
        cell(image.size);
        row += " | ";
        append_escaped(row, image.path.empty() ? "N/A" : image.path);
        cell(image.time.ns);
        row += " | ";
        row += transition_name(image.transition);
        row += " | ";
        if (module.end) {
            append_number(row, module.end->ns);
        } else {
            row += "N/A";
        }
        row += " | ";
        append_address(row, capture.metadata().source == CaptureSource::perf
                                ? image.file_offset : image.timestamp);
        row += " | ";
        if (capture.metadata().source == CaptureSource::perf) {
            append_escaped(row, image.build_id.empty() ? "N/A" : image.build_id);
        } else {
            append_address(row, image.checksum);
        }
        row += " | ";
        append_identity(row, 'E', image.time.sequence);
        if (module.end_evidence != 0) {
            row += ", ";
            append_identity(row, 'E', module.end_evidence);
        }
    } else if (const auto *entity = std::get_if<EntityRow>(&item)) {
        const auto &instance =
            *capture.identities().by_id(entity->kind, entity->id);
        const bool process = entity->kind == EntityKind::process;
        row += "| ";
        append_identity(row, process ? 'P' : 'T', entity->id);
        cell(instance.os_id);
        if (process) {
            row += " | ";
            append_escaped(row,
                           instance.image.empty() ? "N/A" : instance.image);
        } else {
            cell(instance.owner_pid);
            row += " | ";
            append_identity(row, 'P', instance.owner_instance);
        }
        cell(instance.first.ns);
        row += " | ";
        row += transition_name(instance.origin);
        row += " | ";
        if (instance.end && *instance.end > instance.first) {
            append_number(row, instance.end->ns);
            row += instance.owner_ended ? " | owner-end"
                   : instance.replaced  ? " | reused"
                                        : " | end";
        } else {
            row += instance.end ? "N/A | point" : "N/A | open";
        }
        row += " | ";
        append_identity(row, 'E', instance.first.sequence);
        if (instance.end_evidence &&
            instance.end_evidence != instance.first.sequence) {
            row += ", ";
            append_identity(row, 'E', instance.end_evidence);
        }
    } else {
        row += "| ";
        append_number(row, capture.events().size());
        cell(std::get<std::size_t>(item));
        row += " | ";
        const auto &metadata = capture.metadata();
        append_time(row, metadata.duration_ns);
        cell(metadata.cpu_count);
        cell(metadata.pointer_size);
        cell(metadata.buffers_read);
        cell(metadata.metadata_records);
    }
    row += " |\n";
}

} // namespace

Result<RequestStackPage> inspect_request_stack(const CaptureSnapshot &capture, const std::filesystem::path &source,
                                          const QuerySpec &spec, std::string_view artifact,
                                          std::stop_token stop, const std::filesystem::path &symbol_root) {
    if (!spec.filter.sequence || capture.metadata().source != CaptureSource::etl ||
        source.extension().string().size() != 4 || !contains_text(source.extension().string(), ".etl")) {
        return std::unexpected("STACK_UNAVAILABLE: supply an E ID and its original ETL");
    }
    const auto plan = execute_query(capture, spec, stop);
    if (!plan) {
        return std::unexpected(plan.error());
    }
    if (plan->items.empty()) {
        return std::unexpected("EVENT_NOT_FOUND: request is absent from the capture");
    }
    const auto &event = std::get<Event>(plan->items.front());
    const auto walk = read_etl_source_stack(source, capture, event, stop);
    if (!walk) {
        return std::unexpected(walk.error());
    }
    using namespace markdown;
    RequestStackPage page{.event = event, .stackwalk = walk->walk, .definition = walk->definition,
                          .user_stackwalk = walk->user_walk, .user_definition = walk->user_definition,
                          .frames = walk->frames.size(), .fragment = walk->fragment,
                          .switch_in = walk->switch_in};
    auto &text = page.text;
    const bool sample = event.profile_state == ProfileState::decoded;
    text = sample ? "# CPU sample stack\nCapture revision: "
         : walk->switch_in ? "# Switch-in stack\nCapture revision: " : "# File request stack\nCapture revision: ";
    text += capture.revision();
    if (!artifact.empty()) {
        text += "\nArtifact: ";
        text += artifact;
    }
    text += sample ? "\nSample: " : walk->switch_in ? "\nSwitch-in: " : "\nRequest: ";
    append_identity(text, 'E', event.sequence);
    text += walk->definition ? " | StackWalk: " : " | Inline StackWalk: ";
    append_identity(text, 'E', walk->walk);
    if (walk->definition) {
        text += " | Cache definition: ";
        append_identity(text, 'E', walk->definition);
    }
    if (walk->user_walk) {
        text += " | User StackWalk: ";
        append_identity(text, 'E', walk->user_walk);
    }
    if (walk->user_definition) {
        text += " | User cache definition: ";
        append_identity(text, 'E', walk->user_definition);
    }
    text += " | TID: ";
    append_number(text, walk->tid);
    if (walk->fragment) {
        text += "\nStack coverage: only an unambiguous fragment could be recovered.";
    }
    const StackPath scope{.scope = {.process = walk->process}, .frames = {},
                          .first_sample = event.sequence, .first_sample_ns = event.time_ns};
    const auto symbol_address = [&](auto address) {
        return walk->switch_in ? capture.symbol_address(scope, address) : capture.symbol_address(event, address);
    };
    const auto frames = std::span(walk->frames).first(std::min({walk->frames.size(), spec.limit, spec.max_depth}));
    std::vector<SymbolAddress> lookups;
    lookups.reserve(frames.size());
    for (std::size_t i = 0; i < frames.size(); ++i) {
        const auto address = frames[i];
        // Caller frames contain return addresses rather than sampled IPs.
        lookups.push_back(symbol_address(address - (i != 0 && address != 0)));
    }
    SymbolIndex source_symbols;
    if (!symbol_root.empty()) {
        auto resolved = resolve_local_stack_symbols(capture, symbol_root, lookups, stop);
        if (!resolved) {
            return std::unexpected(std::move(resolved.error()));
        }
        source_symbols = std::move(*resolved);
    }
    const auto frame_symbol = [&](SymbolAddress key) -> const ResolvedSymbol * {
        const auto *symbol = capture.symbols() ? capture.symbols()->at(key) : nullptr;
        return symbol ? symbol : source_symbols.at(key);
    };
    const bool source_column = !symbol_root.empty() && std::ranges::any_of(lookups, [&](SymbolAddress key) {
        const auto *symbol = frame_symbol(key);
        return symbol && symbol->line != 0;
    });
    text += "\n\n| Address | Module | RVA |";
    if (walk->switch_in) {
        text += " Image |";
    }
    if (!symbol_root.empty()) {
        text += " Function |";
    }
    if (source_column) {
        text += " Source |";
    }
    text += "\n|---|---|---|";
    if (walk->switch_in) {
        text += "---|";
    }
    if (!symbol_root.empty()) {
        text += "---|";
    }
    if (source_column) {
        text += "---|";
    }
    text += '\n';
    const auto process = walk->switch_in ? walk->process : capture.context(event).process;
    bool suggested_module_has_symbol = false;
    constexpr auto omitted = "Additional frames omitted.\n";
    PageBudget budget(spec.max_bytes, spec.max_tokens, text);
    if (!budget.try_add({})) {
        return std::unexpected("BUDGET_EXCEEDED: stack table header exceeds the requested limit");
    }
    for (std::size_t i = 0; i < frames.size(); ++i) {
        const auto address = frames[i];
        const auto location = symbol_address(address);
        std::string row = "| ";
        append_address(row, address);
        row += " | ";
        append_identity(row, 'M', location.module);
        row += " | ";
        if (location.module) {
            append_address(row, location.rva);
        } else {
            row += "N/A";
        }
        if (walk->switch_in) {
            row += " | ";
            if (const auto *module = capture.modules().by_id(location.module); module && !module->image.path.empty()) {
                const std::string_view path = module->image.path;
                const auto separator = path.find_last_of("/\\");
                append_escaped(row, separator == path.npos ? path : path.substr(separator + 1));
            } else {
                row += "N/A";
            }
        }
        const auto *symbol = frame_symbol(lookups[i]);
        if (!symbol_root.empty()) {
            row += " | ";
            append_symbol(row, symbol ? std::string_view(symbol->name) : "N/A");
        }
        if (source_column) {
            row += " | ";
            append_source(row, symbol);
        }
        row += " |\n";
        const bool more = i + 1 < walk->frames.size();
        if (!budget.try_add(row, more ? omitted : "")) {
            if (i == 0) {
                return std::unexpected("BUDGET_EXCEEDED: first stack frame exceeds the requested limit");
            }
            break;
        }
        text += row;
        ++page.returned;
        page.resolved += !symbol_root.empty() && symbol != nullptr;
        page.source_frames += source_column && symbol && symbol->line != 0;
        if (process != 0 && (!page.suggested_module || (!suggested_module_has_symbol && symbol))) {
            const auto *mapping = capture.modules().by_id(location.module);
            if (mapping && mapping->process == process) {
                page.suggested_module = location.module;
                suggested_module_has_symbol = symbol != nullptr;
            }
        }
    }
    if (page.returned < page.frames) {
        text += omitted;
    }
    return page;
}

std::string describe_event_filters(const EventFilter &filter) {
    std::string summary;
    if (!append_filters(summary, filter)) {
        return "all retained headers";
    }
    return summary.substr(std::string_view("\nFilters: ").size());
}

std::string describe_perf_catalog(const CaptureSnapshot &capture) {
    const auto &metadata = capture.metadata();
    if (metadata.source != CaptureSource::perf) {
        return {};
    }
    std::string text = "Source: Linux perf\nClock origin (source ns): ";
    append_number(text, metadata.clock_origin_ns);
    text += "\nReported losses: ";
    append_number(text, metadata.source_lost_samples);
    text += " | Unsupported or partial records: ";
    append_number(text, metadata.source_unsupported_records);
    text += "\nPerf event IDs (filter.perf_event):\n";
    for (std::size_t i = 0; i < metadata.perf_metrics.size(); ++i) {
        const auto &metric = metadata.perf_metrics[i];
        text += "- ";
        append_number(text, i + 1);
        text += ' ';
        append_escaped(text, metric.name);
        text += " (";
        append_number(text, metric.samples);
        text += " CPU samples)";
        if (is_perf_file_entry(metric)) {
            text += " | file.io entry";
        }
        if (metric.has_period() && metric.samples != 0) {
            text += " | Sampled periods in ";
            text += metric.period_unit();
            if (!metric.records_period()) {
                text += " (fixed recording attribute)";
            }
        }
        if (metric.timed_stat_deltas != 0) {
            text += " | Timed stat deltas: ";
            append_number(text, metric.timed_stat_deltas);
            text += " in ";
            text += metric.stat_unit();
        }
        if (metric.recording && metric.samples != 0) {
            const auto &recording = *metric.recording;
            text += recording.frequency ? " | Target (Hz): " : " | Target period: ";
            append_number(text, recording.target);
            for (const auto &[flag, name] : PerfRecording::scope_flags) {
                if ((recording.scope & flag) != 0) {
                    text += " | ";
                    text += name;
                }
            }
        }
        text += '\n';
    }
    return text;
}

Result<MarkdownPage> render_markdown(const CaptureSnapshot &capture,
                                     const QuerySpec &spec,
                                     const QueryResult &result,
                                     std::string_view artifact,
                                     std::stop_token stop) {
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: rendering cancelled");
    }
    MarkdownPage page;
    append_header(page.text, capture, spec, result, artifact);
    PageBudget budget(spec.max_bytes, spec.max_tokens, page.text);
    std::string tail;
    std::string candidate_tail;
    const auto footer = [&](std::string &destination, std::string &cursor,
                            std::size_t returned, std::size_t represented,
                            std::uint64_t represented_weight) {
        format_footer(destination, cursor, result.matched_items, result.offset,
                      returned, result.cursor_prefix);
        if (!spec.group_by.empty() && spec.view != View::timeline) {
            std::string coverage = "\nRecords represented on this page: ";
            append_number(coverage, represented);
            coverage += " / ";
            append_number(coverage, result.grouped_records);
            coverage += " | Groups outside this page: ";
            append_number(coverage, result.group_coverage.matched_groups - returned);
            coverage += '\n';
            if (reports_group_coverage(spec)) {
                const auto &summary = result.group_coverage;
                coverage += "Coverage (";
                coverage += coverage_measure_name(spec.coverage.measure());
                coverage += "): ";
                append_number(coverage, represented_weight);
                coverage += " / ";
                append_number(coverage, summary.weight);
                coverage += " | Displayed share: ";
                if (summary.weight == 0) {
                    coverage += "N/A | Omitted share: N/A";
                } else {
                    append_percentage(coverage, coverage_share(represented_weight, summary.weight));
                    coverage += " | Omitted share: ";
                    append_percentage(coverage, coverage_share(summary.weight - represented_weight,
                                                               summary.weight));
                }
                coverage += " | Known values: ";
                append_number(coverage, summary.known_values);
                coverage += " | Unknown values: ";
                append_number(coverage, result.grouped_records - summary.known_values);
                coverage += " | Groups excluded by policy: ";
                append_number(coverage, summary.matched_groups - result.matched_items);
                coverage += '\n';
                if (spec.coverage.target_bps) {
                    const auto cumulative = summary.prefix_weight + represented_weight;
                    const auto target = coverage_threshold(summary.weight, *spec.coverage.target_bps);
                    coverage += "Coverage target ";
                    append_percentage(coverage, *spec.coverage.target_bps);
                    coverage += ": ";
                    coverage += summary.weight == 0 ? "no positive measured total"
                                : cumulative >= target ? "reached"
                                : summary.eligible_weight < target ? "unattainable with this selection policy"
                                                                   : "more groups available";
                    coverage += " | Weight through this page: ";
                    append_number(coverage, cumulative);
                    coverage += " / ";
                    append_number(coverage, summary.weight);
                    coverage += '\n';
                }
            }
            destination.insert(0, coverage);
        }
    };
    footer(tail, page.next_cursor, 0, 0, 0);
    std::string row;
    std::string candidate_cursor;
    for (const auto &item : result.items) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: rendering cancelled");
        }
        row.clear();
        append_row(row, item, result, capture, spec);
        const auto *group = std::get_if<GroupRow>(&item);
        const auto represented = page.grouped_records + (group ? group->count : 0);
        const auto weight = page.grouped_weight +
                            (group ? group_weight(*group, spec.coverage.measure()) : 0);
        footer(candidate_tail, candidate_cursor, page.returned + 1, represented, weight);
        if (!budget.try_add(row, candidate_tail)) {
            break;
        }
        page.text += row;
        tail.swap(candidate_tail);
        page.next_cursor.swap(candidate_cursor);
        ++page.returned;
        page.grouped_records = represented;
        page.grouped_weight = weight;
    }
    if (!budget.try_add(tail) ||
        (result.offset < result.matched_items && page.returned == 0)) {
        return std::unexpected(
            "BUDGET_EXCEEDED: increase the Markdown budget to fit a page");
    }
    page.text += tail;
    return page;
}

Result<MarkdownPage> query_markdown(const CaptureSnapshot &capture,
                                    const QuerySpec &spec,
                                    std::string_view artifact,
                                    std::stop_token stop) {
    auto result = execute_query(capture, spec, stop);
    if (!result) {
        return std::unexpected(std::move(result.error()));
    }
    return render_markdown(capture, spec, *result, artifact, stop);
}

} // namespace etl2md
