#include "../query/compare_plan.hpp"
#include "etl2md/query.hpp"

#include <algorithm>
#include <charconv>

namespace etl2md {
namespace {

template <typename Number> void append_number(std::string &text, Number value) {
    char buffer[32];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value);
    text.append(buffer, result.ptr);
}

bool timeline_has_rate(TimelineMetric metric) {
    return metric != TimelineMetric::ready_ns &&
           metric != TimelineMetric::scheduled_ns;
}

void append_statistic(std::string &text, double value) {
    char buffer[64];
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

void append_identity(std::string &text, char prefix, std::uint64_t id) {
    if (id == 0) {
        text += "N/A";
    } else {
        text += prefix;
        append_number(text, id);
    }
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

void append_source(std::string &text, const ResolvedSymbol *symbol) {
    if (symbol && symbol->line != 0) {
        append_escaped(text, symbol->file);
        text += ':';
        append_number(text, symbol->line);
    } else {
        text += "N/A";
    }
}

std::string footer(const QueryResult &result, std::size_t count,
                   std::string &cursor) {
    const auto position = result.offset + count;
    cursor = position < result.matched_items
                 ? result.cursor_prefix + std::to_string(position)
                 : "";
    std::string text = "\nMatched: ";
    append_number(text, result.matched_items);
    text += " | Returned: ";
    append_number(text, count);
    text += cursor.empty() ? " | Has more: false\n"
                           : " | Has more: true\nNext cursor: " + cursor + "\n";
    return text;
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
    append_filter("level", filter.level);
    append_filter("opcode", filter.opcode);
    append_filter("sequence", filter.sequence);
    append_filter("pid", filter.pid);
    append_filter("tid", filter.tid);
    append_filter("usb_device", filter.usb_device);
    append_filter("usb_pipe", filter.usb_pipe);
    if (filter.usb_transfer) {
        text += " usb_transfer=";
        text += usb_transfer_name(*filter.usb_transfer);
    }
    if (filter.usb_failed) {
        text +=
            *filter.usb_failed ? " usb_status=failed" : " usb_status=success";
    }
    if (filter.file_write) {
        text += *filter.file_write ? " operation=write" : " operation=read";
    }
    if (filter.path) {
        text += " path=\"";
        append_escaped(text, *filter.path);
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

constexpr std::string_view io_group_table =
    "\n\n| Group | Operations | Known status | Failures | Known bytes | "
    "Observed bytes | Known durations | p50 (ns) | p95 (ns) | p99 (ns) | "
    "Max (ns) | Max evidence |\n"
    "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|\n";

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
    const bool scheduled = spec.view == View::scheduler_running || ready;
    const bool disk_io = spec.view == View::disk_io;
    const bool file_io = spec.view == View::file_io;
    const bool usb_io = spec.view == View::usb_io;
    const bool timeline = spec.view == View::timeline;
    const bool findings = spec.view == View::findings;
    if (!has_filters) {
        text += entity_view              ? " all observed instances"
                : scheduled              ? " all observed intervals"
                : disk_io                ? " all observed disk completions"
                : file_io                ? " all observed file requests"
                : usb_io                 ? " all decoded USB completions"
                : (timeline || findings) ? " complete capture window"
                                         : " all retained headers";
    }
    text += "\nTime: ns from capture start; range [from_ns, to_ns).";
    text += "\nQuality: ETL events lost=";
    append_number(text, capture.metadata().events_lost);
    text += ", buffers lost=";
    append_number(text, capture.metadata().buffers_lost);
    text += ", unknown times=";
    append_number(text, capture.unknown_timestamps());
    text += ", time inversions=";
    append_number(text, capture.time_inversions());
    text += ".\n";
    const bool cpu_view = spec.view == View::cpu_hotspots ||
                          spec.view == View::cpu_calltree ||
                          spec.view == View::cpu_functions;
    if (scheduled || disk_io || file_io || usb_io) {
        text += ready     ? "Selected completed ready intervals: "
                : disk_io ? "Selected disk completions: "
                : file_io ? "Selected file requests: "
                : usb_io  ? "Selected USB completions: "
                          : "Selected scheduled intervals: ";
        append_number(text, disk_io || file_io || usb_io
                                ? result.selected_operations
                                : result.matched_items);
        text += "\n";
    } else if (!cpu_view && !entity_view && !timeline && !findings &&
               spec.view != View::stack) {
        text += "Selected event headers: ";
        append_number(text, result.matched_events);
        text += "\n";
    }
    if (spec.sort != QuerySort::native) {
        text += "Sort: ";
        text += query_sort_name(spec.sort);
        text += "\n";
    }
    if (spec.group_by != IoGroup::none) {
        text += "Grouped by ";
        text += io_group_name(spec.group_by);
        text += ". Percentiles use nearest rank over known paired durations. "
                "Status counts use the recorded completion code.\n";
    }
    if (spec.sort != QuerySort::native || spec.group_by != IoGroup::none ||
        spec.filter.path || spec.filter.usb_device || spec.filter.usb_pipe) {
        const auto next = query_followup(result);
        for (const auto event : {next.start_event, next.end_event}) {
            if (event != 0) {
                text += "Inspect: `etl2md inspect FILE --id ";
                append_identity(text, 'E', event);
                text += "` (match the capture and storage used above).\n";
            }
        }
        if (next.thread != 0 && capture.profile_samples() != 0) {
            text +=
                "Related CPU: `etl2md query FILE --view cpu.hotspots --thread ";
            append_identity(text, 'T', next.thread);
            text += " --from-ns ";
            append_number(text, next.from_ns);
            text += " --to-ns ";
            append_number(text, next.to_ns);
            text += "`.\n";
        }
    }
    if (filter.usb_pipe) {
        text += "Pipe filter undecidable: ";
        append_number(text, result.undecidable_events);
        text += "\n";
    }
    if (filter.path || filter.text || !filter.where.empty()) {
        text += (file_io || spec.metric == TimelineMetric::file_read_bytes ||
                 spec.metric == TimelineMetric::file_write_bytes)
                    ? "Path filter undecidable: "
                    : "Property filter undecidable: ";
        append_number(text, result.undecidable_events);
        text += "\n";
    }
    if ((filter.process || filter.thread || filter.pid || filter.tid ||
         filter.module || filter.symbol) &&
        !entity_view) {
        text += "Identity filter unresolved: ";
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
        text += "Stack coverage: unavailable after exceeding the StackWalk "
                "budget.\n";
    }
    if (cpu_view || spec.view == View::overview) {
        text += "Capture-wide stack coverage: ";
        append_number(text, capture.stacks().linked());
        text += '/';
        append_number(text, capture.profile_samples());
        text += " linked samples. Inline StackWalk records=";
        append_number(text, capture.metadata().stack_walks);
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
            text += "StackWalk association requires a supported raw clock.\n";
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
    switch (spec.view) {
    case View::events:
        text += "\n";
        text +=
            "| Event | Time (ns) | Provider | ID | Version | Opcode | "
            "Level | Header PID | Header TID | CPU | Payload bytes | Sample "
            "TID | Sample IP | Stack | Process | Thread | Payload |";
        if (filter.sequence && !capture.modules().modules().empty()) {
            text += " Sample module |";
        }
        if (filter.sequence && capture.symbols()) {
            text += " Sample function | Sample source |";
        }
        if (spec.all_properties) {
            text += " Properties |";
        }
        for (const auto &field : spec.fields) {
            text += ' ';
            append_escaped(text, field);
            text += " |";
        }
        text += "\n|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
                "---|---|---|---|---|";
        if (filter.sequence && !capture.modules().modules().empty()) {
            text += "---|";
        }
        if (filter.sequence && capture.symbols()) {
            text += "---|---|";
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
        text += "Lifecycle bounds use observed ETL records. Rundown start "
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
                "First (ns) | Origin | End (ns) | PE timestamp | PE checksum | "
                "Evidence |\n"
                "|---|---|---:|---|---:|---|---:|---|---:|---|---|---|\n";
        break;
    case View::overview:
        text +=
            "\n| Retained | Selected | Duration (ns) | CPUs | Pointer bytes "
            "| Buffers read | Header metadata records |\n"
            "|---:|---:|---:|---:|---:|---:|---:|\n";
        break;
    case View::cpu_hotspots:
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
            "address.\n\n"
            "| Scope | Module | Location | Function | Sample source | Samples "
            "| Evidence | "
            "Stack |\n"
            "|---|---|---|---|---|---:|---|---|\n";
        break;
    case View::cpu_calltree:
        text += "Order: oldest retained frame to sampled leaf. Scope: process, "
                "thread, "
                "or sample ID when the address space is unresolved. Counts are "
                "samples.\n"
                "Depth-limited samples: ";
        append_number(text, result.depth_limited_samples);
        text += "\n\n| Node | Parent | Depth | Scope | Address | Inclusive | "
                "Self | Evidence | Stack |\n"
                "|---:|---:|---:|---|---|---:|---:|---|---|\n";
        break;
    case View::scheduler_running: {
        const auto &scheduler = capture.scheduler();
        text += "Observed scheduled intervals, clipped to the requested "
                "time range. DPC/ISR time can contribute.\n"
                "CSwitch records: ";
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
                "PID | Thread | Process | Start CSwitch | End CSwitch |\n"
                "|---:|---:|---:|---:|---:|---:|---|---|---|---|\n";
        break;
    }
    case View::scheduler_ready: {
        const auto &scheduler = capture.scheduler();
        text += "Selection uses switch-in time; durations cover each entire "
                "observed interval. Quantiles use nearest rank.\n"
                "Capture-wide ReadyThread records: ";
        append_number(text, scheduler.ready_records());
        text += " | Retained: ";
        append_number(text, scheduler.ready_retained());
        text += " | Ignored or unusable: ";
        append_number(text, scheduler.ready_ignored());
        text += " | Censored or ambiguous: ";
        append_number(text, scheduler.ready_censored());
        text += ".\nCapture-wide intervals from CSwitch Ready: ";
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
        text += "Time and CPU filters use the completion event. Issuing "
                "identity uses the observed start.\n"
                "Capture-wide disk event candidates: ";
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
        if (spec.group_by != IoGroup::none) {
            text += '.';
            text += io_group_table;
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
        text += "Time, CPU and issuing identity are taken at the request. "
                "Transferred bytes are shown for successful paired results.\n"
                "Capture-wide file event candidates: ";
        append_number(text, files.seen());
        text += " | Undecoded or unusable: ";
        append_number(text, files.undecoded());
        text += " | Records omitted: ";
        append_number(text, files.omitted());
        text += " | Path records without retained text: ";
        append_number(text, files.paths_omitted());
        if (files.correlation_limited()) {
            text += " | File retention or correlation budget reached";
        }
        const auto &summary = result.file_summary;
        text += ".\nPaired completions: ";
        append_number(text, summary.paired);
        text += " | Known transfers: ";
        append_number(text, summary.known_reads + summary.known_writes);
        text += " | Known paths: ";
        append_number(text, summary.named);
        text += ".\nRequested bytes (read/write): ";
        append_number(text, summary.requested_read);
        text += " / ";
        append_number(text, summary.requested_written);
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
        if (spec.group_by != IoGroup::none) {
            text += '.';
            text += io_group_table;
            break;
        }
        text += ".\n\n| Start (ns) | Operation | Requested bytes | Transferred "
                "bytes | "
                "End (ns) | Elapsed (ns) | NTSTATUS | CPU | Issuing TID | PID "
                "| Thread | "
                "Process | Path | Path evidence | Start evidence | Completion "
                "evidence |\n"
                "|---:|---|---:|---:|---:|---:|---|---:|---:|---:|---|---|---|-"
                "--|---|---|\n";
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
        text += " | Below minimum: ";
        append_number(text, summary.below_minimum);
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
            text += "Bucket width (ns): ";
            append_number(text, summary.window.width);
            text +=
                ". Write rate uses transferred bytes at completion and the "
                "actual bucket duration. "
                "Changing the bucket width changes which bursts are visible.\n";
            if (capture.disk().limited() || capture.disk().omitted() ||
                capture.disk().undecoded()) {
                text += "Disk evidence coverage is partial. See disk.io for "
                        "counts.\n";
            }
            text += "\n| Start (ns) | End (ns) | Writes | Bytes | Bytes/s | "
                    "First completion | Last completion |\n"
                    "|---:|---:|---:|---:|---:|---|---|\n";
            break;
        }
        break;
    }
    case View::timeline: {
        const auto &window = *result.timeline;
        const auto metric = spec.metric.value_or(TimelineMetric::events);
        text += "Metric: ";
        text += timeline_metric_name(metric);
        text += " | Bucket width (ns): ";
        append_number(text, window.width);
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
            text += "Capture-wide chain gaps: ";
            append_number(text, capture.scheduler().gaps());
            if (capture.scheduler().limited()) {
                text += " | Switch retention budget reached";
            }
            text += ".\n";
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
        case TimelineMetric::disk_read_bytes:
        case TimelineMetric::disk_write_bytes:
            text += "Transferred bytes are assigned to disk completion time.\n";
            if (capture.disk().limited() || capture.disk().omitted() ||
                capture.disk().undecoded()) {
                text += "Disk evidence coverage is partial. See disk.io for "
                        "counts.\n";
            }
            break;
        case TimelineMetric::file_read_bytes:
        case TimelineMetric::file_write_bytes:
            text +=
                "Known transferred bytes are assigned to file request time. "
                "Observed counts requests with known transferred bytes.\n";
            if (capture.files().omitted() || capture.files().undecoded() ||
                capture.files().correlation_limited()) {
                text += "File evidence coverage is partial. See file.io for "
                        "counts.\n";
            }
            break;
        }
        text += "\n| Start (ns) | End (ns) | Records | Observed | Sum | Min | "
                "Mean | Max | ";
        if (timeline_has_rate(metric)) {
            text += "Rate (/s) | ";
        }
        text += "First evidence | Last evidence |\n"
                "|---:|---:|---:|---:|---:|---:|---:|---:|";
        if (timeline_has_rate(metric)) {
            text += "---:|";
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
            text += " | StackWalk: ";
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

void append_row(std::string &row, const QueryItem &item,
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
    if (const auto *event = std::get_if<Event>(&item)) {
        row += "| E";
        append_number(row, event->sequence);
        row += " | ";
        append_time(row, event->time_ns);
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
            append_escaped(row, symbol ? symbol->name : "N/A");
            row += " | ";
            append_source(row, symbol);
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
        const auto *module = capture.modules().by_id(function->location.module);
        const auto *symbol = function->resolved && module && capture.symbols()
                                 ? capture.symbols()->at(
                                       {function->location.module,
                                        static_cast<std::uint32_t>(
                                            function->ip - module->image.base)})
                                 : nullptr;
        append_escaped(row, symbol ? symbol->name : "N/A");
        row += " | ";
        append_source(row, symbol);
        cell(function->count);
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
        row += " | ";
        append_identity(row, 'E', node->evidence);
        row += " | ";
        append_identity(row, 'S', node->stack);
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
        append_identity(row, 'E', burst->first_evidence);
        row += " | ";
        append_identity(row, 'E', burst->last_evidence);
    } else if (const auto *bucket = std::get_if<TimelineRow>(&item)) {
        const auto metric = spec.metric.value_or(TimelineMetric::events);
        const bool rate = timeline_has_rate(metric);
        const bool has_sum =
            !bucket->overflow &&
            (bucket->observed != 0 || (rate && bucket->records == 0));
        row += "| ";
        append_number(row, bucket->start);
        cell(bucket->end);
        cell(bucket->records);
        cell(bucket->observed);
        if (has_sum) {
            cell(bucket->sum);
        } else {
            row += " | N/A";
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
        }
        row += " | ";
        append_identity(row, 'E', bucket->first_evidence);
        row += " | ";
        append_identity(row, 'E', bucket->last_evidence);
    } else if (const auto *group = std::get_if<IoGroupRow>(&item)) {
        row += "| ";
        append_escaped(row, group->label);
        cell(group->count);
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
        append_identity(row, 'E', group->evidence);
    } else if (const auto *usb = std::get_if<UsbOperation>(&item)) {
        row += "| ";
        append_number(row, usb->completed.ns);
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
        row += "| ";
        append_number(row, file->started.ns);
        row += file->write ? " | Write" : " | Read";
        cell(file->requested);
        if (file->has_transfer) {
            cell(file->transferred);
        } else {
            row += " | N/A";
        }
        if (file->completed.ns != unknown_time) {
            cell(file->completed.ns);
            cell(file->completed.ns - file->started.ns);
            row += " | ";
            append_address(row, file->status);
        } else {
            row += " | N/A | N/A | N/A";
        }
        schedule_context(*file);
        const auto path = capture.files().path(file->path);
        row += " | ";
        append_escaped(row, path.empty() ? "N/A" : path);
        row += " | ";
        append_identity(row, 'E', file->name_evidence);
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
        cell(disk->disk);
        if (disk->kind == DiskOperationKind::flush) {
            row += " | N/A";
        } else {
            cell(disk->bytes);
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
        row += ready->ready_from_switch ? " | CSwitch Ready" : " | ReadyThread";
        row += " | ";
        append_identity(row, 'E', interval.first.sequence);
        row += " | ";
        append_identity(row, 'E', interval.last.sequence);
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
            const auto &path = *capture.stacks().path(*spec.filter.stack);
            const auto key = capture.symbol_address(path, frame->address);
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
            append_escaped(row, symbol ? symbol->name : "N/A");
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
        append_address(row, image.timestamp);
        row += " | ";
        append_address(row, image.checksum);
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

std::string describe_event_filters(const EventFilter &filter) {
    std::string summary;
    if (!append_filters(summary, filter)) {
        return "all retained headers";
    }
    return summary.substr(std::string_view("\nFilters: ").size());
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
    auto tail = footer(result, 0, page.next_cursor);
    std::string row;
    std::string candidate_cursor;
    for (const auto &item : result.items) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: rendering cancelled");
        }
        row.clear();
        append_row(row, item, capture, spec);
        auto candidate_tail =
            footer(result, page.returned + 1, candidate_cursor);
        if (page.text.size() + row.size() + candidate_tail.size() >
            spec.max_bytes) {
            break;
        }
        page.text += row;
        tail = std::move(candidate_tail);
        page.next_cursor.swap(candidate_cursor);
        ++page.returned;
    }
    if (page.text.size() + tail.size() > spec.max_bytes ||
        (!result.items.empty() && page.returned == 0)) {
        return std::unexpected(
            "BUDGET_EXCEEDED: Markdown budget cannot fit a page");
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

namespace {

void compare_side(std::string &text, std::string_view name,
                  const CaptureSnapshot &capture, std::uint64_t end,
                  const CompareCoverage &coverage,
                  const std::optional<std::uint32_t> &process,
                  const std::optional<std::uint32_t> &thread, bool cpu) {
    text += name;
    text += " revision: ";
    text += capture.revision();
    text += " | Capture extent (ns): ";
    append_number(text, end);
    text += " | CPUs: ";
    append_number(text, capture.metadata().cpu_count);
    text += " | Pointer bytes: ";
    append_number(text, capture.metadata().pointer_size);
    text += " | ETL lost events/buffers: ";
    append_number(text, capture.metadata().events_lost);
    text += '/';
    append_number(text, capture.metadata().buffers_lost);
    text += " | Unknown timestamps: ";
    append_number(text, capture.unknown_timestamps());
    text += " | Decoded CPU samples: ";
    append_number(text, capture.profile_samples());
    text += '/';
    append_number(text, capture.profile_candidates());
    if (process) {
        text += " | Process: ";
        append_identity(text, 'P', *process);
    }
    if (thread) {
        text += " | Thread: ";
        append_identity(text, 'T', *thread);
    }
    if (cpu) {
        text += " | Selected samples: ";
        append_number(text, coverage.samples);
        text += " | Mapped: ";
        append_number(text, coverage.mapped);
        text += " | Ambiguous exclusions: ";
        append_number(text, coverage.ambiguous);
        text += " | Context unresolved: ";
        append_number(text, coverage.unresolved);
        text += " | Property selection undecidable: ";
        append_number(text, coverage.undecidable);
    } else {
        if (capture.scheduler().has_ready_evidence()) {
            text += " | ReadyThread censored: ";
            append_number(text, capture.scheduler().ready_censored());
        }
        if (capture.disk().undecoded() || capture.disk().omitted() ||
            capture.disk().limited()) {
            text += " | Partial DiskIo coverage";
        }
        if (capture.files().undecoded() || capture.files().omitted() ||
            capture.files().correlation_limited()) {
            text += " | Partial FileIo coverage";
        }
    }
    text += '\n';
}

void compare_evidence(std::string &text, const CompareValue &value) {
    append_identity(text, 'E', value.first);
    if (value.last != 0 && value.last != value.first) {
        text += ", ";
        append_identity(text, 'E', value.last);
    }
    if (value.stack != 0) {
        text += ", ";
        append_identity(text, 'S', value.stack);
    }
    if (!value.build.empty()) {
        text += " (";
        append_escaped(text, value.build);
        text += ')';
    }
}

void compare_value(std::string &text, const CompareValue &value,
                   bool show_coverage) {
    if (value.number) {
        append_number(text, *value.number);
    } else {
        text += "N/A";
    }
    if (value.measured != value.observations ||
        (value.number && show_coverage)) {
        text += " (";
        append_number(text, value.measured);
        text += '/';
        append_number(text, value.observations);
        text += " observed)";
    }
}

std::string compare_row(const CompareRow &row, const CompareSpec &spec) {
    std::string text = "| ";
    append_escaped(text, row.name);
    text += " | ";
    compare_value(text, row.baseline, !row.additive);
    text += " | ";
    compare_value(text, row.candidate, !row.additive);
    text += " | ";
    const auto left = row.baseline.number;
    const auto right = row.candidate.number;
    if (!left || !right) {
        text += "N/A | N/A | N/A";
    } else {
        if (*right < *left) {
            text += '-';
            append_number(text, *left - *right);
        } else {
            append_number(text, *right - *left);
        }
        text += " | ";
        if (*left != 0) {
            const auto magnitude =
                std::max(*left, *right) - std::min(*left, *right);
            append_statistic(text, (*right < *left ? -100.0 : 100.0) *
                                       static_cast<double>(magnitude) /
                                       static_cast<double>(*left));
            text += '%';
        } else {
            text += "N/A";
        }
        text += " | ";
        text += *right == *left ? "equal"
                : *left == 0    ? "new"
                : *right == 0   ? "removed"
                                : "changed";
    }
    if (spec.baseline_work) {
        const auto normalized = [&](const auto &value, std::uint64_t work) {
            text += " | ";
            if (value && row.additive) {
                append_statistic(text, static_cast<double>(*value) /
                                           static_cast<double>(work));
            } else {
                text += "N/A";
            }
        };
        normalized(left, *spec.baseline_work);
        normalized(right, *spec.candidate_work);
        text += " | ";
        if (left && right && *left != 0 && row.additive) {
            const auto first = static_cast<double>(*left) /
                               static_cast<double>(*spec.baseline_work);
            const auto last = static_cast<double>(*right) /
                              static_cast<double>(*spec.candidate_work);
            append_statistic(text, 100.0 * (last - first) / first);
            text += '%';
        } else {
            text += "N/A";
        }
    }
    text += " | ";
    compare_evidence(text, row.baseline);
    text += " | ";
    compare_evidence(text, row.candidate);
    text += " |\n";
    return text;
}

} // namespace

Result<MarkdownPage> compare_markdown(const CaptureSnapshot &baseline,
                                      const CaptureSnapshot &candidate,
                                      const CompareSpec &spec,
                                      std::string_view artifact,
                                      std::stop_token stop,
                                      std::string_view cursor_scope) {
    const auto plan = prepare_compare(baseline, candidate, spec, stop);
    if (!plan) {
        return std::unexpected(plan.error());
    }
    MarkdownPage page;
    auto &text = page.text;
    text = "# compare ";
    text += view_name(spec.view);
    text += '\n';
    if (!artifact.empty()) {
        text += "Artifact: ";
        text += artifact;
        text += '\n';
    }
    const bool cpu = spec.view == View::cpu_hotspots;
    compare_side(text, "Baseline", baseline, plan->baseline_end, plan->baseline,
                 spec.baseline_process, spec.baseline_thread, cpu);
    compare_side(text, "Candidate", candidate, plan->candidate_end,
                 plan->candidate, spec.candidate_process, spec.candidate_thread,
                 cpu);
    text += "Common window (ns): [";
    append_number(text, plan->from);
    text += ", ";
    append_number(text, plan->to);
    text += ") | Duration (ns): ";
    append_number(text, plan->to - plan->from);
    if (!append_filters(text, spec.filter)) {
        text += " common window";
    }
    text += "\nWorkload: ";
    append_escaped(text, spec.workload.empty() ? "unspecified" : spec.workload);
    if (spec.baseline_work) {
        text += " | Work units (baseline/candidate): ";
        append_number(text, *spec.baseline_work);
        text += " / ";
        append_number(text, *spec.candidate_work);
    }
    text += ".\nProfile, sampling period and hardware model: use capture setup "
            "records. "
            "This report describes one pair of selections.\n";
    if (plan->baseline_end != plan->candidate_end) {
        text += "The captures have different extents. Counts use the common "
                "window.\n";
    }
    if (baseline.metadata().cpu_count != candidate.metadata().cpu_count ||
        baseline.metadata().pointer_size != candidate.metadata().pointer_size) {
        text +=
            "CPU count or pointer width differs between the capture headers.\n";
    }
    if (cpu) {
        text += spec.match_symbols
                    ? "Alignment: module basename and verified symbol name. "
                      "Ambiguous builds or symbol addresses are excluded.\n"
                    : "Alignment: module basename, PE size, timestamp, "
                      "checksum and RVA.\n";
        text += "Status describes observed samples in each selection. Evidence "
                "IDs are local to their side.\n";
    } else {
        text += "Counts and durations come from the source views. Per-work "
                "values apply to additive metrics.\n";
    }
    text += "\n| ";
    text += cpu ? "Sampled location" : "Metric";
    text += " | Baseline | Candidate | Delta | Delta (%) | Status | ";
    if (spec.baseline_work) {
        text += "Baseline/work | Candidate/work | Delta/work (%) | ";
    }
    text += "Baseline evidence | Candidate evidence |\n"
            "|---|---:|---:|---:|---:|---|";
    if (spec.baseline_work) {
        text += "---:|---:|---:|";
    }
    text += "---|---|\n";

    QueryResult pagination{};
    pagination.matched_items = plan->rows.size();
    pagination.offset = plan->offset;
    pagination.cursor_prefix = std::string(cursor_scope) + plan->cursor_prefix;
    auto tail = footer(pagination, 0, page.next_cursor);
    for (std::size_t index = plan->offset;
         index < plan->rows.size() && page.returned < spec.limit; ++index) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: comparison cancelled");
        }
        const auto row = compare_row(plan->rows[index], spec);
        std::string cursor;
        auto next = footer(pagination, page.returned + 1, cursor);
        if (text.size() + row.size() + next.size() > spec.max_bytes) {
            break;
        }
        text += row;
        tail = std::move(next);
        page.next_cursor = std::move(cursor);
        ++page.returned;
    }
    if (text.size() + tail.size() > spec.max_bytes ||
        (!plan->rows.empty() && !page.returned)) {
        return std::unexpected(
            "BUDGET_EXCEEDED: Markdown budget cannot fit a comparison page");
    }
    text += tail;
    return page;
}

} // namespace etl2md
