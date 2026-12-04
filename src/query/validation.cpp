#include "validation.hpp"

#include "calltree.hpp"
#include "capabilities.hpp"
#include "findings.hpp"
#include "grouping.hpp"
#include "projection.hpp"
#include "timeline.hpp"

#include <algorithm>

namespace etl2md {

Result<ValidatedQuery> validate_query(const CaptureSnapshot &capture, const QuerySpec &spec) {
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
    return ValidatedQuery{stack_path, mixed_perf_samples, period_sort};
}

} // namespace etl2md
