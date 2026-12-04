#include "io.hpp"

#include "../../query/capabilities.hpp"
#include "../../query/timeline.hpp"

#include <algorithm>

namespace etl2md::mcp {

void append_usb_overlap(Json &followups, const CaptureSnapshot &snapshot,
    const std::string &handle, const QuerySpec &spec, const UsbOperation &usb) {
    if (usb.started.sequence != 0 &&
        usb.started.ns < usb.completed.ns && usb.completed.ns != unknown_time) {
        // A USB device or pipe does not identify the thread or file
        // responsible for activity elsewhere in the same interval.
        const Json window = {{"from_ns", std::to_string(usb.started.ns)},
                             {"to_ns", std::to_string(usb.completed.ns)}};
        for (const auto &[view, description] : {
                 std::pair{View::file_io, "Rank file requests issued while this USB transfer was in flight."},
                 std::pair{View::disk_io, "Rank disk operations completed during this USB transfer."},
                 std::pair{View::scheduler_ready, "Rank scheduler ready waits ending during this USB transfer."}}) {
            if (!query_view_available(snapshot, view)) {
                continue;
            }
            Json context = {{"capture", handle}, {"view", view_name(view)},
                            {"filter", window}, {"sort", "duration_desc"},
                            {"limit", 3}, {"max_bytes", spec.max_bytes}};
            if (spec.max_tokens) {
                context["max_tokens"] = *spec.max_tokens;
            }
            followups.push_back({{"tool", "query"}, {"arguments", std::move(context)},
                                 {"description", description}});
        }
    }
}

void append_file_descriptor_history(Json &followups, const CaptureSnapshot &snapshot,
    const std::string &handle, const QuerySpec &spec, const FileOperation &file) {
    if (snapshot.metadata().source == CaptureSource::perf && file.descriptor &&
        file.context.process != 0 && file.started.ns != 0) {
        const auto &catalog = snapshot.metadata().perf_metrics;
        for (const auto name : {"syscalls:sys_exit_openat", "syscalls:sys_exit_openat2",
                                "syscalls:sys_enter_close"}) {
            const auto metric = std::ranges::find_if(catalog, [&](const auto &entry) {
                return entry.type == 2 && entry.name == name;
            });
            if (metric == catalog.end()) {
                continue;
            }
            const bool close = metric->name == "syscalls:sys_enter_close";
            const auto field = close ? "fd" : "ret";
            Json filter = {
                {"process", "P" + std::to_string(file.context.process)},
                {"perf_event", metric - catalog.begin() + 1},
                {"to_ns", std::to_string(file.started.ns)},
                {"where", Json::array({{{"field", field}, {"op", "eq"}, {"value", *file.descriptor}}})}};
            Json arguments = {{"capture", handle}, {"view", "events"},
                {"filter", std::move(filter)}, {"fields", {field}}, {"limit", 5},
                {"sort", "time_desc"}, {"max_bytes", spec.max_bytes}};
            if (spec.max_tokens) {
                arguments["max_tokens"] = *spec.max_tokens;
            }
            followups.push_back({{"tool", "query"}, {"arguments", std::move(arguments)},
                {"description", close ? "List earlier close requests for this descriptor."
                                      : "List earlier open returns for this descriptor."}});
        }
    }
}

void append_file_overlap(Json &followups, const CaptureSnapshot &snapshot,
    const std::string &handle, const QuerySpec &spec, const FileOperation &file) {
    if (file.context.thread != 0 && file.completed.ns != unknown_time &&
        file.started.ns < file.completed.ns) {
        const auto intervals = snapshot.scheduler().blocked_intervals();
        const auto wakeup = [](const ScheduledInterval &row) { return row.last.ns; };
        const auto first = std::ranges::lower_bound(intervals, file.started.ns, {}, wakeup);
        const auto last = std::ranges::lower_bound(first, intervals.end(), file.completed.ns, {}, wakeup);
        if (std::ranges::any_of(std::ranges::subrange(first, last), [&](const auto &row) {
                return row.context.thread == file.context.thread && row.first.ns >= file.started.ns;
            })) {
            Json filter = {{"thread", "T" + std::to_string(file.context.thread)},
                           {"from_ns", std::to_string(file.started.ns)},
                           {"to_ns", std::to_string(file.completed.ns)}};
            followups.push_back({{"tool", "query"}, {"arguments", {{"capture", handle},
                {"view", "scheduler.blocked"}, {"filter", std::move(filter)}, {"limit", 10},
                {"max_bytes", spec.max_bytes}}}});
        }
    }
    if (file.kind == FileOperationKind::sync && file.completed.ns != unknown_time &&
        file.started.ns < file.completed.ns &&
        timeline_metric_available(snapshot, TimelineMetric::usb_completion_interval_ns)) {
        const auto operations = snapshot.usb().operations();
        const auto completion = [](const UsbOperation &row) { return row.completed.ns; };
        const auto first = std::ranges::lower_bound(operations, file.started.ns, {}, completion);
        const auto last = std::ranges::lower_bound(first, operations.end(), file.completed.ns, {}, completion);
        if (std::ranges::any_of(std::ranges::subrange(first, last), [](const UsbOperation &row) {
                return row.device != 0 && row.pipe != 0;
            })) {
            const auto width = file.completed.ns - file.started.ns;
            const auto capture_limit = capture_end(snapshot);
            const bool adjacent = width <= file.started.ns && file.completed.ns <= capture_limit &&
                                  width <= capture_limit - file.completed.ns;
            const auto from = adjacent ? file.started.ns - width : file.started.ns;
            const auto to = adjacent ? file.completed.ns + width : file.completed.ns;
            Json arguments = {{"capture", handle}, {"view", "timeline"},
                {"filter", {{"from_ns", std::to_string(from)}, {"to_ns", std::to_string(to)}}},
                {"options", {{"metric", "usb.completion.overlap.ns"},
                             {"bucket_ns", std::to_string(width)}, {"bucket_alignment", "selection"}}},
                {"group_by", {"pipe"}}, {"metrics", {"observed", "sum", "max"}},
                {"sort", Json::array({{{"field", "time"}, {"order", "asc"}},
                                      {{"field", "max"}, {"order", "desc"}}})},
                {"limit", adjacent ? 12 : 4}, {"include_rows", true}, {"max_bytes", spec.max_bytes}};
            if (spec.max_tokens) {
                arguments["max_tokens"] = *spec.max_tokens;
            }
            followups.push_back({{"tool", "query"}, {"arguments", std::move(arguments)},
                                 {"description", adjacent
                                    ? "Compare USB completion gaps before, during and after this file sync."
                                    : "Measure USB completion gaps during this file sync."}});
        }
    }
}

} // namespace etl2md::mcp
