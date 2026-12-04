#include "capabilities.hpp"
#include "etl2md/query.hpp"

namespace etl2md {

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

} // namespace etl2md
