#include "followups.hpp"
#include "common.hpp"
#include "coverage.hpp"
#include "io.hpp"

#include "../../core/process_memory.hpp"
#include "../../query/capabilities.hpp"
#include "../../query/findings.hpp"
#include "../../query/grouping.hpp"
#include "../../query/timeline.hpp"

#include <algorithm>

namespace etl2md::mcp {

namespace {

std::optional<Json> scheduler_group_detail(const Json &args, const QuerySpec &spec,
                                           const SchedulerGroupScope &scope) {
    auto filter = args.value("filter", Json::object());
    if (scope.process) {
        filter["process"] = "P" + std::to_string(*scope.process);
    }
    if (scope.thread) {
        filter["thread"] = "T" + std::to_string(*scope.thread);
    }
    if (scope.tid) {
        filter["tid"] = *scope.tid;
    }
    if (scope.cpu) {
        filter["cpu"] = *scope.cpu;
    }
    if (scope.bucket_start) {
        const auto start = *scope.bucket_start;
        const auto end = start + std::min(*spec.bucket_ns, unknown_time - start);
        filter["from_ns"] = std::to_string(std::max(start, spec.filter.from_ns.value_or(start)));
        if (const auto to = std::min(end, spec.filter.to_ns.value_or(end)); to != unknown_time) {
            filter["to_ns"] = std::to_string(to);
        }
    }
    const auto constrain_cpu = [&](const char *field, const std::optional<std::uint16_t> &cpu) {
        if (cpu) {
            auto &where = filter["where"];
            const Json predicate = {{"field", field}, {"op", "eq"}, {"value", *cpu}};
            if (std::ranges::find(where, predicate) == where.end()) {
                where.push_back(predicate);
            }
        }
    };
    constrain_cpu("orig_cpu", scope.from_cpu);
    constrain_cpu(spec.view == View::scheduler_wakeups ? "target_cpu" : "dest_cpu", scope.to_cpu);
    if (filter.contains("where") && filter["where"].size() > 32) {
        return std::nullopt;
    }
    Json detail = {{"capture", args.at("capture")}, {"view", view_name(spec.view)},
                   {"filter", std::move(filter)}, {"sort", "time_asc"}, {"limit", 10},
                   {"max_bytes", spec.max_bytes}};
    if (spec.max_tokens) {
        detail["max_tokens"] = *spec.max_tokens;
    }
    return detail;
}

struct ScheduledHotspotScope {
    Json filter;
    bool has_symbols;
};

std::optional<ScheduledHotspotScope> scheduled_hotspot_scope(const CaptureSnapshot &capture, const TimelineRow &bucket,
                                                             std::stop_token stop) {
    if (!bucket.longest_busy_interval || capture.profile_samples() == 0) {
        return std::nullopt;
    }
    const auto &interval = capture.scheduler().intervals()[*bucket.longest_busy_interval];
    if (interval.first.sequence != bucket.rank_request || interval.last.sequence != bucket.rank_evidence) {
        return std::nullopt;
    }
    // At the switch timestamp, a sample can precede the incoming thread.
    const auto from = std::max(bucket.start, interval.first.ns + 1);
    const auto to = std::min(bucket.end, interval.last.ns);
    const auto events = capture.events();
    const bool perf = capture.metadata().source == CaptureSource::perf;
    std::uint32_t sample_tid = interval.tid;
    std::optional<std::uint32_t> sample_pid;
    if (perf) {
        const auto switched = std::ranges::lower_bound(events, interval.last, {}, [](const Event &event) {
            return EventTime{event.time_ns, event.sequence};
        });
        if (switched == events.end() || switched->sequence != interval.last.sequence || switched->cpu != interval.cpu ||
            switched->header_tid == 0 || switched->header_tid == unknown_os_id ||
            switched->header_pid == 0 || switched->header_pid == unknown_os_id) {
            return std::nullopt;
        }
        // The switch-out emitter identifies the outgoing thread in the sample header's namespace.
        const auto properties = capture.properties(*switched);
        const auto emitter = std::ranges::find_if(properties, [&](const Property &property) {
            if (capture.property_name(property) != "common_pid") {
                return false;
            }
            const auto *signed_id = std::get_if<std::int64_t>(&property.value);
            const auto *unsigned_id = std::get_if<std::uint64_t>(&property.value);
            return (signed_id && *signed_id == interval.tid) || (unsigned_id && *unsigned_id == interval.tid);
        });
        if (emitter == properties.end()) {
            return std::nullopt;
        }
        sample_tid = switched->header_tid;
        sample_pid = switched->header_pid;
    }

    const auto indices = capture.profile_event_indices();
    const auto sample_time = [&](std::size_t index) { return events[index].time_ns; };
    struct Samples {
        std::size_t count{};
        bool has_symbols{};
    };
    std::map<std::uint32_t, Samples> counts;
    for (auto it = std::ranges::lower_bound(indices, from, {}, sample_time);
         it != indices.end() && sample_time(*it) < to; ++it) {
        if (stop.stop_requested()) {
            return std::nullopt;
        }
        const auto &sample = events[*it];
        if (sample.cpu == interval.cpu && sample.sample.thread_id == sample_tid &&
            (!sample_pid || sample.header_pid == *sample_pid) &&
            (!perf || capture.perf_metric(sample.source_event))) {
            auto &selection = counts[perf ? sample.source_event : 0];
            ++selection.count;
            if (const auto &symbols = capture.symbols(); symbols && !selection.has_symbols) {
                const auto ip = sample.sample.instruction_pointer;
                selection.has_symbols = symbols->at(capture.symbol_address(sample, ip)) != nullptr;
            }
        }
    }
    if (counts.empty()) {
        return std::nullopt;
    }
    Json filter = {{"cpu", interval.cpu}, {"sample_tid", sample_tid},
                   {"from_ns", std::to_string(from)}, {"to_ns", std::to_string(to)}};
    const auto leading = std::ranges::max_element(counts, {}, [](const auto &item) { return item.second.count; });
    if (sample_pid) {
        filter["header_pid"] = *sample_pid;
        filter["perf_event"] = leading->first;
    }
    return ScheduledHotspotScope{std::move(filter), leading->second.has_symbols};
}

} // namespace

Result<void> populate_query_followups(const CaptureSnapshot &snapshot, const fs::path &source,
                                      const std::string &handle, const Json &args, const QuerySpec &spec,
                                      const QueryResult &plan, const MarkdownPage &page, std::stop_token stop,
                                      Json &structured) {
    auto followups = Json::array();
    const auto rss_summary = [](const RssFinding &growth, TimelineMetric metric) {
        return Json{{"metric", timeline_metric_name(metric)}, {"process", "P" + std::to_string(growth.process)},
                    {"mm_id", growth.mm_id}, {"perf_event", growth.perf_event},
                    {"from_ns", std::to_string(growth.first.ns)},
                    {"peak_ns", std::to_string(growth.last.ns)},
                    {"low_bytes", std::to_string(growth.low_bytes)},
                    {"peak_bytes", std::to_string(growth.peak_bytes)},
                    {"growth_bytes", std::to_string(growth.growth_bytes())},
                    {"observations", std::to_string(growth.observations)},
                    {"low_evidence", "E" + std::to_string(growth.first.sequence)},
                    {"evidence", "E" + std::to_string(growth.last.sequence)}};
    };
    const auto present_summary = [](const PresentFinding &spike) {
        Json summary = {{"from_ns", std::to_string(spike.first.ns)},
                    {"to_ns", std::to_string(spike.last.ns)},
                    {"interval_ns", std::to_string(spike.last.ns - spike.first.ns)},
                    {"header_pid", spike.pid},
                    {"process", spike.process ? Json("P" + std::to_string(spike.process)) : Json(nullptr)},
                    {"swap_chain", std::to_string(spike.swap_chain)},
                    {"observations", std::to_string(spike.observations)},
                    {"previous_present_evidence", "E" + std::to_string(spike.first.sequence)},
                    {"evidence", "E" + std::to_string(spike.last.sequence)}};
        if (spike.median_ns) {
            summary["median_ns"] = std::to_string(spike.median_ns);
            summary["threshold_ns"] = spike.relative_threshold_ns
                ? Json(std::to_string(*spike.relative_threshold_ns)) : Json(nullptr);
        }
        return summary;
    };
    const auto present_scope = [](const PresentFinding &spike) {
        Json filter = {{"from_ns", std::to_string(spike.first.ns)},
                       {"to_ns", std::to_string(spike.last.ns)}, {"header_pid", spike.pid}};
        if (spike.process) {
            filter["process"] = "P" + std::to_string(spike.process);
        }
        return filter;
    };
    const auto add_gpu_overlap = [&](const PresentFinding &spike) {
        if (!timeline_metric_available(snapshot, TimelineMetric::dxgkrnl_render_active_ns)) {
            return;
        }
        Json overlap = {{"capture", handle}, {"view", "timeline"}, {"filter", present_scope(spike)},
                        {"options", {{"metric", "dxgkrnl.dma.render.active.ns"},
                                     {"bucket_ns", std::to_string(spike.last.ns)}}},
                        {"metrics", {"sum", "active_percent"}}, {"limit", 1},
                        {"max_bytes", spec.max_bytes}};
        if (spec.max_tokens) {
            overlap["max_tokens"] = *spec.max_tokens;
        }
        followups.push_back({{"tool", "query"}, {"arguments", std::move(overlap)}});
    };
    const auto add_function_lines = [&](SymbolAddress function, Json filter, bool by_period = false) {
        filter["module"] = "M" + std::to_string(function.module);
        filter["function_rva"] = function.rva;
        Json detail = {{"capture", handle}, {"view", "cpu.hotspots"}, {"filter", std::move(filter)},
                       {"group_by", {"source_line"}}, {"metrics", {"samples", "share"}},
                       {"sort", "count_desc"}, {"include_rows", true}, {"limit", 5}, {"max_bytes", spec.max_bytes}};
        if (by_period) {
            detail["metrics"] = {"samples", "period", "share"};
            detail["options"] = {{"coverage_by", "period"}};
            detail["sort"] = "period_desc";
        }
        if (spec.max_tokens) {
            detail["max_tokens"] = *spec.max_tokens;
        }
        followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)},
                             {"description", "Rank the sampled source lines in this function."}});
    };
    if (plan.relative_present_peak) {
        structured["relative_present_peak"] = present_summary(*plan.relative_present_peak);
    }
    if (page.returned != 0) {
        auto next = query_followup(plan);
        std::optional<std::array<std::uint64_t, 4>> dispersion_events;
        if (const auto *function = std::get_if<FunctionRow>(&plan.items.front());
            function && function->samples_with_source_lines != 0) {
            add_function_lines(function->location, args.value("filter", Json::object()),
                               spec.sort == QuerySort::period_desc);
        }
        if (const auto *group = std::get_if<GroupRow>(&plan.items.front());
            group && group->function && group->samples_with_source_lines != 0) {
            const bool by_period = spec.sort == QuerySort::period_desc ||
                (!spec.sort_keys.empty() && spec.sort_keys.front().field == GroupSortField::period);
            add_function_lines(*group->function, args.value("filter", Json::object()), by_period);
        }
        if (const auto *metric_row = std::get_if<PerfMetricRow>(&plan.items.front())) {
            const auto &metric = *snapshot.perf_metric(metric_row->id);
            if (metric.samples != 0) {
                followups.push_back({{"tool", "describe"}, {"arguments", {
                    {"capture", handle}, {"view", "cpu.hotspots"}, {"perf_event", metric_row->id}}}});
            }
            if (metric.timed_stat_deltas != 0) {
                followups.push_back({{"tool", "describe"}, {"arguments", {
                    {"capture", handle}, {"view", "timeline"},
                    {"metric", "perf.stat.delta"}, {"perf_event", metric_row->id}}}});
            }
        }
        if (spec.view == View::diagnose) {
            auto diagnosis = Json::array();
            for (std::size_t i = 0; i < page.returned; ++i) {
                const auto &row = std::get<DiagnosisRow>(plan.items[i]);
                const bool measured = row.state != DiagnosisState::missing &&
                                      row.state != DiagnosisState::metric_needed;
                diagnosis.push_back({
                    {"rule", finding_rule_name(row.rule)},
                    {"state", diagnosis_state_name(row.state)},
                    {"unit", finding_rule_unit(row.rule)},
                    {"threshold", std::to_string(row.summary.threshold)},
                    {"minimum", std::to_string(row.summary.minimum)},
                    {"observations", measured ? Json(std::to_string(row.summary.observations)) : Json(nullptr)},
                    {"matches", measured ? Json(row.matches) : Json(nullptr)},
                    {"unresolved_identity_count", measured ? Json(row.unresolved_identity_count) : Json(nullptr)},
                    {"undecidable_count", measured ? Json(row.undecidable_count) : Json(nullptr)},
                    {"measurement", nullptr},
                    {"evidence", row.evidence ? Json("E" + std::to_string(row.evidence)) : Json(nullptr)}});
                if (const auto *integer = std::get_if<std::uint64_t>(&row.measurement)) {
                    diagnosis.back()["measurement"] = std::to_string(*integer);
                } else if (const auto *decimal = std::get_if<double>(&row.measurement)) {
                    diagnosis.back()["measurement"] = *decimal;
                }
                if (row.present_spike) {
                    const bool relative = row.rule == FindingRule::dxgi_relative_spike;
                    diagnosis.back()[relative ? "relative_present_peak" : "present_spike"] =
                        present_summary(*row.present_spike);
                    if (row.state == DiagnosisState::observation) {
                        add_gpu_overlap(*row.present_spike);
                    } else if (relative && row.summary.window.from < row.summary.window.to) {
                        const auto &peak = *row.present_spike;
                        auto filter = present_scope(peak);
                        filter["from_ns"] = std::to_string(row.summary.window.from);
                        if (row.summary.window.to != unknown_time) {
                            filter["to_ns"] = std::to_string(row.summary.window.to);
                        } else {
                            filter.erase("to_ns");
                        }
                        filter["where"] = Json::array({
                            {{"field", "pIDXGISwapChain"}, {"op", "eq"}, {"value", peak.swap_chain}}});
                        Json detail = {{"capture", handle}, {"view", "timeline"}, {"filter", std::move(filter)},
                            {"options", {{"metric", "dxgi.present.interval.ns"},
                                         {"bucket_ns", std::to_string(std::min(row.summary.window.to, unknown_time - 1))}}},
                            {"metrics", {"observed", "p50", "p99", "max"}}, {"limit", 1}, {"include_rows", true},
                            {"sort", Json::array({{{"field", "max"}, {"order", "desc"}}})},
                            {"max_bytes", spec.max_bytes}};
                        if (spec.max_tokens) {
                            detail["max_tokens"] = *spec.max_tokens;
                        }
                        followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)}});
                    }
                }
                if (row.rss_growth) {
                    diagnosis.back()["rss_growth"] = rss_summary(*row.rss_growth, *finding_rss_metric(row.rule));
                }
                if (row.summary.counter) {
                    diagnosis.back()["counter_coverage"] = counter_coverage(*row.summary.counter);
                }
                if (row.summary.futex) {
                    diagnosis.back()["futex_coverage"] = futex_coverage(*row.summary.futex, row.summary.observations);
                    if (row.longest_futex_wait) {
                        diagnosis.back()["longest_futex_wait"] = futex_wait_summary(*row.longest_futex_wait);
                    }
                }
                if (row.rule == FindingRule::usb_failures) {
                    diagnosis.back()["usb_failure_coverage"] = usb_failure_coverage(snapshot.usb(), row.summary);
                }
                if (row.rule == FindingRule::cpu_function_share && row.state != DiagnosisState::metric_needed) {
                    diagnosis.back()["cpu_function_coverage"] = cpu_function_coverage(
                        snapshot, row.summary, row.leading_function);
                }
                if (row.state == DiagnosisState::missing ||
                    ((row.rule == FindingRule::usb_failures || row.rule == FindingRule::cpu_function_share ||
                      row.rule == FindingRule::dxgi_relative_spike || row.rule == FindingRule::futex_wait_latency) &&
                     row.matches == 0 && row.state != DiagnosisState::metric_needed)) {
                    continue;
                }
                if (row.state == DiagnosisState::metric_needed) {
                    if (row.rule == FindingRule::page_fault_burst) {
                        followups.push_back({{"tool", "query"}, {"arguments", {
                            {"capture", handle}, {"view", "perf.metrics"},
                            {"filter", {{"text", "page-faults"}}}, {"limit", 8}}}});
                    } else {
                        followups.push_back({{"tool", "describe"},
                            {"arguments", {{"capture", handle}, {"view", "cpu.hotspots"}}}});
                    }
                    continue;
                }
                if (row.state == DiagnosisState::observation && row.leading_function &&
                    row.leading_function->samples_with_source_lines != 0) {
                    auto filter = args.value("filter", Json::object());
                    filter["from_ns"] = std::to_string(row.summary.window.from);
                    if (row.summary.window.to != unknown_time) {
                        filter["to_ns"] = std::to_string(row.summary.window.to);
                    }
                    add_function_lines(row.leading_function->location, std::move(filter));
                }
                auto details = args;
                details.erase("cursor");
                details["view"] = "findings";
                details["limit"] = 3;
                details["options"] = {{"rule", finding_rule_name(row.rule)}};
                const bool cpu = finding_is_cpu(row.rule);
                if (!cpu && details.contains("filter")) {
                    details["filter"].erase("perf_event");
                }
                followups.push_back({{"tool", "query"}, {"arguments", std::move(details)}});
                if (row.rule == FindingRule::cpu_hotspot_share && row.summary.observations != 0) {
                    auto functions = args;
                    functions.erase("cursor");
                    functions.erase("options");
                    functions["view"] = "cpu.functions";
                    functions["limit"] = 3;
                    followups.push_back({{"tool", "query"},
                                         {"arguments", std::move(functions)}});
                }
            }
            structured["diagnosis"] = std::move(diagnosis);
        }
        if (const auto rule = spec.rule; spec.view == View::findings && rule) {
            auto detail = args;
            detail.erase("cursor");
            detail.erase("options");
            switch (*rule) {
            case FindingRule::ready_p99:
                detail["view"] = "scheduler.ready";
                detail["sort"] = "duration_desc";
                break;
            case FindingRule::cpu_hotspot_share: detail["view"] = "cpu.hotspots"; break;
            case FindingRule::cpu_function_share: detail["view"] = "cpu.functions"; break;
            case FindingRule::file_sync_latency: {
                const auto &sync = std::get<FileOperation>(plan.items.front());
                detail["view"] = "file.io";
                detail["filter"]["operation"] = "sync";
                detail["filter"]["from_ns"] = std::to_string(sync.started.ns);
                detail["filter"]["to_ns"] = std::to_string(sync.started.ns + 1);
                detail["sort"] = "duration_desc";
                break;
            }
            case FindingRule::disk_write_rate:
            case FindingRule::file_write_rate: {
                const auto &burst = std::get<TimelineRow>(plan.items.front());
                detail["view"] = "timeline";
                detail["filter"]["from_ns"] = std::to_string(burst.start);
                if (burst.end != unknown_time) {
                    detail["filter"]["to_ns"] = std::to_string(burst.end);
                }
                detail["options"] = {
                    {"metric", *rule == FindingRule::disk_write_rate
                                   ? "disk.write.bytes" : "file.write.bytes"},
                    {"bucket_ns", std::to_string(std::max<std::uint64_t>(1, (burst.end - burst.start) / 10))}};
                break;
            }
            case FindingRule::usb_latency:
            case FindingRule::usb_failures: {
                const auto &usb = std::get<UsbOperation>(plan.items.front());
                detail["view"] = "usb.io";
                if (*rule == FindingRule::usb_failures) {
                    detail["filter"]["usb_status"] = "failed";
                    auto ranking = detail;
                    ranking["group_by"] = {"pipe"};
                    ranking["metrics"] = {"count"};
                    ranking["sort"] = "count_desc";
                    ranking["limit"] = 5;
                    ranking["include_rows"] = true;
                    followups.push_back({{"tool", "query"}, {"arguments", std::move(ranking)},
                                         {"description", "Rank the pipes by failed completions in the selected window."}});
                }
                detail["filter"]["from_ns"] = std::to_string(usb.completed.ns);
                if (usb.completed.ns < unknown_time - 1) {
                    detail["filter"]["to_ns"] = std::to_string(usb.completed.ns + 1);
                }
                detail["filter"]["usb_device"] = std::to_string(usb.device);
                detail["filter"]["usb_provider"] = usb_provider_name(usb.provider);
                if (usb.pipe != 0) {
                    detail["filter"]["usb_pipe"] = std::to_string(usb.pipe);
                }
                detail["sort"] = "duration_desc";
                break;
            }
            case FindingRule::dxgi_present_spike:
            case FindingRule::dxgi_relative_spike: {
                auto spikes = Json::array();
                for (const auto &item : std::span(plan.items).first(page.returned)) {
                    spikes.push_back(present_summary(std::get<PresentFinding>(item)));
                }
                structured["present_spikes"] = std::move(spikes);
                const auto &spike = std::get<PresentFinding>(plan.items.front());
                add_gpu_overlap(spike);
                detail["view"] = "timeline";
                detail["filter"] = present_scope(spike);
                detail["filter"]["to_ns"] = std::to_string(spike.last.ns + 1);
                detail["filter"]["where"] = Json::array({
                    {{"field", "pIDXGISwapChain"}, {"op", "eq"}, {"value", spike.swap_chain}}});
                detail["options"] = {{"metric", "dxgi.present.interval.ns"},
                                     {"bucket_ns", std::to_string(std::min(spike.last.ns + 1, unknown_time - 1))}};
                detail["metrics"] = {"observed", "p99"};
                detail["sort"] = Json::array({{{"field", "p99"}, {"order", "desc"}}});
                break;
            }
            case FindingRule::page_fault_burst: {
                const auto &burst = std::get<PageFaultFinding>(plan.items.front());
                structured["page_fault_burst"] = {
                    {"perf_event", burst.perf_event}, {"from_ns", std::to_string(burst.first.ns)},
                    {"read_ns", std::to_string(burst.last.ns)}, {"faults", std::to_string(burst.faults)},
                    {"previous_reading_evidence", "E" + std::to_string(burst.first.sequence)},
                    {"evidence", "E" + std::to_string(burst.last.sequence)}};
                detail["view"] = "timeline";
                detail["filter"]["from_ns"] = std::to_string(burst.last.ns);
                detail["filter"]["to_ns"] = std::to_string(burst.last.ns + 1);
                detail["filter"]["perf_event"] = burst.perf_event;
                detail["options"] = {{"metric", "perf.stat.delta"}, {"bucket_ns", "1"}};
                detail["metrics"] = {"observed", "sum"};
                break;
            }
            case FindingRule::futex_wait_latency: {
                auto waits = Json::array();
                for (const auto &item : std::span(plan.items).first(page.returned)) {
                    waits.push_back(futex_wait_summary(std::get<FutexFinding>(item)));
                }
                structured["futex_waits"] = std::move(waits);
                const auto &wait = std::get<FutexFinding>(plan.items.front());
                const bool scheduler = wait.scheduler_tid && query_view_available(snapshot, View::scheduler_blocked);
                detail["view"] = scheduler ? "scheduler.blocked" : "events";
                detail["filter"] = {{"from_ns", std::to_string(wait.first.ns)},
                                      {"to_ns", std::to_string(wait.last.ns + 1)}};
                if (scheduler) {
                    detail["filter"]["tid"] = wait.scheduler_tid;
                    detail["sort"] = "duration_desc";
                } else {
                    detail["filter"]["header_pid"] = wait.pid;
                    detail["filter"]["header_tid"] = wait.tid;
                }
                break;
            }
            case FindingRule::rss_anon_growth:
            case FindingRule::rss_file_growth:
            case FindingRule::rss_shared_growth: {
                const auto &growth = std::get<RssFinding>(plan.items.front());
                const auto metric = *finding_rss_metric(*rule);
                structured["rss_growth"] = rss_summary(growth, metric);
                detail["view"] = "timeline";
                detail["filter"]["from_ns"] = std::to_string(growth.first.ns);
                detail["filter"]["to_ns"] = std::to_string(growth.last.ns + 1);
                detail["filter"]["process"] = "P" + std::to_string(growth.process);
                detail["filter"]["perf_event"] = growth.perf_event;
                detail["filter"]["where"] = Json::array({
                    {{"field", "mm_id"}, {"op", "eq"}, {"value", growth.mm_id}}});
                detail["options"] = {{"metric", timeline_metric_name(metric)}};
                detail["group_by"] = {"process", "property:mm_id"};
                detail["metrics"] = {"observed", "min", "max"};
                detail["sort"] = Json::array({{{"field", "max"}, {"order", "desc"}}});
                break;
            }
            }
            followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)}});
            if (*rule == FindingRule::usb_latency) {
                append_usb_overlap(followups, snapshot, handle, spec, std::get<UsbOperation>(plan.items.front()));
            }
        }
        const auto timeline_keys = spec.view == View::timeline ? timeline_sort_keys(spec)
                                                               : std::vector<GroupSortKey>{};
        if (spec.view == View::timeline &&
            (!spec.group_by.empty() || !timeline_keys.empty() || !spec.metrics.empty())) {
            const auto &bucket = std::get<TimelineRow>(plan.items.front());
            next.end_event = bucket.rank_evidence ? bucket.rank_evidence : bucket.first_evidence;
            if (spec.metric == TimelineMetric::perf_stat_delta) {
                next.start_event = bucket.rank_request;
                next.end_event = bucket.rank_evidence;
            }
            if (spec.metric == TimelineMetric::scheduler_busy_ns) {
                if (auto scope = scheduled_hotspot_scope(snapshot, bucket, stop)) {
                    Json arguments = {{"capture", handle}, {"filter", std::move(scope->filter)},
                                      {"view", "cpu.hotspots"}, {"limit", 5}, {"max_bytes", spec.max_bytes}};
                    if (spec.max_tokens) {
                        arguments["max_tokens"] = *spec.max_tokens;
                    }
                    if (scope->has_symbols) {
                        arguments["group_by"] = {"symbol"};
                        arguments["metrics"] = {"samples", "share"};
                        arguments["sort"] = "count_desc";
                        arguments["include_rows"] = true;
                    }
                    followups.push_back({{"tool", "query"}, {"arguments", std::move(arguments)},
                        {"description", "Rank CPU samples inside the leading scheduled interval."}});
                }
            }
            const auto filterable_groups = static_cast<std::size_t>(bucket.group_cpu.has_value()) +
                static_cast<std::size_t>(bucket.group_tid.has_value()) +
                static_cast<std::size_t>(!bucket.group_path.empty()) +
                static_cast<std::size_t>(!bucket.group_io_status.empty()) +
                static_cast<std::size_t>(bucket.group_fd.has_value()) +
                static_cast<std::size_t>(bucket.group_disk_device.has_value()) +
                static_cast<std::size_t>(bucket.group_mm_id.has_value()) +
                static_cast<std::size_t>(bucket.group_swap_chain.has_value()) +
                static_cast<std::size_t>(bucket.group_gpu_context.has_value()) +
                static_cast<std::size_t>(bucket.group_futex_address.has_value()) +
                static_cast<std::size_t>(bucket.group_process != 0) +
                static_cast<std::size_t>(bucket.group_thread != 0) +
                bucket.usb_group.filterable_dimensions;
            const auto metric = spec.metric.value_or(TimelineMetric::events);
            const auto file_latency = timeline_file_latency(metric);
            const auto disk_latency = timeline_disk_latency(metric);
            const bool usb_latency = metric == TimelineMetric::usb_transfer_ns;
            if (spec.metric && timeline_has_evidence_pair(*spec.metric)) {
                next.start_event = bucket.rank_request;
                next.intermediate_event = bucket.rank_submission;
            }
            if (spec.metric == TimelineMetric::dxgkrnl_render_active_ns) {
                next.start_event = bucket.first_evidence;
                next.end_event = bucket.last_evidence;
            }
            if (!timeline_keys.empty() && bucket.observed && bucket.min_evidence && bucket.max_evidence &&
                (timeline_keys.front().field == GroupSortField::variance ||
                 timeline_keys.front().field == GroupSortField::stddev)) {
                const auto extreme = [](std::uint64_t value, std::uint64_t first, std::uint64_t last) {
                    Json evidence = {{"value", std::to_string(value)}, {"event", "E" + std::to_string(last)}};
                    if (first && first != last) {
                        evidence["first_event"] = "E" + std::to_string(first);
                    }
                    return evidence;
                };
                structured["dispersion_extremes"] = {
                    {"min", extreme(bucket.minimum, bucket.min_request, bucket.min_evidence)},
                    {"max", extreme(bucket.maximum, bucket.max_request, bucket.max_evidence)}};
                dispersion_events = {bucket.min_request, bucket.min_evidence,
                                     bucket.max_request, bucket.max_evidence};
            }
            const auto detail_view = file_latency ? View::file_io
                                   : usb_latency ? View::usb_io
                                   : disk_latency ? View::disk_io
                                   : bucket.cpu_covered_ns != 0 || metric == TimelineMetric::scheduler_busy_ns
                                                                            ? View::scheduler_running
                                   : spec.metric == TimelineMetric::ready_ns ? View::scheduler_ready
                                   : spec.metric == TimelineMetric::blocked_ns ? View::scheduler_blocked
                                   : spec.metric == TimelineMetric::offcpu_ns ? View::offcpu_hotspots
                                                                             : View::timeline;
            const bool details = detail_view != View::timeline && bucket.observed != 0 &&
                                 query_view_available(snapshot, detail_view);
            const auto group_predicate = [&]() -> Json {
                if (bucket.group_mm_id) {
                    return {{"field", "mm_id"}, {"op", "eq"}, {"value", *bucket.group_mm_id}};
                }
                if (bucket.group_swap_chain) {
                    return {{"field", "pIDXGISwapChain"}, {"op", "eq"}, {"value", *bucket.group_swap_chain}};
                }
                if (bucket.group_gpu_context) {
                    return {{"field", "hContext"}, {"op", "eq"}, {"value", *bucket.group_gpu_context}};
                }
                if (bucket.group_futex_address) {
                    return {{"field", "uaddr"}, {"op", "eq"}, {"value", *bucket.group_futex_address}};
                }
                return nullptr;
            }();
            const auto *original_where = !group_predicate.is_null() &&
                args.contains("filter") && args["filter"].contains("where")
                    ? &args["filter"]["where"] : nullptr;
            const bool add_group_predicate = !group_predicate.is_null() &&
                (!original_where || std::ranges::find(*original_where, group_predicate) == original_where->end());
            if (filterable_groups == spec.group_by.size() && bucket.records != 0 &&
                (!add_group_predicate || !original_where || original_where->size() < 32) &&
                (bucket.end - bucket.start > 1 || details)) {
                auto refine = args;
                refine.erase("cursor");
                refine["filter"]["from_ns"] = std::to_string(bucket.start);
                if (bucket.end != unknown_time) {
                    refine["filter"]["to_ns"] = std::to_string(bucket.end);
                }
                if (bucket.group_cpu) {
                    refine["filter"]["cpu"] = *bucket.group_cpu;
                }
                if (bucket.group_tid) {
                    refine["filter"]["tid"] = *bucket.group_tid;
                }
                if (bucket.group_fd) {
                    refine["filter"]["fd"] = *bucket.group_fd;
                }
                if (!bucket.group_path.empty()) {
                    refine["filter"]["path_exact"] = bucket.group_path;
                }
                if (bucket.group_disk_device) {
                    refine["filter"]["disk_device"] = *bucket.group_disk_device;
                }
                if (!bucket.group_io_status.empty()) {
                    const auto field = timeline_source_view(metric) == View::file_io ? "file_status" : "disk_status";
                    refine["filter"][field] = bucket.group_io_status;
                }
                const auto &usb_group = bucket.usb_group;
                if (usb_group.device != 0) {
                    refine["filter"]["usb_provider"] = usb_provider_name(usb_group.provider);
                    refine["filter"]["usb_device"] = std::to_string(usb_group.device);
                }
                if (usb_group.pipe != 0) {
                    refine["filter"]["usb_pipe"] = std::to_string(usb_group.pipe);
                }
                if (!usb_group.transfer.empty()) {
                    refine["filter"]["usb_transfer"] = usb_group.transfer;
                }
                if (usb_group.failed) {
                    refine["filter"]["usb_status"] = *usb_group.failed ? "failed" : "success";
                }
                if (add_group_predicate) {
                    refine["filter"]["where"].push_back(group_predicate);
                }
                if (bucket.group_process) {
                    refine["filter"]["process"] = "P" + std::to_string(bucket.group_process);
                }
                if (bucket.group_thread) {
                    refine["filter"]["thread"] = "T" + std::to_string(bucket.group_thread);
                }
                if (details) {
                    if (bucket.cpu_busy_ns != 0) {
                        Json ranking = {{"capture", handle}, {"view", "timeline"}, {"filter", refine["filter"]},
                            {"options", {{"metric", "scheduler.busy.ns"}, {"bucket_alignment", "selection"},
                                         {"bucket_ns", std::to_string(bucket.end - bucket.start)}}},
                            {"group_by", {"tid"}}, {"metrics", {"observed", "sum"}}, {"include_rows", true},
                            {"sort", Json::array({{{"field", "sum"}, {"order", "desc"}}})},
                            {"limit", 5}, {"max_bytes", spec.max_bytes}};
                        if (spec.max_tokens) {
                            ranking["max_tokens"] = *spec.max_tokens;
                        }
                        followups.push_back({{"tool", "query"}, {"arguments", std::move(ranking)},
                            {"description", "Rank threads by non-idle scheduled time on this CPU and interval."}});
                    }
                    const auto detail_limit = dispersion_events ? std::min<std::uint64_t>(bucket.observed, 10)
                                                                : std::min(spec.limit, std::size_t{10});
                    Json detail = {{"capture", handle}, {"view", view_name(detail_view)},
                                   {"filter", refine["filter"]}, {"limit", detail_limit},
                                   {"max_bytes", spec.max_bytes}};
                    if (detail_view != View::scheduler_running) {
                        detail["sort"] = "duration_desc";
                    }
                    if (file_latency) {
                        detail["filter"]["operation"] = file_operation_name(*file_latency);
                    } else if (disk_latency) {
                        detail["filter"]["disk_operation"] = disk_operation_name(*disk_latency);
                    }
                    if (spec.max_tokens) {
                        detail["max_tokens"] = *spec.max_tokens;
                    }
                    const bool file_sync_latency = file_latency == FileOperationKind::sync;
                    if ((usb_latency || file_sync_latency) && !timeline_keys.empty() &&
                        timeline_keys.front().order == SortOrder::desc) {
                        const auto field = timeline_keys.front().field;
                        std::uint64_t threshold = 0;
                        if (field == GroupSortField::at_or_above_threshold && bucket.at_or_above_threshold) {
                            threshold = spec.threshold.value_or(0);
                        } else if (usb_latency && bucket.rank_request && bucket.rank_evidence) {
                            const auto quantile = timeline_quantile(field);
                            threshold = quantile ? bucket.quantiles[*quantile]
                                      : field == GroupSortField::max ? bucket.maximum : 0;
                        }
                        if (threshold != 0) {
                            const auto rule = usb_latency ? FindingRule::usb_latency : FindingRule::file_sync_latency;
                            auto finding = detail;
                            finding["view"] = "findings";
                            finding.erase("sort");
                            finding["filter"] = refine["filter"];
                            finding["options"] = {{"rule", finding_rule_name(rule)},
                                                   {"threshold", std::to_string(threshold)}};
                            followups.push_back({{"tool", "query"}, {"arguments", std::move(finding)}});
                        }
                    }
                    followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)}});
                }
                if (metric == TimelineMetric::futex_wait_ns && !timeline_keys.empty() &&
                    timeline_keys.front().order == SortOrder::desc) {
                    const auto field = timeline_keys.front().field;
                    std::uint64_t threshold = 0;
                    if (const auto quantile = timeline_quantile(field)) {
                        threshold = bucket.quantiles[*quantile];
                    } else if (field == GroupSortField::max) {
                        threshold = bucket.maximum;
                    } else if (field == GroupSortField::at_or_above_threshold && bucket.at_or_above_threshold) {
                        threshold = spec.threshold.value_or(0);
                    }
                    if (threshold != 0) {
                        Json detail = {{"capture", handle}, {"view", "findings"}, {"filter", refine["filter"]},
                            {"options", {{"rule", "futex.wait.latency.v1"},
                                         {"threshold", std::to_string(threshold)}, {"min_samples", "1"}}},
                            {"limit", 3}, {"max_bytes", spec.max_bytes}};
                        if (spec.max_tokens) {
                            detail["max_tokens"] = *spec.max_tokens;
                        }
                        followups.push_back({{"tool", "query"}, {"arguments", std::move(detail)}});
                    }
                }
                const bool single_io = details && bucket.records == 1 &&
                                       (file_latency || disk_latency || usb_latency);
                if (!single_io && bucket.end - bucket.start > 1) {
                    refine["options"]["bucket_ns"] =
                        std::to_string(std::max<std::uint64_t>(1, (bucket.end - bucket.start) / 10));
                    followups.push_back({{"tool", "query"}, {"arguments", std::move(refine)}});
                }
            }
        }
        const auto evidence_ids = dispersion_events.value_or(
            std::array{next.start_event, next.intermediate_event, next.end_event, std::uint64_t{0}});
        const auto source_extension = source.extension().string();
        const bool source_stacks = snapshot.metadata().source == CaptureSource::etl &&
            snapshot.metadata().raw_clock_hz &&
            source_extension.size() == 4 && contains_text(source_extension, ".etl");
        const auto add_inline_stack = [&](std::uint64_t evidence, std::string_view description) {
            Json inspect = {{"capture", handle}, {"id", "E" + std::to_string(evidence)},
                            {"request_stack", true}, {"max_bytes", spec.max_bytes}};
            if (spec.max_tokens) {
                inspect["max_tokens"] = *spec.max_tokens;
            }
            followups.push_back({{"tool", "inspect"}, {"arguments", std::move(inspect)},
                                 {"description", description}});
        };
        if (source_stacks && (snapshot.metadata().stack_walks || snapshot.metadata().stack_references) &&
            snapshot.metadata().stack_budget_exceeded && next.end_event &&
            (spec.view == View::cpu_hotspots || spec.view == View::cpu_functions)) {
            add_inline_stack(next.end_event, "Recover the CPU sample's stack from the original ETL.");
        }
        if (source_stacks && snapshot.metadata().stack_walks) {
            if (const auto *ready = std::get_if<ReadyInterval>(&plan.items.front());
                ready && ready->latency.last.sequence != 0) {
                add_inline_stack(ready->latency.last.sequence,
                                 "Inspect the incoming thread's stack at switch-in.");
            } else if (const auto *blocked = std::get_if<ScheduledInterval>(&plan.items.front());
                       blocked && spec.view == View::scheduler_blocked) {
                const auto intervals = snapshot.scheduler().ready_intervals();
                const auto first = std::ranges::lower_bound(intervals, blocked->last, {},
                    [](const ReadyInterval &row) { return row.latency.last; });
                const auto resumed = std::ranges::find_if(std::ranges::subrange(first, intervals.end()),
                    [&](const ReadyInterval &row) { return row.latency.tid == blocked->tid; });
                if (resumed != intervals.end() && resumed->latency.first == blocked->last &&
                    resumed->blocked_since == blocked->first && resumed->latency.last.sequence != 0) {
                    const auto &ready = resumed->latency;
                    structured["resumption"] = {{"switch_in", "E" + std::to_string(ready.last.sequence)},
                        {"ready_ns", std::to_string(ready.last.ns - ready.first.ns)}};
                    add_inline_stack(ready.last.sequence, "Inspect the thread's stack when it returned to the CPU.");
                }
            }
        }
        const auto *usb = std::get_if<UsbOperation>(&plan.items.front());
        for (std::size_t i = 0; i < evidence_ids.size(); ++i) {
            const auto event = evidence_ids[i];
            const auto earlier = std::span(evidence_ids).first(i);
            if (event != 0 && std::ranges::find(earlier, event) == earlier.end()) {
                Json inspect = {{"capture", handle}, {"id", "E" + std::to_string(event)}};
                if (usb) {
                    const bool completion = event == usb->completed.sequence;
                    inspect["fields"] = usb_evidence_fields(*usb, completion);
                    const auto time = completion ? usb->completed.ns : usb->started.ns;
                    if (time < unknown_time - 1) {
                        inspect["time_ns"] = std::to_string(time);
                    }
                } else if (spec.metric == TimelineMetric::perf_stat_delta || spec.rule == FindingRule::page_fault_burst) {
                    inspect["fields"] = {"perf.stat.delta", "perf.stat.interval_ns",
                                         "perf.stat.previous_event"};
                    if (spec.rule == FindingRule::page_fault_burst) {
                        inspect["fields"].push_back("perf.stat.value");
                    }
                } else if (spec.metric && spec.filter.pid &&
                           !timeline_process_memory_field(*spec.metric).empty()) {
                    inspect["fields"] = {process_memory_property(*spec.filter.pid,
                                                                  timeline_process_memory_field(*spec.metric))};
                } else if ((spec.metric && timeline_rss_member(*spec.metric)) ||
                           (spec.rule && finding_rss_metric(*spec.rule))) {
                    inspect["fields"] = {"size", "member", "mm_id", "curr"};
                } else if (spec.metric == TimelineMetric::dxgi_present_interval_ns ||
                           (spec.rule && finding_is_present(*spec.rule))) {
                    inspect["fields"] = {"pIDXGISwapChain", "Flags"};
                } else if (spec.metric && timeline_is_gpu_render(*spec.metric)) {
                    inspect["fields"] = dxgkrnl_render_fields;
                }
                followups.push_back({{"tool", "inspect"}, {"arguments", std::move(inspect)}});
            }
        }
        if (plan.scheduler_group_scope) {
            if (auto detail = scheduler_group_detail(args, spec, *plan.scheduler_group_scope)) {
                followups.push_back({{"tool", "query"}, {"arguments", std::move(*detail)},
                                     {"description", "List scheduler events for this group."}});
            }
        }
        const auto *file = std::get_if<FileOperation>(&plan.items.front());
        if (file) {
            append_file_descriptor_history(followups, snapshot, handle, spec, *file);
        }
        if (file && source_stacks && snapshot.metadata().stack_walks && file->started.sequence &&
            file->tid != unknown_os_id && file->tid != 0) {
            add_inline_stack(file->started.sequence, "Look for an inline stack for this file request.");
        }
        if (file) {
            append_file_overlap(followups, snapshot, handle, spec, *file);
        }
        const auto cpu = related_cpu_query(snapshot, spec.filter, next);
        if (cpu) {
            Json filter = {{"thread", "T" + std::to_string(next.thread)},
                           {"from_ns", std::to_string(cpu->from_ns)},
                           {"to_ns", std::to_string(cpu->to_ns)}};
            if (spec.filter.cpu) {
                filter["cpu"] = *spec.filter.cpu;
            }
            Json arguments = {{"capture", handle}, {"view", "cpu.hotspots"},
                              {"limit", 10}, {"filter", std::move(filter)}};
            if (cpu->group_by_metric) {
                arguments["group_by"] = Json::array({"metric"});
                arguments["sort"] = "count_desc";
            }
            followups.push_back({{"tool", "query"}, {"arguments", std::move(arguments)}});
        }
    }
    structured["followups"] = std::move(followups);
    return {};
}

} // namespace etl2md::mcp
