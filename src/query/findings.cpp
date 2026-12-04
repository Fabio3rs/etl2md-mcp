#include "findings.hpp"

#include "../core/perf_futex.hpp"
#include "io_metrics.hpp"
#include "perf_stat.hpp"
#include "timeline.hpp"
#include "selection.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <tuple>

namespace etl2md {

namespace {

bool page_fault_counter(const PerfMetric &metric) {
    constexpr std::uint32_t perf_type_software = 1;
    constexpr std::uint64_t perf_count_sw_page_faults = 2;
    return metric.type == perf_type_software && metric.config == perf_count_sw_page_faults &&
           metric.timed_stat_deltas != 0;
}

} // namespace

std::string_view finding_rule_name(FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99:
        return "scheduler.ready.p99.v1";
    case FindingRule::cpu_hotspot_share:
        return "cpu.hotspot.share.v1";
    case FindingRule::cpu_function_share:
        return "cpu.function.share.v1";
    case FindingRule::disk_write_rate:
        return "disk.write.rate.v1";
    case FindingRule::file_write_rate:
        return "file.write.rate.v1";
    case FindingRule::usb_latency:
        return "usb.transfer.latency.v1";
    case FindingRule::usb_failures:
        return "usb.transfer.failure.v1";
    case FindingRule::dxgi_present_spike:
        return "dxgi.present.spike.v1";
    case FindingRule::dxgi_relative_spike:
        return "dxgi.present.relative_spike.v1";
    case FindingRule::rss_anon_growth:
        return "memory.rss.anon.growth.v1";
    case FindingRule::rss_file_growth:
        return "memory.rss.file.growth.v1";
    case FindingRule::rss_shared_growth:
        return "memory.rss.shared.growth.v1";
    case FindingRule::file_sync_latency:
        return "file.sync.latency.v1";
    case FindingRule::page_fault_burst:
        return "memory.page_faults.burst.v1";
    case FindingRule::futex_wait_latency:
        return "futex.wait.latency.v1";
    }
    return {};
}

std::string_view finding_rule_unit(FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99:
    case FindingRule::file_sync_latency:
    case FindingRule::usb_latency:
    case FindingRule::dxgi_present_spike:
    case FindingRule::futex_wait_latency:
        return "ns";
    case FindingRule::cpu_hotspot_share:
    case FindingRule::cpu_function_share:
        return "basis points";
    case FindingRule::dxgi_relative_spike:
        return "basis points of median";
    case FindingRule::usb_failures:
        return "failed completions";
    case FindingRule::disk_write_rate:
    case FindingRule::file_write_rate:
        return "bytes/s";
    case FindingRule::rss_anon_growth:
    case FindingRule::rss_file_growth:
    case FindingRule::rss_shared_growth:
        return "bytes";
    case FindingRule::page_fault_burst:
        return "faults";
    }
    return {};
}

std::optional<TimelineMetric> finding_rss_metric(FindingRule rule) {
    switch (rule) {
    case FindingRule::rss_anon_growth: return TimelineMetric::rss_anon_bytes;
    case FindingRule::rss_file_growth: return TimelineMetric::rss_file_bytes;
    case FindingRule::rss_shared_growth: return TimelineMetric::rss_shared_bytes;
    default: return std::nullopt;
    }
}

bool finding_rule_available(const CaptureSnapshot &capture, FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99:
        return timeline_metric_available(capture, TimelineMetric::ready_ns);
    case FindingRule::cpu_hotspot_share:
        return timeline_metric_available(capture, TimelineMetric::cpu_samples);
    case FindingRule::cpu_function_share:
        return capture.symbols().has_value() &&
               timeline_metric_available(capture, TimelineMetric::cpu_samples);
    case FindingRule::disk_write_rate:
        return timeline_metric_available(capture,
                                         TimelineMetric::disk_write_bytes);
    case FindingRule::file_write_rate:
        return timeline_metric_available(capture,
                                         TimelineMetric::file_write_bytes);
    case FindingRule::usb_latency:
    case FindingRule::usb_failures:
        return !capture.usb().operations().empty();
    case FindingRule::dxgi_present_spike:
    case FindingRule::dxgi_relative_spike:
        return capture.presents().coverage().intervals != 0;
    case FindingRule::rss_anon_growth:
    case FindingRule::rss_file_growth:
    case FindingRule::rss_shared_growth:
        return timeline_metric_available(capture, *finding_rss_metric(rule));
    case FindingRule::file_sync_latency:
        return capture.files().has_duration(FileOperationKind::sync);
    case FindingRule::page_fault_burst:
        return std::ranges::any_of(capture.metadata().perf_metrics, page_fault_counter);
    case FindingRule::futex_wait_latency: {
        const auto &metrics = capture.metadata().perf_metrics;
        return std::ranges::find(metrics, FutexTracepoint::entry, futex_tracepoint) != metrics.end() &&
               std::ranges::find(metrics, FutexTracepoint::exit, futex_tracepoint) != metrics.end();
    }
    }
    return false;
}

std::string_view finding_rule_basis(FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99: return "completed ready pairs";
    case FindingRule::cpu_hotspot_share: return "timed CPU samples";
    case FindingRule::cpu_function_share: return "all selected timed CPU samples";
    case FindingRule::disk_write_rate: return "disk writes with known bytes";
    case FindingRule::file_write_rate: return "file writes with known bytes";
    case FindingRule::usb_latency: return "paired USB completions";
    case FindingRule::usb_failures: return "decoded USB completions with status";
    case FindingRule::dxgi_present_spike:
    case FindingRule::dxgi_relative_spike: return "paired Present intervals per swap chain";
    case FindingRule::rss_anon_growth: return "anonymous RSS updates per process, mm_id and event";
    case FindingRule::rss_file_growth: return "file RSS updates per process, mm_id and event";
    case FindingRule::rss_shared_growth: return "shared-memory RSS updates per process, mm_id and event";
    case FindingRule::file_sync_latency: return "paired file sync requests";
    case FindingRule::page_fault_burst: return "complete timed readings of one page-faults counter";
    case FindingRule::futex_wait_latency: return "paired FUTEX_WAIT and FUTEX_WAIT_BITSET calls that returned zero";
    }
    return {};
}

std::string_view finding_rule_limitation(FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99: return "Censored waits are excluded.";
    case FindingRule::cpu_hotspot_share: return "Share of the top thread/address pair for the selected event.";
    case FindingRule::cpu_function_share: return "Share of the leading resolved function in one loaded image. Unresolved samples remain in the denominator.";
    case FindingRule::disk_write_rate: return "Completed byte volume depends on bucket width.";
    case FindingRule::file_write_rate: return "Logical writes can differ from device traffic.";
    case FindingRule::usb_latency: return "Paired latency includes the observed host/device path.";
    case FindingRule::usb_failures: return "Uses completion status bits. Individual isochronous packet errors are separate.";
    case FindingRule::dxgi_present_spike: return "Observed submission cadence; GPU overlap is a separate measurement.";
    case FindingRule::dxgi_relative_spike: return "Interval relative to the swap chain's median in the selection. Submission cadence alone does not identify the cause.";
    case FindingRule::rss_anon_growth:
    case FindingRule::rss_file_growth:
    case FindingRule::rss_shared_growth: return "Observed resident growth between two updates. Allocation site and cause are unknown.";
    case FindingRule::file_sync_latency: return "Request-to-completion duration includes any intervening waits.";
    case FindingRule::page_fault_burst: return "Counts cover the whole reading interval. Task attribution follows the counter setup.";
    case FindingRule::futex_wait_latency: return "Entry-to-return time includes scheduling. The address alone does not identify a lock owner.";
    }
    return {};
}

std::string_view diagnosis_state_name(DiagnosisState state) {
    switch (state) {
    case DiagnosisState::observation: return "observation";
    case DiagnosisState::threshold_not_met: return "threshold_not_met";
    case DiagnosisState::insufficient: return "insufficient_observations";
    case DiagnosisState::missing: return "missing_evidence";
    case DiagnosisState::metric_needed: return "perf_event_needed";
    }
    return {};
}

Result<FindingRule> parse_finding_rule(std::string_view value) {
    const auto rule =
        std::ranges::find(finding_rules, value, finding_rule_name);
    if (rule == finding_rules.end()) {
        return std::unexpected("INVALID_ARGUMENT: unsupported finding rule");
    }
    return *rule;
}

Result<QuerySpec> finding_starter(const CaptureSnapshot &capture, FindingRule rule,
                                  std::optional<std::uint32_t> perf_event,
                                  std::optional<std::uint32_t> pid) {
    if (!finding_rule_available(capture, rule)) {
        return std::unexpected("VIEW_UNAVAILABLE: no captured evidence for finding rule " +
                               std::string(finding_rule_name(rule)));
    }
    const auto rss = finding_rss_metric(rule);
    const bool futex = rule == FindingRule::futex_wait_latency;
    if (pid && !rss && !futex) {
        return std::unexpected("INVALID_FILTER: the finding starter accepts PID only for RSS and futex rules");
    }
    const auto &metadata = capture.metadata();
    if (rule == FindingRule::page_fault_burst) {
        if (perf_event) {
            const auto *event = capture.perf_metric(*perf_event);
            if (!event || !page_fault_counter(*event)) {
                return std::unexpected("INVALID_FILTER: select a timed page-faults counter from perf.metrics");
            }
        } else {
            const auto event = std::ranges::find_if(metadata.perf_metrics, page_fault_counter);
            perf_event = static_cast<std::uint32_t>(event - metadata.perf_metrics.begin() + 1);
        }
    } else if ((rss && perf_event) ||
               (finding_is_cpu(rule) && metadata.source == CaptureSource::perf)) {
        const auto selection = timeline_starter(capture, rss.value_or(TimelineMetric::cpu_samples), perf_event);
        if (!selection) {
            return std::unexpected(selection.error());
        }
        perf_event = selection->filter.perf_event;
    } else if (perf_event) {
        return std::unexpected("INVALID_FILTER: this finding rule does not select a perf event");
    }
    QuerySpec starter{};
    starter.view = View::findings;
    starter.rule = rule;
    starter.limit = 5;
    starter.filter.perf_event = perf_event;
    if (futex) {
        starter.filter.header_pid = pid;
    } else {
        starter.filter.pid = pid;
    }
    return starter;
}

namespace {

std::uint64_t default_threshold(FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99:
        return 5'000'000;
    case FindingRule::cpu_hotspot_share:
    case FindingRule::cpu_function_share:
        return 1'000;
    case FindingRule::disk_write_rate:
    case FindingRule::file_write_rate:
        return 10U * 1024 * 1024;
    case FindingRule::usb_latency:
        return 100'000'000;
    case FindingRule::usb_failures:
        return 1;
    case FindingRule::dxgi_present_spike:
        return 50'000'000;
    case FindingRule::dxgi_relative_spike:
        return 20'000;
    case FindingRule::rss_anon_growth:
    case FindingRule::rss_file_growth:
    case FindingRule::rss_shared_growth:
        return 16U * 1024 * 1024;
    case FindingRule::file_sync_latency:
        return 10'000'000;
    case FindingRule::page_fault_burst:
        return 1'024;
    case FindingRule::futex_wait_latency:
        return 10'000'000;
    }
    return 0;
}

bool write_rate(FindingRule rule) {
    return rule == FindingRule::disk_write_rate || rule == FindingRule::file_write_rate;
}

FindingsSummary finding_parameters(FindingRule rule, const QuerySpec &spec) {
    FindingsSummary summary;
    const auto minimum = write_rate(rule) ? 3U
                         : finding_is_usb(rule) || rule == FindingRule::file_sync_latency ||
                                   rule == FindingRule::page_fault_burst ? 1U
                         : rule == FindingRule::futex_wait_latency ? 3U
                         : finding_rss_metric(rule) ? 10U : 100U;
    summary.minimum = spec.min_samples.value_or(minimum);
    summary.threshold = spec.threshold.value_or(default_threshold(rule));
    return summary;
}

Result<std::vector<FutexFinding>> futex_waits(const CaptureSnapshot &capture, const EventFilter &filter,
                                              FindingsSummary &summary, QueryResult &result, std::stop_token stop,
                                              bool ranked = true) {
    auto remaining = filter;
    remaining.process.reset();
    remaining.pid.reset();
    remaining.thread.reset();
    remaining.tid.reset();
    remaining.header_pid.reset();
    remaining.header_tid.reset();
    remaining.cpu.reset();
    remaining.where.clear();
    if (!time_only(remaining)) {
        return std::unexpected("INVALID_FILTER: futex waits accept time, process, thread, CPU and entry properties");
    }
    std::vector<FutexTracepoint> roles{FutexTracepoint::other};
    std::ranges::transform(capture.metadata().perf_metrics, std::back_inserter(roles), futex_tracepoint);
    auto &coverage = summary.futex.emplace();
    coverage.pairing_censored = capture.metadata().source_lost_samples != 0;
    struct Pending {
        FutexFinding wait;
        bool ambiguous;
    };
    std::map<std::pair<std::uint32_t, std::uint32_t>, Pending> pending;
    std::vector<FutexFinding> matches;
    const auto number = [&](const Event &event, std::string_view name) -> std::optional<std::uint64_t> {
        for (const auto &property : capture.properties(event)) {
            if (capture.property_name(property) == name) {
                if (const auto *value = std::get_if<std::uint64_t>(&property.value)) {
                    return *value;
                }
                if (const auto *value = std::get_if<std::int64_t>(&property.value)) {
                    return static_cast<std::uint64_t>(*value);
                }
                break;
            }
        }
        return std::nullopt;
    };
    const auto precedes = [](const FutexFinding &a, const FutexFinding &b) {
        const auto left = a.last.ns - a.first.ns;
        const auto right = b.last.ns - b.first.ns;
        return left != right ? left > right : a.last < b.last;
    };
    const auto events = capture.events();
    for (const auto i : capture.futex_event_indices()) {
        const auto &event = events[i];
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        const auto key = std::pair(event.header_pid, event.header_tid);
        if (futex_lifetime_boundary(event)) {
            pending.erase(key);
            continue;
        }
        if (event.time_ns == unknown_time || event.header_tid == 0 || event.header_tid == unknown_os_id ||
            event.header_pid == 0 || event.header_pid == unknown_os_id) {
            coverage.pairing_censored = true;
            continue;
        }
        const EventTime time{event.time_ns, event.sequence};
        if (roles[event.source_event] == FutexTracepoint::entry) {
            const bool ambiguous = pending.erase(key) != 0;
            if (!selects_event(capture, event, filter, result)) {
                continue;
            }
            const auto op = number(event, "op");
            if (!op) {
                ++coverage.unknown_entries;
                continue;
            }
            // FUTEX_WAIT and FUTEX_WAIT_BITSET, with PRIVATE and CLOCK_REALTIME flags.
            const auto command = *op & ~std::uint64_t{0x180};
            if (command != 0 && command != 9) {
                continue;
            }
            ++coverage.attempts;
            const auto address = number(event, "uaddr");
            if (coverage.pairing_censored || !address || *address == 0) {
                continue;
            }
            if (pending.size() >= 65'536) {
                return std::unexpected("BUDGET_EXCEEDED: too many pending futex waits");
            }
            const auto raw_tid = number(event, "common_pid").value_or(0);
            const auto scheduler_tid = raw_tid < unknown_os_id ? static_cast<std::uint32_t>(raw_tid) : 0;
            pending.emplace(key, Pending{{time, {}, *address, event.header_pid, event.header_tid, scheduler_tid, i}, ambiguous});
            continue;
        }
        auto first = pending.extract(key);
        if (first.empty() || first.mapped().ambiguous || first.mapped().wait.first >= time) {
            continue;
        }
        const auto ret = number(event, "ret");
        if (!ret) {
            ++coverage.unknown_returns;
        } else if (*ret != 0) {
            ++coverage.other_returns;
        } else {
            auto &wait = first.mapped().wait;
            wait.last = time;
            ++summary.observations;
            if (!result.longest_futex_wait || precedes(wait, *result.longest_futex_wait)) {
                result.longest_futex_wait = wait;
            }
            if (wait.last.ns - wait.first.ns >= summary.threshold) {
                if (matches.size() >= 1'000'000) {
                    return std::unexpected("BUDGET_EXCEEDED: too many futex findings; narrow the window or raise the threshold");
                }
                matches.push_back(wait);
            }
        }
    }
    if (coverage.pairing_censored) {
        summary.observations = 0;
        coverage.other_returns = coverage.unknown_returns = 0;
        result.longest_futex_wait.reset();
        matches.clear();
    }
    coverage.unpaired = coverage.attempts - summary.observations - coverage.other_returns - coverage.unknown_returns;
    summary.candidates = 1;
    summary.below_minimum = summary.observations < summary.minimum;
    if (summary.below_minimum) {
        matches.clear();
    }
    if (ranked) {
        std::ranges::sort(matches, precedes);
    }
    return matches;
}

Result<std::vector<PageFaultFinding>> page_fault_bursts(const CaptureSnapshot &capture,
                                                        const EventFilter &filter, FindingsSummary &summary,
                                                        std::stop_token stop) {
    auto remaining = filter;
    remaining.cpu.reset();
    remaining.perf_event.reset();
    if (!time_only(remaining)) {
        return std::unexpected("INVALID_FILTER: page-fault bursts accept time, CPU and perf_event");
    }
    auto counter = filter.perf_event.value_or(0);
    if (filter.perf_event) {
        const auto *event = capture.perf_metric(counter);
        if (!event || !page_fault_counter(*event)) {
            return std::unexpected("INVALID_FILTER: select a timed page-faults counter from perf.metrics");
        }
    } else {
        const auto &events = capture.metadata().perf_metrics;
        for (std::uint32_t i = 0; i < events.size(); ++i) {
            if (page_fault_counter(events[i])) {
                if (counter) {
                    return std::unexpected("INVALID_FILTER: select one timed page-faults perf_event from perf.metrics");
                }
                counter = i + 1;
            }
        }
    }
    auto &coverage = summary.counter.emplace();
    const auto events = capture.events();
    std::vector<PageFaultFinding> matches;
    for (auto it = std::ranges::lower_bound(events, summary.window.from, {}, &Event::time_ns);
         it != events.end() && it->time_ns < summary.window.to; ++it) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        if (it->event_id != perf_stat_record_type || it->source_event != counter ||
            !matches_value(it->cpu, filter.cpu)) {
            continue;
        }
        ++summary.candidates;
        const auto reading = timed_stat_reading(capture, *it);
        if (!reading.delta || reading.interval == 0 || reading.previous == 0) {
            ++coverage.no_delta;
        } else if (reading.interval > it->time_ns - summary.window.from) {
            ++coverage.clipped;
        } else if (reading.running == 0 || reading.enabled != reading.running) {
            ++coverage.incomplete_running;
        } else {
            ++summary.observations;
            if (*reading.delta >= summary.threshold) {
                matches.push_back({{it->time_ns - reading.interval, reading.previous},
                                   {it->time_ns, it->sequence}, *reading.delta, counter});
            }
        }
    }
    if (summary.observations < summary.minimum) {
        matches.clear();
    }
    std::ranges::sort(matches, [](const auto &left, const auto &right) {
        return left.faults != right.faults ? left.faults > right.faults : left.last < right.last;
    });
    return matches;
}

// Exact ceiling of threshold * span / scale, with scale at most 1e9.
// A missing result means no representable observed value can meet the limit.
std::optional<std::uint64_t> minimum_value(std::uint64_t threshold,
                                           std::uint64_t span,
                                           std::uint64_t scale) {
    const auto whole = span / scale;
    const auto remainder = span % scale;
    const auto fractional_product = (threshold % scale) * remainder;
    const auto rounded =
        fractional_product / scale + (fractional_product % scale != 0);
    const auto fraction = (threshold / scale) * remainder + rounded;
    if (whole != 0 && threshold > (UINT64_MAX - fraction) / whole) {
        return std::nullopt;
    }
    return threshold * whole + fraction;
}

Result<std::vector<RssFinding>> rss_growth(const CaptureSnapshot &capture,
                                           PerfRssMember member,
                                           const EventFilter &filter, FindingsSummary &summary,
                                           QueryResult &result, std::stop_token stop) {
    auto remaining = filter;
    remaining.process.reset();
    remaining.pid.reset();
    remaining.header_pid.reset();
    remaining.perf_event.reset();
    if (!time_only(remaining)) {
        return std::unexpected("INVALID_FILTER: RSS growth accepts time, process, pid, header_pid and perf_event");
    }
    if (filter.perf_event) {
        const auto *source = capture.perf_metric(*filter.perf_event);
        if (!source || !source->has_rss(member)) {
            return std::unexpected("VIEW_UNAVAILABLE: selected perf event has no eligible values for this RSS member");
        }
    }
    struct Series {
        EventTime low;
        std::uint64_t low_bytes{};
        RssFinding best{};
        std::size_t observations{};
    };
    constexpr std::size_t max_series = 65'536;
    std::map<std::tuple<std::uint32_t, std::uint32_t, std::uint32_t>, Series> series;
    const auto events = capture.events();
    const auto first = std::ranges::lower_bound(events, summary.window.from, {}, &Event::time_ns);
    for (auto i = first; i != events.end() && i->time_ns < summary.window.to; ++i) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        const auto rss = capture.perf_rss(*i);
        if (!rss || rss->member != member ||
            !selects_event(capture, *i, filter, result)) {
            continue;
        }
        const auto process = capture.context(*i).process;
        if (process == 0) {
            ++result.unresolved_context_events;
            continue;
        }
        auto &scope = series[{process, rss->mm_id, i->source_event}];
        if (series.size() > max_series) {
            return std::unexpected("BUDGET_EXCEEDED: too many RSS series; narrow the window or select a process");
        }
        const EventTime time{i->time_ns, i->sequence};
        if (scope.observations++ == 0 || rss->bytes < scope.low_bytes) {
            scope.low = time;
            scope.low_bytes = rss->bytes;
        } else if (rss->bytes - scope.low_bytes > scope.best.growth_bytes()) {
            scope.best = {scope.low, time, scope.low_bytes, rss->bytes, process,
                          rss->mm_id, i->source_event};
        }
        ++summary.observations;
    }
    std::vector<RssFinding> findings;
    summary.candidates = series.size();
    for (auto &[key, scope] : series) {
        if (scope.observations < summary.minimum) {
            ++summary.below_minimum;
        } else if (scope.best.growth_bytes() >= summary.threshold) {
            scope.best.observations = scope.observations;
            findings.push_back(scope.best);
        }
    }
    std::ranges::sort(findings, [](const auto &a, const auto &b) {
        return a.growth_bytes() != b.growth_bytes() ? a.growth_bytes() > b.growth_bytes()
                                                    : a.last < b.last;
    });
    return findings;
}

} // namespace

Result<std::vector<FutexFinding>> timeline_futex_waits(
    const CaptureSnapshot &capture, const EventFilter &filter, QueryResult &result, std::stop_token stop) {
    FindingsSummary summary{};
    summary.minimum = 1;
    auto waits = futex_waits(capture, filter, summary, result, stop, false);
    if (waits) {
        std::ranges::sort(*waits, {}, &FutexFinding::first);
        result.futex_timeline_coverage = summary.futex;
    }
    return waits;
}

Result<void> populate_findings(const CaptureSnapshot &capture,
                               const QuerySpec &spec, QueryResult &result,
                               std::stop_token stop) {
    if (!spec.rule || finding_rule_name(*spec.rule).empty()) {
        return std::unexpected("INVALID_ARGUMENT: findings require a rule");
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: query cancelled");
    }
    const auto rule = *spec.rule;
    const bool rate = write_rate(rule);
    if (spec.bucket_ns && !rate) {
        return std::unexpected("INVALID_ARGUMENT: bucket width applies to the "
                               "write rate rules");
    }
    auto summary = finding_parameters(rule, spec);
    if (summary.minimum == 0 || summary.threshold == 0 ||
        (finding_is_cpu(rule) && summary.threshold > 10'000)) {
        return std::unexpected(
            "INVALID_ARGUMENT: use a positive threshold and sample minimum. "
            "CPU share threshold is at most 10000 basis points");
    }
    if (!finding_rule_available(capture, rule)) {
        return std::unexpected("VIEW_UNAVAILABLE: no captured evidence for " +
                               std::string(finding_rule_name(rule)));
    }
    const auto end = capture_end(capture);
    const auto to = std::min(spec.filter.to_ns.value_or(end), end);
    const auto from = std::min(spec.filter.from_ns.value_or(0), to);
    summary.window = {from, to, 0};
    const auto add = [&](const auto &item) {
        if (result.matched_items++ >= result.offset &&
            result.items.size() < spec.limit) {
            result.items.emplace_back(item);
        }
    };
    QuerySpec source{};
    source.filter = spec.filter;
    if (const auto rss_metric = finding_rss_metric(rule)) {
        const auto findings = rss_growth(capture, *timeline_rss_member(*rss_metric), spec.filter, summary, result, stop);
        if (!findings) {
            return std::unexpected(findings.error());
        }
        for (const auto &finding : *findings) {
            add(finding);
        }
    } else if (rule == FindingRule::page_fault_burst) {
        const auto findings = page_fault_bursts(capture, spec.filter, summary, stop);
        if (!findings) {
            return std::unexpected(findings.error());
        }
        for (const auto &finding : *findings) {
            add(finding);
        }
    } else if (rule == FindingRule::futex_wait_latency) {
        const auto waits = futex_waits(capture, spec.filter, summary, result, stop);
        if (!waits) {
            return std::unexpected(waits.error());
        }
        for (const auto &wait : *waits) {
            add(wait);
        }
    } else if (finding_is_present(rule)) {
        const bool relative = rule == FindingRule::dxgi_relative_spike;
        auto scope_filter = spec.filter;
        scope_filter.header_pid.reset();
        scope_filter.process.reset();
        if (!time_only(scope_filter)) {
            return std::unexpected("INVALID_FILTER: DXGI spike findings accept time, header_pid and process");
        }
        using Scope = std::tuple<std::uint32_t, std::uint32_t, std::uint64_t>;
        struct Series {
            std::size_t observations{};
            std::vector<const PresentStart *> intervals;
        };
        std::map<Scope, Series> series_by_scope;
        std::vector<PresentFinding> spikes;
        const auto make_finding = [](const PresentStart &sample, const Event &event) {
            return PresentFinding{{event.time_ns - sample.interval_ns, sample.previous_sequence},
                                  {event.time_ns, event.sequence}, sample.swap_chain,
                                  event.header_pid, sample.process};
        };
        const auto precedes = [](const PresentFinding &left, const PresentFinding &right) {
            const auto a = left.last.ns - left.first.ns;
            const auto b = right.last.ns - right.first.ns;
            return a != b ? a > b : left.last < right.last;
        };
        const auto starts = capture.presents().starts();
        auto current = std::ranges::lower_bound(starts, from, {}, &PresentStart::time_ns);
        for (; current != starts.end() && current->time_ns < to; ++current) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            const auto &event = capture.events()[current->event_index];
            if (!current->previous_sequence || !selects_event(capture, event, spec.filter, result)) {
                continue;
            }
            auto &series = series_by_scope[{event.header_pid, current->process, current->swap_chain}];
            ++series.observations;
            ++summary.observations;
            if (relative) {
                series.intervals.push_back(&*current);
            } else if (current->interval_ns >= summary.threshold) {
                spikes.push_back(make_finding(*current, event));
            }
        }
        summary.candidates = series_by_scope.size();
        summary.below_minimum = std::ranges::count_if(series_by_scope, [&](const auto &scope) {
            return scope.second.observations < summary.minimum;
        });
        if (relative) {
            for (auto &[scope, series] : series_by_scope) {
                if (stop.stop_requested()) {
                    return std::unexpected("CANCELLED: query cancelled");
                }
                if (series.observations < summary.minimum) {
                    continue;
                }
                auto &intervals = series.intervals;
                const auto middle = intervals.begin() + static_cast<std::ptrdiff_t>((intervals.size() - 1) / 2);
                std::ranges::nth_element(intervals, middle, std::ranges::less{}, &PresentStart::interval_ns);
                const auto median = (*middle)->interval_ns;
                const auto limit = minimum_value(summary.threshold, median, 10'000);
                const auto to_finding = [&](const PresentStart &sample) {
                    auto finding = make_finding(sample, capture.events()[sample.event_index]);
                    finding.observations = series.observations;
                    finding.median_ns = median;
                    finding.relative_threshold_ns = limit;
                    return finding;
                };
                const auto peak = *std::ranges::min_element(intervals, [](const auto *left, const auto *right) {
                    return left->interval_ns != right->interval_ns ? left->interval_ns > right->interval_ns
                                                                    : left->event_index < right->event_index;
                });
                const auto top = to_finding(*peak);
                if (!result.relative_present_peak || precedes(top, *result.relative_present_peak)) {
                    result.relative_present_peak = top;
                }
                if (limit) {
                    for (const auto *sample : intervals) {
                        if (stop.stop_requested()) {
                            return std::unexpected("CANCELLED: query cancelled");
                        }
                        if (sample->interval_ns >= *limit) {
                            spikes.push_back(to_finding(*sample));
                        }
                    }
                }
            }
        } else {
            for (auto &spike : spikes) {
                spike.observations = series_by_scope.at({spike.pid, spike.process, spike.swap_chain}).observations;
            }
            std::erase_if(spikes, [&](const auto &spike) { return spike.observations < summary.minimum; });
        }
        std::ranges::sort(spikes, precedes);
        for (const auto &spike : spikes) {
            add(spike);
        }
    } else if (rate) {
        source.view = View::timeline;
        source.limit = 500;
        source.bucket_ns = spec.bucket_ns.value_or(100'000'000);
        source.metric = rule == FindingRule::disk_write_rate
                            ? TimelineMetric::disk_write_bytes
                            : TimelineMetric::file_write_bytes;
        for (std::size_t offset = 0;;) {
            QueryResult page;
            page.offset = offset;
            if (const auto selected =
                    populate_timeline(capture, source, page, stop);
                !selected) {
                return std::unexpected(selected.error());
            }
            if (!page.timeline) {
                return std::unexpected("QUERY_ERROR: write rate timeline has no effective window");
            }
            summary.window = *page.timeline;
            result.unresolved_context_events += page.unresolved_context_events;
            result.undecidable_events += page.undecidable_events;
            for (const auto &item : page.items) {
                const auto &row = std::get<TimelineRow>(item);
                ++summary.candidates;
                summary.observations += row.observed;
                if (row.observed < summary.minimum) {
                    ++summary.below_minimum;
                    continue;
                }
                const auto required = minimum_value(
                    summary.threshold, row.end - row.start, 1'000'000'000);
                if (!row.overflow && required && row.sum >= *required) {
                    add(row);
                }
            }
            offset += page.items.size();
            if (offset >= page.matched_items) {
                break;
            }
        }
    } else if (rule == FindingRule::file_sync_latency) {
        auto other = spec.filter;
        other.cpu.reset();
        other.tid.reset();
        other.pid.reset();
        other.thread.reset();
        other.process.reset();
        other.text.reset();
        other.path.reset();
        other.path_exact.reset();
        other.perf_event.reset();
        other.fd.reset();
        other.file_status.reset();
        if (!time_only(other)) {
            return std::unexpected("INVALID_FILTER: file sync latency findings accept "
                                   "time, CPU, identity, status, ETW path or perf syscall and FD");
        }
        std::vector<std::pair<std::uint64_t, const FileOperation *>> matches;
        const auto &files = capture.files();
        const auto operations = files.operations();
        const auto start = [](const FileOperation &row) { return row.started.ns; };
        for (auto it = std::ranges::lower_bound(operations, from, {}, start);
             it != operations.end() && start(*it) < to; ++it) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            if (it->kind != FileOperationKind::sync ||
                !matches_file_filters(files, *it, spec.filter, result)) {
                continue;
            }
            ++summary.candidates;
            const auto duration = io_duration(it->started, it->completed);
            if (!duration) {
                ++summary.below_minimum;
                continue;
            }
            ++summary.observations;
            if (*duration >= summary.threshold) {
                matches.emplace_back(*duration, &*it);
            }
        }
        if (summary.observations >= summary.minimum) {
            std::ranges::sort(matches, [](const auto &left, const auto &right) {
                return left.first != right.first ? left.first > right.first
                                                : left.second->started < right.second->started;
            });
            for (const auto &[duration, operation] : matches) {
                add(*operation);
            }
        }
    } else if (finding_is_usb(rule)) {
        const bool count_failures = rule == FindingRule::usb_failures;
        auto filter = spec.filter;
        filter.cpu.reset();
        filter.usb_device.reset();
        filter.usb_pipe.reset();
        filter.usb_provider.reset();
        filter.usb_transfer.reset();
        if (!count_failures) {
            filter.usb_failed.reset();
        }
        if (!time_only(filter)) {
            return std::unexpected(count_failures
                ? "INVALID_FILTER: USB failure findings accept time, CPU, provider, device, pipe and transfer type"
                : "INVALID_FILTER: USB latency findings accept time, CPU and USB selectors");
        }
        std::vector<const UsbOperation *> matches;
        const auto operations = capture.usb().operations();
        const auto completion = [](const UsbOperation &operation) { return operation.completed.ns; };
        for (auto current = std::ranges::lower_bound(operations, from, {}, completion);
             current != operations.end() && completion(*current) < to; ++current) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: query cancelled");
            }
            const auto &operation = *current;
            const bool failed = usb_failed(operation);
            if (!matches_usb_filters(operation, failed, spec.filter, result)) {
                continue;
            }
            ++summary.candidates;
            if (count_failures) {
                ++summary.observations;
                if (failed) {
                    ++summary.usb_failed_completions;
                    add(operation);
                }
                continue;
            }
            if (operation.started.ns == unknown_time ||
                operation.started.ns > operation.completed.ns) {
                ++summary.below_minimum;
                continue;
            }
            ++summary.observations;
            if (operation.completed.ns - operation.started.ns >= summary.threshold) {
                matches.push_back(&operation);
            }
        }
        if (count_failures) {
            if (summary.observations < summary.minimum || summary.usb_failed_completions < summary.threshold) {
                result.matched_items = 0;
                result.items.clear();
            }
        } else if (summary.observations >= summary.minimum) {
            std::sort(matches.begin(), matches.end(), [](const auto *a, const auto *b) {
                const auto left = a->completed.ns - a->started.ns;
                const auto right = b->completed.ns - b->started.ns;
                return left != right ? left > right
                                     : a->completed.sequence < b->completed.sequence;
            });
            for (const auto *operation : matches) {
                add(*operation);
            }
        }
    } else {
        const bool ready = rule == FindingRule::ready_p99;
        const bool functions = rule == FindingRule::cpu_function_share;
        source.view = ready ? View::scheduler_ready
                            : functions ? View::cpu_functions : View::cpu_hotspots;
        source.limit = 1;
        // CPU shares use timed samples, consistent with findings window bounds.
        if (from < to) {
            source.filter.from_ns = from;
            source.filter.to_ns =
                to == unknown_time ? std::nullopt : std::optional{to};
        }
        auto selected = execute_query(capture, source, stop);
        if (!selected) {
            return std::unexpected(selected.error());
        }
        result.unresolved_context_events = selected->unresolved_context_events;
        result.undecidable_events = selected->undecidable_events;
        result.ready_summary = selected->ready_summary;
        summary.candidates = 1;
        summary.observations =
            ready ? selected->matched_items : selected->matched_samples;
        summary.below_minimum = summary.observations < summary.minimum;
        if (functions) {
            result.leading_resolved_function = selected->leading_resolved_function;
            summary.symbolized_samples = selected->samples_with_symbols;
            if (result.leading_resolved_function) {
                summary.hotspot_samples = result.leading_resolved_function->count;
                const auto required = minimum_value(summary.threshold, summary.observations, 10'000);
                if (summary.below_minimum == 0 && required && summary.hotspot_samples >= *required) {
                    add(*result.leading_resolved_function);
                }
            }
        } else if (!ready && !selected->items.empty()) {
            summary.hotspot_samples =
                std::get<HotspotRow>(selected->items.front()).count;
        }
        if (summary.below_minimum == 0) {
            if (ready && result.ready_summary &&
                result.ready_summary->p99_ns >= summary.threshold) {
                add(ReadyFinding{selected->matched_items,
                                 *result.ready_summary});
            } else if (!ready && !functions && !selected->items.empty()) {
                const auto required = minimum_value(
                    summary.threshold, summary.observations, 10'000);
                if (required && summary.hotspot_samples >= *required) {
                    add(std::get<HotspotRow>(selected->items.front()));
                }
            }
        }
    }
    result.findings = summary;
    return {};
}

std::vector<std::string_view> diagnosis_filters(CaptureSource source, FindingRule rule) {
    std::vector<std::string_view> fields{"from_ns", "to_ns"};
    const bool perf = source == CaptureSource::perf;
    switch (rule) {
    case FindingRule::cpu_hotspot_share:
    case FindingRule::cpu_function_share:
        if (perf) {
            fields.push_back("perf_event");
        }
        [[fallthrough]];
    case FindingRule::ready_p99:
        fields.insert(fields.end(), {"process", "pid", "thread", "tid"});
        break;
    case FindingRule::futex_wait_latency:
        fields.insert(fields.end(), {"process", "pid", "thread", "tid", "header_pid"});
        break;
    case FindingRule::file_write_rate:
    case FindingRule::file_sync_latency:
        fields.insert(fields.end(), {"process", "pid", "thread", "tid"});
        if (!perf) {
            fields.insert(fields.end(), {"path", "path_exact"});
        }
        break;
    case FindingRule::disk_write_rate:
        if (!perf) {
            fields.insert(fields.end(), {"process", "pid", "thread", "tid"});
        }
        break;
    case FindingRule::rss_anon_growth:
    case FindingRule::rss_file_growth:
    case FindingRule::rss_shared_growth:
        fields.insert(fields.end(), {"process", "pid"});
        break;
    case FindingRule::dxgi_present_spike:
    case FindingRule::dxgi_relative_spike:
        fields.insert(fields.end(), {"process", "header_pid"});
        break;
    case FindingRule::usb_latency:
    case FindingRule::usb_failures:
    case FindingRule::page_fault_burst:
        break;
    }
    return fields;
}

Result<void> populate_diagnosis(const CaptureSnapshot &capture, const QuerySpec &spec,
                               QueryResult &result, std::stop_token stop) {
    auto window = spec.filter;
    window.perf_event.reset();
    auto other = window;
    other.header_pid.reset();
    other.process.reset();
    other.pid.reset();
    other.thread.reset();
    other.tid.reset();
    other.path.reset();
    other.path_exact.reset();
    if (!time_only(other)) {
        return std::unexpected("INVALID_FILTER: diagnose accepts time, process, thread, ETW path, header_pid for DXGI or futex waits and a perf event for CPU");
    }
    const std::array scope{
        std::pair{"process", window.process.has_value()}, std::pair{"pid", window.pid.has_value()},
        std::pair{"thread", window.thread.has_value()}, std::pair{"tid", window.tid.has_value()},
        std::pair{"header_pid", window.header_pid.has_value()},
        std::pair{"path", window.path.has_value()}, std::pair{"path_exact", window.path_exact.has_value()}};
    for (const auto rule : finding_rules) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: query cancelled");
        }
        if (rule == FindingRule::dxgi_present_spike) {
            continue;
        }
        const auto fields = diagnosis_filters(capture.metadata().source, rule);
        if (std::ranges::any_of(scope, [&](const auto &selector) {
                return selector.second && std::ranges::find(fields, selector.first) == fields.end();
            })) {
            continue;
        }
        if (finding_is_present(rule) && capture.presents().coverage().starts == 0) {
            continue;
        }
        if (rule == FindingRule::usb_failures && capture.usb().seen() == 0) {
            continue;
        }
        if ((finding_rss_metric(rule) || rule == FindingRule::file_sync_latency || rule == FindingRule::page_fault_burst) &&
            !finding_rule_available(capture, rule)) {
            continue;
        }
        if ((rule == FindingRule::cpu_function_share || rule == FindingRule::futex_wait_latency) &&
            !finding_rule_available(capture, rule)) {
            continue;
        }
        DiagnosisRow row{.rule = rule, .summary = finding_parameters(rule, spec), .measurement = {}};
        if (finding_rule_available(capture, rule)) {
            const bool cpu = finding_is_cpu(rule);
            const auto &catalog = capture.metadata().perf_metrics;
            if ((cpu && !spec.filter.perf_event &&
                 std::ranges::count_if(catalog, [](const auto &metric) { return metric.samples != 0; }) > 1) ||
                (rule == FindingRule::page_fault_burst && std::ranges::count_if(catalog, page_fault_counter) > 1)) {
                row.state = DiagnosisState::metric_needed;
            } else {
                QuerySpec detector{};
                detector.view = View::findings;
                detector.filter = cpu ? spec.filter : window;
                detector.limit = 1;
                detector.rule = rule;
                const auto observed = execute_query(capture, detector, stop);
                if (!observed) {
                    return std::unexpected(observed.error());
                }
                if (!observed->findings) {
                    return std::unexpected("QUERY_ERROR: detector returned no coverage summary");
                }
                row.summary = *observed->findings;
                row.matches = observed->matched_items;
                row.unresolved_identity_count = observed->unresolved_context_events;
                row.undecidable_count = observed->undecidable_events;
                row.state = row.matches ? DiagnosisState::observation
                    : row.summary.candidates == row.summary.below_minimum ||
                      row.summary.observations < row.summary.minimum ? DiagnosisState::insufficient
                                                                    : DiagnosisState::threshold_not_met;
                if (const auto &coverage = row.summary.futex; coverage &&
                    (coverage->pairing_censored || (row.summary.observations == 0 && coverage->unknown_entries != 0))) {
                    row.state = DiagnosisState::missing;
                }
                if (observed->longest_futex_wait) {
                    row.longest_futex_wait = observed->longest_futex_wait;
                    const auto &wait = *row.longest_futex_wait;
                    row.measurement = wait.last.ns - wait.first.ns;
                    row.evidence = wait.last.sequence;
                }
                const auto evidence = query_followup(*observed);
                if (!row.evidence) {
                    row.evidence = evidence.end_event ? evidence.end_event : evidence.start_event;
                }
                if (rule == FindingRule::ready_p99 && row.summary.observations && observed->ready_summary) {
                    row.measurement = observed->ready_summary->p99_ns;
                    row.evidence = observed->ready_summary->p99_last_evidence;
                }
                if (rule == FindingRule::cpu_function_share) {
                    row.leading_function = observed->leading_resolved_function;
                    if (row.leading_function) {
                        row.evidence = row.leading_function->evidence;
                    } else if (row.summary.observations != 0) {
                        row.state = DiagnosisState::missing;
                    }
                }
                if (cpu && row.summary.observations && row.state != DiagnosisState::missing) {
                    row.measurement = static_cast<double>(row.summary.hotspot_samples) * 10'000.0 /
                                      static_cast<double>(row.summary.observations);
                }
                if (rule == FindingRule::usb_failures && row.summary.observations) {
                    row.measurement = row.summary.usb_failed_completions;
                }
                if (rule == FindingRule::dxgi_relative_spike && observed->relative_present_peak) {
                    row.present_spike = observed->relative_present_peak;
                }
                if (!observed->items.empty()) {
                    const auto &first = observed->items.front();
                    if (const auto *spike = std::get_if<PresentFinding>(&first)) {
                        row.present_spike = *spike;
                    } else if (const auto *growth = std::get_if<RssFinding>(&first)) {
                        row.rss_growth = *growth;
                        row.measurement = growth->growth_bytes();
                    } else if (const auto *burst = std::get_if<PageFaultFinding>(&first)) {
                        row.measurement = burst->faults;
                    } else if (const auto *sync = std::get_if<FileOperation>(&first)) {
                        row.measurement = sync->completed.ns - sync->started.ns;
                    } else if (const auto *usb = std::get_if<UsbOperation>(&first);
                               usb && rule == FindingRule::usb_latency) {
                        row.measurement = usb->completed.ns - usb->started.ns;
                    } else if (const auto *bucket = std::get_if<TimelineRow>(&first)) {
                        row.measurement = static_cast<double>(bucket->sum) * 1e9 /
                                          static_cast<double>(bucket->end - bucket->start);
                    }
                }
                if (rule == FindingRule::dxgi_relative_spike && row.present_spike) {
                    const auto &peak = *row.present_spike;
                    row.measurement = 10'000.0 * static_cast<double>(peak.last.ns - peak.first.ns) /
                                      static_cast<double>(peak.median_ns);
                    row.evidence = peak.last.sequence;
                }
            }
        }
        if (result.matched_items++ >= result.offset && result.items.size() < spec.limit) {
            result.items.emplace_back(row);
        }
    }
    return {};
}

} // namespace etl2md
