#include "findings.hpp"

#include "timeline.hpp"

#include <algorithm>
#include <limits>

namespace etl2md {

std::string_view finding_rule_name(FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99:
        return "scheduler.ready.p99.v1";
    case FindingRule::cpu_hotspot_share:
        return "cpu.hotspot.share.v1";
    case FindingRule::disk_write_rate:
        return "disk.write.rate.v1";
    }
    return {};
}

std::string_view finding_rule_unit(FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99:
        return "ns";
    case FindingRule::cpu_hotspot_share:
        return "basis points";
    case FindingRule::disk_write_rate:
        return "bytes/s";
    }
    return {};
}

bool finding_rule_available(const CaptureSnapshot &capture, FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99:
        return timeline_metric_available(capture, TimelineMetric::ready_ns);
    case FindingRule::cpu_hotspot_share:
        return timeline_metric_available(capture, TimelineMetric::cpu_samples);
    case FindingRule::disk_write_rate:
        return timeline_metric_available(capture,
                                         TimelineMetric::disk_write_bytes);
    }
    return false;
}

Result<FindingRule> parse_finding_rule(std::string_view value) {
    const auto rule =
        std::ranges::find(finding_rules, value, finding_rule_name);
    if (rule == finding_rules.end()) {
        return std::unexpected("INVALID_ARGUMENT: unsupported finding rule");
    }
    return *rule;
}

namespace {

std::uint64_t default_threshold(FindingRule rule) {
    switch (rule) {
    case FindingRule::ready_p99:
        return 5'000'000;
    case FindingRule::cpu_hotspot_share:
        return 1'000;
    case FindingRule::disk_write_rate:
        return 10U * 1024 * 1024;
    }
    return 0;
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

} // namespace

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
    const bool disk = rule == FindingRule::disk_write_rate;
    if (spec.bucket_ns && !disk) {
        return std::unexpected("INVALID_ARGUMENT: bucket width applies to the "
                               "disk write rate rule");
    }
    FindingsSummary summary;
    summary.minimum = spec.min_samples.value_or(disk ? 3 : 100);
    summary.threshold = spec.threshold.value_or(default_threshold(rule));
    if (summary.minimum == 0 || summary.threshold == 0 ||
        (rule == FindingRule::cpu_hotspot_share &&
         summary.threshold > 10'000)) {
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
    if (disk) {
        source.view = View::timeline;
        source.limit = 500;
        source.bucket_ns = spec.bucket_ns.value_or(100'000'000);
        source.metric = TimelineMetric::disk_write_bytes;
        for (std::size_t offset = 0;;) {
            QueryResult page;
            page.offset = offset;
            if (const auto selected =
                    populate_timeline(capture, source, page, stop);
                !selected) {
                return std::unexpected(selected.error());
            }
            summary.window = *page.timeline;
            result.unresolved_context_events += page.unresolved_context_events;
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
    } else {
        const bool ready = rule == FindingRule::ready_p99;
        source.view = ready ? View::scheduler_ready : View::cpu_hotspots;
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
        if (!ready && !selected->items.empty()) {
            summary.hotspot_samples =
                std::get<HotspotRow>(selected->items.front()).count;
        }
        if (summary.below_minimum == 0) {
            if (ready && result.ready_summary &&
                result.ready_summary->p99_ns >= summary.threshold) {
                add(ReadyFinding{selected->matched_items,
                                 *result.ready_summary});
            } else if (!ready && !selected->items.empty()) {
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

} // namespace etl2md
