#include "etl2md/query.hpp"

#include <algorithm>

namespace etl2md {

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

} // namespace etl2md
