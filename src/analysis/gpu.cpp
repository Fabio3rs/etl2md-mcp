#include "etl2md/capture.hpp"

#include <algorithm>
#include <map>
#include <stdexcept>
#include <tuple>

namespace etl2md {
namespace {

constexpr ProviderId dxgkrnl{0x80, 0x2e, 0xc4, 0x5a, 0x1e, 0x99, 0x4b, 0x83,
                              0x99, 0x20, 0x87, 0xc9, 0x82, 0x77, 0xba, 0x9d};
constexpr std::uint16_t dma_start = 175, dma_info = 177, queue_start = 178, queue_stop = 180;
constexpr std::uint64_t render_buffer = 0, dma_completed = 1;
constexpr std::size_t max_candidates = 1'000'000;

struct Fields {
    std::optional<std::uint64_t> context, queue_context, sequence, fence, kind, interrupt;
};

Fields fields(const CaptureSnapshot &capture, const Event &event) {
    Fields result;
    for (const auto &property : capture.properties(event)) {
        if (const auto *value = std::get_if<std::uint64_t>(&property.value)) {
            const auto name = capture.property_name(property);
            if (name == "hContext") {
                result.context = *value;
            } else if (name == "hQueuePacketContext") {
                result.queue_context = *value;
            } else if (name == "SubmitSequence" || name == "ulQueueSubmitSequence") {
                result.sequence = *value;
            } else if (name == "uliSubmissionId" || name == "uliCompletionId") {
                result.fence = *value;
            } else if (name == "PacketType") {
                result.kind = *value;
            } else if (name == "InterruptType") {
                result.interrupt = *value;
            }
        }
    }
    return result;
}

} // namespace

bool GpuRenderIndex::is_candidate(const Event &event) {
    if (event.provider != dxgkrnl || event.version != 1) {
        return false;
    }
    switch (event.event_id) {
    case dma_start:
    case queue_start: return event.opcode == 1;
    case dma_info: return event.opcode == 0;
    case queue_stop: return event.opcode == 2;
    default: return false;
    }
}

GpuRenderIndex::GpuRenderIndex(const CaptureSnapshot &capture, std::stop_token stop) {
    using QueueKey = std::pair<std::uint64_t, std::uint64_t>;
    using DmaKey = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>;
    struct Running {
        EventTime start;
        std::optional<std::size_t> submission;
    };
    // Duplicate live keys become ambiguous until their terminal event.
    std::map<QueueKey, std::optional<std::size_t>> queued;
    std::map<DmaKey, std::optional<Running>> running;
    const auto events = capture.events();
    std::size_t candidates = 0;
    for (std::size_t i = 0; i < events.size(); ++i) {
        if (i % 4096 == 0 && stop.stop_requested()) {
            throw std::runtime_error("CANCELLED: GPU DMA indexing cancelled");
        }
        const auto &event = events[i];
        if (!is_candidate(event)) {
            continue;
        }
        if (++candidates > max_candidates) {
            ++coverage_.omitted;
            continue;
        }
        const auto value = fields(capture, event);
        if (value.kind && *value.kind != render_buffer) {
            continue;
        }
        if (!value.context || *value.context == 0 || !value.sequence || !value.kind ||
            event.time_ns == unknown_time) {
            ++coverage_.undecoded;
            continue;
        }
        const QueueKey queue{*value.context, *value.sequence};
        if (event.event_id == queue_stop) {
            queued.erase(queue);
            continue;
        }
        if (event.event_id == queue_start) {
            const auto [slot, unique] = queued.try_emplace(queue, i);
            if (!unique) {
                slot->second.reset();
            }
            continue;
        }
        if (!value.fence || (event.event_id == dma_info && !value.interrupt) ||
            (event.event_id == dma_start && !value.queue_context)) {
            ++coverage_.undecoded;
            continue;
        }
        const DmaKey key{*value.context, *value.sequence, *value.fence};
        const EventTime time{event.time_ns, event.sequence};
        if (event.event_id == dma_start) {
            const auto context = value.queue_context.value_or(0);
            const auto submission = queued.find({context ? context : *value.context, *value.sequence});
            const auto [slot, unique] = running.try_emplace(key, Running{
                time, submission == queued.end() ? std::nullopt : submission->second});
            if (!unique) {
                slot->second.reset();
            }
            continue;
        }
        const auto started = running.extract(key);
        if (value.interrupt != dma_completed) {
            continue;
        }
        ++coverage_.completions;
        if (started.empty() || !started.mapped() || time.ns <= started.mapped()->start.ns) {
            continue;
        }
        ++coverage_.paired;
        const auto &run = *started.mapped();
        if (!run.submission || events[*run.submission].header_pid == unknown_os_id ||
            events[*run.submission].header_pid == 0) {
            ++coverage_.unattributed;
            continue;
        }
        packets_.push_back({run.start, time, *run.submission});
        longest_packet_ns_ = std::max(longest_packet_ns_, time.ns - run.start.ns);
    }
}

} // namespace etl2md
