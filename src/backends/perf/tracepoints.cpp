#include "decoder.hpp"

#include <bit>

namespace etl2md::perf {

bool Decoder::decode_tracepoint(Event &event, std::span<const char> raw) {
    const auto &metric =
        input_.metadata.perf_metrics[event.source_event - 1];
    if (metric.type != 2 || metric.config > UINT32_MAX) {
        return false;
    }
    const auto found =
        trace_formats_.find(static_cast<std::uint32_t>(metric.config));
    if (found == trace_formats_.end()) {
        return false;
    }
    const auto &format = found->second;
    const bool futex = format.name == "syscalls:sys_enter_futex" || format.name == "syscalls:sys_exit_futex";
    auto &properties = input_.properties;
    const auto initial = properties.values.size();
    const auto first = property_bytes_;
    const auto futex_first = futex_property_bytes_;
    bool complete = !format.partial;
    std::optional<std::uint64_t> prev, next, state, pid;
    for (const auto &field : format.fields) {
        if (field.offset > raw.size() ||
            field.size > raw.size() - field.offset) {
            complete = false;
            continue;
        }
        const auto value_bytes = raw.subspan(field.offset, field.size);
        PropertyValue value;
        if (field.encoding == PerfTraceEncoding::fixed_text) {
            const auto end = std::ranges::find(value_bytes, '\0');
            value = std::string(value_bytes.begin(), end);
        } else if (field.encoding != PerfTraceEncoding::integer) {
            Bytes locator(value_bytes, format.big);
            const auto encoded = locator.get<std::uint32_t>();
            const auto base = field.encoding == PerfTraceEncoding::rel_loc_text
                ? static_cast<std::uint64_t>(field.offset) + field.size : 0;
            const auto offset = base + (encoded & 0xffffU);
            const auto length = encoded >> 16;
            if (length == 0 || length > 4096 || offset < format.fixed_end ||
                offset > raw.size() || length > raw.size() - offset) {
                complete = false;
                continue;
            }
            const auto text = raw.subspan(static_cast<std::size_t>(offset), length);
            const auto end = std::ranges::find(text, '\0');
            if (end == text.end()) {
                complete = false;
                continue;
            }
            value = std::string(text.begin(), end);
        } else {
            Bytes bytes(value_bytes, format.big);
            std::uint64_t n = 0;
            switch (field.size) {
            case 1:
                n = bytes.get<std::uint8_t>();
                break;
            case 2:
                n = bytes.get<std::uint16_t>();
                break;
            case 4:
                n = bytes.get<std::uint32_t>();
                break;
            case 8:
                n = bytes.get<std::uint64_t>();
                break;
            default:
                complete = false;
                continue;
            }
            if ((field.name == "common_type" && n != metric.config)) {
                properties.values.resize(initial);
                property_bytes_ = first;
                futex_property_bytes_ = futex_first;
                return false;
            }
            if (field.name == "prev_pid")
                prev = n;
            if (field.name == "next_pid")
                next = n;
            if (field.name == "prev_state")
                state = n;
            if (field.name == "pid")
                pid = n;
            if (field.signed_value) {
                const auto bits = field.size * 8;
                if (bits < 64 && (n & (1ULL << (bits - 1)))) {
                    n |= UINT64_MAX << bits;
                }
                value = std::bit_cast<std::int64_t>(n);
            } else {
                value = n;
            }
        }
        complete &= retain_property(event, field.name, std::move(value), futex);
    }
    correlate_tracepoint(event, format, prev, next, state, pid);
    return complete;
}

void Decoder::correlate_tracepoint(const Event &event, const PerfTraceFormat &format,
                          std::optional<std::uint64_t> prev,
                          std::optional<std::uint64_t> next,
                          std::optional<std::uint64_t> state,
                          std::optional<std::uint64_t> pid) {
    auto &scheduler = input_.scheduler;
    const auto &name = format.name;
    const EventTime time{event.time_ns, event.sequence};
    if (name == "sched:sched_switch") {
        ++scheduler.seen;
        if (scheduler.switches.size() >=
            budget_ / 16 / scheduler_record_cost) {
            return;
        }
        SwitchThreads switched;
        if (prev && next && *prev <= INT32_MAX && *next <= INT32_MAX &&
            event.cpu != missing_cpu) {
            switched.incoming = static_cast<std::uint32_t>(*next);
            switched.outgoing = static_cast<std::uint32_t>(*prev);
            // Only infer states with unambiguous Linux meanings here.
            const bool runnable = state == 0 || (state && state == format.preempt_mask);
            switched.outgoing_state = runnable                  ? 1
                                      : state == 1 || state == 2 ? 5
                                                                 : 255;
        }
        scheduler.switches.push_back({time, switched, event.cpu});
    } else if (name == "sched:sched_wakeup" ||
               name == "sched:sched_wakeup_new") {
        ++scheduler.ready_seen;
        if (scheduler.ready.size() < budget_ / 16 / ready_record_cost &&
            pid && *pid <= INT32_MAX) {
            scheduler.ready.push_back(
                {time, static_cast<std::uint32_t>(*pid), 0});
        }
    }
}

} // namespace etl2md::perf
