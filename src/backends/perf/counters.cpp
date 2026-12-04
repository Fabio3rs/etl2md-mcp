#include "decoder.hpp"

#include <bit>

namespace etl2md::perf {

using perf_wire::require;

bool Decoder::decode_read(Event &event, Bytes &bytes, std::uint64_t format) {
    // PERF_FORMAT_{TOTAL_TIME_ENABLED,TOTAL_TIME_RUNNING,ID,GROUP,LOST}.
    constexpr std::uint64_t time_enabled = 1, time_running = 2, id = 4,
                            grouped = 8, lost = 16;
    constexpr std::uint64_t retained_members = 64;
    require((format &
             ~(time_enabled | time_running | id | grouped | lost)) == 0,
            "PERF_UNSUPPORTED: read_format flags");
    const bool group = (format & grouped) != 0;
    const auto count = group ? bytes.get<std::uint64_t>() : 1;
    const auto single = group ? 0 : bytes.get<std::uint64_t>();
    const auto enabled = (format & time_enabled)
                             ? std::optional{bytes.get<std::uint64_t>()}
                             : std::nullopt;
    const auto running = (format & time_running)
                             ? std::optional{bytes.get<std::uint64_t>()}
                             : std::nullopt;
    const auto stride =
        8uz * (std::popcount(format & (id | lost)) + (group ? 1 : 0));
    require(stride == 0 || count <= bytes.remaining() / stride,
            "PERF_INVALID: truncated sample counters");
    if (event.event_id == Record::read &&
        count * stride != bytes.remaining()) {
        return false;
    }
    bool complete = retain_property(event, "perf.read.nr", count);
    if (enabled) {
        complete &=
            retain_property(event, "perf.read.time_enabled_ns", *enabled);
    }
    if (running) {
        complete &=
            retain_property(event, "perf.read.time_running_ns", *running);
    }
    const auto retained = std::min(count, retained_members);
    for (std::uint64_t member = 0; member < retained; ++member) {
        const auto prefix = "perf.read." + std::to_string(member);
        const auto value = group ? bytes.get<std::uint64_t>() : single;
        complete &= retain_property(event, prefix + ".value", value);
        std::uint64_t metric = group ? 0 : event.source_event;
        if (format & id) {
            const auto raw_id = bytes.get<std::uint64_t>();
            complete &= retain_property(event, prefix + ".id", raw_id);
            const auto found = ids_.find(raw_id);
            metric = found == ids_.end() ? 0 : found->second;
        }
        if (metric != 0) {
            complete &= retain_property(event, prefix + ".event", metric);
            if (event.event_id == Record::read && !group) {
                if (event.source_event == 0) {
                    event.source_event = static_cast<std::uint32_t>(metric);
                } else {
                    complete &= event.source_event == metric;
                }
            }
        }
        if (format & lost) {
            complete &= retain_property(event, prefix + ".lost",
                                        bytes.get<std::uint64_t>());
        }
    }
    bytes.skip(static_cast<std::size_t>(count - retained) * stride);
    return complete && retained == count;
}

void Decoder::decode_read_record(Event &event, std::span<const char> payload) {
    constexpr std::size_t minimum =
        16; // PID, TID and a value or group count.
    require(payload.size() >= minimum,
            "PERF_INVALID: truncated counter record");
    const auto [id, length] = select_trailer(payload, minimum);
    const auto trailer_flags = [](const Attribute &attribute) {
        return attribute.has_trailer ? attribute.sample_type & trailer_bits
                                     : 0;
    };
    const Attribute *layout = nullptr;
    if (const auto found = ids_.find(id.value); found != ids_.end()) {
        event.source_event = found->second;
        layout = &attributes_[event.source_event - 1];
    } else {
        const auto &first = attributes_.front();
        const auto flags = trailer_flags(first);
        if (length == 8uz * std::popcount(flags) &&
            std::ranges::all_of(
                attributes_, [&](const Attribute &attribute) {
                    return trailer_flags(attribute) == flags &&
                           attribute.read_format == first.read_format;
                })) {
            layout = &first;
            if (attributes_.size() == 1) {
                event.source_event = 1;
            }
        }
    }
    Bytes fields(payload.first(payload.size() - length), big_);
    event.header_pid = fields.get<std::uint32_t>();
    event.header_tid = fields.get<std::uint32_t>();
    if (!layout) {
        ++input_.metadata.source_unsupported_records;
        return;
    }
    event.time_ns = id.time;
    event.cpu = id.cpu;
    const auto start = input_.properties.values.size();
    const bool complete = decode_read(event, fields, layout->read_format);
    finish_properties(event, start, !complete || fields.remaining() != 0);
}

} // namespace etl2md::perf
