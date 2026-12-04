#include "decoder.hpp"

#include <bit>

namespace etl2md::perf {

using perf_wire::require;

namespace {

std::uint16_t cpu_number(Bytes &bytes) {
    const auto cpu = bytes.get<std::uint32_t>();
    bytes.skip(4); // Reserved.
    return cpu < missing_cpu ? static_cast<std::uint16_t>(cpu) : missing_cpu;
}

Id trailer(Bytes bytes, std::uint64_t flags) {
    Id info;
    if (flags & tid_bit) {
        info.pid = bytes.get<std::uint32_t>();
        info.tid = bytes.get<std::uint32_t>();
    }
    if (flags & time_bit) {
        info.time = bytes.get<std::uint64_t>();
    }
    if (flags & id_bit) {
        info.value = bytes.get<std::uint64_t>();
    }
    if (flags & stream_bit) {
        bytes.skip(8);
    }
    if (flags & cpu_bit) {
        info.cpu = cpu_number(bytes);
    }
    if (flags & identifier_bit) {
        const auto identifier = bytes.get<std::uint64_t>();
        info.valid = !info.value || info.value == identifier;
        info.value = identifier;
    }
    return info;
}

} // namespace

std::uint32_t Decoder::select_sample(std::span<const char> payload) const {
    if (attributes_.size() == 1) {
        return 1;
    }
    std::uint32_t selected = 0;
    for (const auto offset : sample_id_offsets_) {
        if (offset + 8 > payload.size()) {
            continue;
        }
        Bytes id(payload.subspan(offset, 8), big_);
        const auto found = ids_.find(id.get<std::uint64_t>());
        if (found == ids_.end()) {
            continue;
        }
        const auto flags = attributes_[found->second - 1].sample_type;
        const bool correct_offset =
            (flags & identifier_bit)
                ? offset == 0
                : (flags & id_bit) &&
                      offset ==
                          8U * std::popcount(flags & (ip_bit | tid_bit |
                                                      time_bit | addr_bit));
        if (correct_offset) {
            if (selected != 0 && selected != found->second) {
                return 0;
            }
            selected = found->second;
        }
    }
    return selected;
}

std::pair<Id, std::size_t> Decoder::select_trailer(std::span<const char> payload,
                                          std::size_t minimum) const {
    std::optional<std::pair<Id, std::size_t>> selected;
    for (const auto flags : trailer_layouts_) {
        const auto length = 8uz * std::popcount(flags);
        if (length > payload.size() - minimum) {
            continue;
        }
        const auto id = trailer(Bytes(payload.last(length), big_), flags);
        if (!id.valid) {
            continue;
        }
        if (id.value) {
            const auto found = ids_.find(id.value);
            if (found == ids_.end()) {
                continue;
            }
            const auto &attribute = attributes_[found->second - 1];
            if (!attribute.has_trailer ||
                (attribute.sample_type & trailer_bits) != flags) {
                continue;
            }
        } else if (trailer_layouts_.size() != 1 ||
                   ((flags & (id_bit | identifier_bit)) && id.time != 0)) {
            continue;
        }
        if (selected) {
            return {};
        }
        selected = {{id, length}};
    }
    return selected.value_or(std::pair<Id, std::size_t>{});
}

void Decoder::decode_sample(Event &event, std::span<const char> payload) {
    const auto index = select_sample(payload);
    if (!index) {
        event.profile_state = ProfileState::unsupported;
        ++input_.metadata.source_unsupported_records;
        return;
    }
    const auto &attr = attributes_[index - 1];
    const auto flags = attr.sample_type;
    const auto property_start = input_.properties.values.size();
    Bytes fields(payload, big_);
    const auto identifier =
        (flags & identifier_bit) ? fields.get<std::uint64_t>() : 0;
    const auto ip = (flags & ip_bit) ? fields.get<std::uint64_t>() : 0;
    if (flags & tid_bit) {
        event.header_pid = fields.get<std::uint32_t>();
        event.header_tid = fields.get<std::uint32_t>();
    }
    if (flags & time_bit) {
        event.time_ns = fields.get<std::uint64_t>();
    }
    if (flags & addr_bit) {
        fields.skip(8);
    }
    const auto id =
        (flags & id_bit) ? fields.get<std::uint64_t>() : identifier;
    require(!identifier || id == identifier,
            "PERF_INVALID: conflicting sample IDs");
    if (attr.has_ids && (flags & (id_bit | identifier_bit))) {
        const auto found = ids_.find(id);
        require(found != ids_.end() && found->second == index,
                "PERF_INVALID: sample ID not in its attribute");
    }
    event.source_event = index;
    if (flags & stream_bit) {
        fields.skip(8);
    }
    if (flags & cpu_bit) {
        event.cpu = cpu_number(fields);
    }
    if (flags & period_bit) {
        event.sample_ticks = fields.get<std::uint64_t>();
    }
    bool partial =
        (flags & read_bit) && !decode_read(event, fields, attr.read_format);
    const auto &metric = input_.metadata.perf_metrics[index - 1];
    const auto type = metric.type;
    const bool cpu_profile =
        type != 2 && type != 5; // TRACEPOINT and BREAKPOINT.
    if (cpu_profile && (flags & (ip_bit | tid_bit | time_bit)) ==
                           (ip_bit | tid_bit | time_bit)) {
        event.profile_state = ProfileState::decoded;
        event.sample = {ip, event.header_tid};
    } else if (cpu_profile) {
        event.profile_state = ProfileState::unsupported;
    }
    if (flags & chain_bit) {
        const auto frame_count = fields.get<std::uint64_t>();
        require(frame_count <= fields.remaining() / 8,
                "PERF_INVALID: truncated callchain");
        const auto frames =
            fields.take(static_cast<std::size_t>(frame_count) * 8);
        const bool profile = event.profile_state == ProfileState::decoded;
        const bool switch_out = type == 2 && metric.name == "sched:sched_switch";
        if ((profile || switch_out) && frame_count) {
            add_walk(event, Bytes(frames, big_), frame_count, profile);
        }
    }
    if (flags & raw_bit) {
        const auto size = fields.get<std::uint32_t>();
        const auto raw = fields.take(size);
        partial |= !decode_tracepoint(event, raw);
        // The raw field and its leading u32 size are padded to eight bytes.
        const auto padding = (8 - (size + 4) % 8) % 8;
        if (padding <= fields.remaining()) {
            fields.skip(padding);
        }
    }
    partial |= fields.remaining() != 0;
    finish_properties(event, property_start, partial);
}

void Decoder::add_walk(const Event &event, Bytes frames, std::uint64_t frame_count, bool profile) {
    auto &used = profile ? stack_bytes_ : switch_stack_bytes_;
    const auto budget = profile ? budget_ / 8 : budget_ / 64;
    if (frame_count > 256 || sizeof(StackWalkRecord) + frame_count * 8 >
                                 budget - used) {
        input_.metadata.stack_budget_exceeded |= profile;
        return;
    }
    StackWalkRecord walk{};
    walk.key = {event.sequence, event.header_tid, event.cpu};
    walk.pid = event.header_pid;
    walk.evidence = event.sequence;
    walk.frames.reserve(static_cast<std::size_t>(frame_count));
    while (frames.remaining()) {
        const auto frame = frames.get<std::uint64_t>();
        if (frame < UINT64_MAX - 4094) { // PERF_CONTEXT_* markers.
            walk.frames.push_back(frame);
        }
    }
    input_.metadata.stack_walks += profile;
    used += sizeof(StackWalkRecord) + walk.frames.capacity() * 8;
    input_.walks.push_back(std::move(walk));
}

} // namespace etl2md::perf
