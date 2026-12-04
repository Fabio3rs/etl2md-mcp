#include "decoder.hpp"
#include "elf.hpp"

namespace etl2md::perf {

using perf_wire::require;

void Decoder::lifetime(Event &event, EntityKind kind, Transition transition,
              std::string image) {
    const auto cost = sizeof(LifetimeRecord) + image.size();
    if (cost > budget_ / 16 - lifetime_bytes_) {
        input_.metadata.lifecycle_budget_exceeded = true;
        return;
    }
    lifetime_bytes_ += cost;
    input_.lifecycle.push_back({{event.time_ns, event.sequence},
                                0,
                                event.header_pid,
                                event.header_tid,
                                kind,
                                transition,
                                std::move(image)});
}

void Decoder::decode_metadata(Event &event, std::uint32_t type, std::uint16_t misc,
                     std::span<const char> payload) {
    if (type == Record::finished_init) {
        initialization_end_ = event.sequence;
        event.payload_state = PayloadState::no_payload;
        return;
    }
    const auto minimum = [&]() -> std::optional<std::size_t> {
        switch (type) {
        case Record::fork:
        case Record::exit:
            return 24;
        case Record::comm:
            return 9;
        case Record::mmap:
            return 33;
        case Record::mmap2:
            return 65;
        case Record::lost:
            return 16;
        case Record::lost_samples:
        case Record::cpu_switch:
            return 8;
        case Record::thread_switch:
            return 0;
        default:
            return {};
        }
    }();
    if (!minimum) {
        ++input_.metadata.source_unsupported_records;
        return;
    }
    require(payload.size() >= *minimum,
            "PERF_INVALID: truncated metadata record");
    const auto [id, length] = select_trailer(payload, *minimum);
    event.time_ns = id.time;
    event.cpu = id.cpu;
    event.header_pid = id.pid;
    event.header_tid = id.tid;
    if (const auto found = ids_.find(id.value); found != ids_.end()) {
        event.source_event = found->second;
    }
    Bytes fields(payload.first(payload.size() - length), big_);
    switch (type) {
    case Record::fork:
    case Record::exit: {
        event.header_pid = fields.get<std::uint32_t>();
        fields.skip(4);
        event.header_tid = fields.get<std::uint32_t>();
        fields.skip(4);
        event.time_ns = fields.get<std::uint64_t>();
        if (event.time_ns == unknown_time) {
            break;
        }
        const auto state =
            type == Record::fork ? Transition::start : Transition::end;
        if (event.header_pid == event.header_tid) {
            lifetime(event, EntityKind::process, state);
        }
        lifetime(event, EntityKind::thread, state);
        break;
    }
    case Record::comm: {
        event.header_pid = fields.get<std::uint32_t>();
        event.header_tid = fields.get<std::uint32_t>();
        auto name = string_field(fields.take(fields.remaining()));
        if (event.time_ns != unknown_time || !initialization_end_) {
            const auto state = (misc & comm_exec)
                                   ? Transition::start
                                   : Transition::rundown_start;
            if (event.header_pid == event.header_tid) {
                lifetime(event, EntityKind::process, state, name);
            }
            lifetime(event, EntityKind::thread, state, std::move(name));
        }
        break;
    }
    case Record::mmap:
    case Record::mmap2: {
        event.header_pid = fields.get<std::uint32_t>();
        event.header_tid = fields.get<std::uint32_t>();
        const auto base = fields.get<std::uint64_t>();
        const auto size = fields.get<std::uint64_t>();
        const auto offset = fields.get<std::uint64_t>();
        std::string identity;
        if (type == Record::mmap2) {
            if (misc & mmap_build_id) {
                const auto id_size = fields.get<std::uint8_t>();
                fields.skip(3);
                const auto id = fields.take(20);
                require(id_size <= id.size(),
                        "PERF_INVALID: oversized MMAP2 build ID");
                identity = build_id_hex(id.first(id_size));
                fields.skip(8);
            } else {
                fields.skip(32);
            }
        }
        auto path = string_field(fields.take(fields.remaining()));
        if (!(misc & mmap_build_id) && (misc & 7U) == 2) {
            auto found = build_ids_.find({event.header_pid, path});
            if (found == build_ids_.end()) {
                found = build_ids_.find({unknown_os_id, path});
            }
            if (found != build_ids_.end()) {
                identity = found->second;
            }
        }
        const auto cost =
            sizeof(ImageRecord) + path.size() + identity.size();
        if ((event.time_ns != unknown_time || !initialization_end_) &&
            !path.empty() && size != 0 && size <= UINT64_MAX - base &&
            cost <= budget_ / 16 - image_bytes_) {
            image_bytes_ += cost;
            input_.images.push_back({{event.time_ns, event.sequence},
                                     base,
                                     size,
                                     event.header_pid,
                                     0,
                                     0,
                                     Transition::start,
                                     std::move(path),
                                     offset,
                                     std::move(identity)});
            ++input_.metadata.image_records;
        } else {
            ++input_.metadata.unsupported_images;
        }
        break;
    }
    case Record::lost:
    case Record::lost_samples: {
        if (type == Record::lost) {
            fields.skip(8);
        }
        const auto lost = fields.get<std::uint64_t>();
        auto &total = input_.metadata.source_lost_samples;
        require(lost <= UINT64_MAX - total,
                "PERF_INVALID: lost sample count overflow");
        total += lost;
        break;
    }
    case Record::cpu_switch:
        fields.skip(8);
        [[fallthrough]];
    case Record::thread_switch:
        event.opcode =
            (misc & comm_exec) != 0; // SWITCH_OUT on these records.
        break;
    default:
        return;
    }
    event.payload_state = PayloadState::specialized;
}

} // namespace etl2md::perf
