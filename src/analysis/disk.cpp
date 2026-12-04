#include "etl2md/capture.hpp"

#include <algorithm>
#include <map>
#include <stdexcept>

namespace etl2md {
namespace {

constexpr ProviderId disk_provider{0x3d, 0x6f, 0xa8, 0xd4, 0xfe, 0x05,
                                   0x11, 0xd0, 0x9d, 0xda, 0x00, 0xc0,
                                   0x4f, 0xd7, 0xba, 0x7c};
constexpr std::size_t row_limit =
    disk_analysis_budget / 2 / sizeof(DiskOperation);
constexpr std::size_t pending_limit = 16U * 1024U;

bool is_start(std::uint8_t opcode) {
    return opcode == 12 || opcode == 13 || opcode == 15;
}

struct Pending {
    EventTime time;
    std::uint32_t tid;
    DiskOperationKind kind;
    bool ambiguous{};
};

DiskRecord read_archived_fields(const CaptureSnapshot &capture,
                                const Event &event) {
    DiskRecord fields{.time = {event.time_ns, event.sequence},
                      .cpu = event.cpu,
                      .opcode = event.opcode};
    if ((event.version != 2 && event.version != 3) ||
        event.payload_state != PayloadState::decoded) {
        return fields;
    }
    bool has_bytes = false;
    for (const auto &property : capture.properties(event)) {
        const auto value = std::get_if<std::uint64_t>(&property.value);
        if (!value) {
            continue;
        }
        const auto name = capture.property_name(property);
        if (name == "Irp") {
            fields.irp = *value;
        } else if (*value <= UINT32_MAX) {
            const auto number = static_cast<std::uint32_t>(*value);
            if (name == "DiskNumber") {
                fields.disk = number;
            } else if (name == "TransferSize") {
                fields.bytes = number;
                has_bytes = true;
            } else if (name == "IssuingThreadId" && event.version == 3 &&
                       number != 0) {
                fields.tid = number;
            }
        }
    }
    if ((event.opcode == 10 || event.opcode == 11) && !has_bytes) {
        fields.irp = 0;
    }
    return fields;
}

std::uint64_t read_disk_le(std::span<const std::byte> bytes) {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        value |= std::to_integer<std::uint64_t>(bytes[index]) << (index * 8);
    }
    return value;
}

} // namespace

DiskRecord decode_disk_record(const Event &event,
                              std::span<const std::byte> payload,
                              unsigned pointer_bytes) {
    DiskRecord record{.time = {event.time_ns, event.sequence},
                      .cpu = event.cpu,
                      .opcode = event.opcode};
    if (event.opcode < 10 || event.opcode > 15 ||
        (pointer_bytes != 4 && pointer_bytes != 8) ||
        (event.version != 2 && event.version != 3)) {
        return record;
    }
    const bool start = is_start(event.opcode);
    const bool flush = event.opcode == 14;
    const auto irp_offset = start ? 0U : flush ? 16U : 24U + pointer_bytes;
    const auto end = irp_offset + pointer_bytes + (!start && !flush ? 8U : 0U);
    if (payload.size() != end + (event.version == 3 ? 4U : 0U)) {
        return record;
    }
    record.irp = read_disk_le(payload.subspan(irp_offset, pointer_bytes));
    if (!start) {
        record.disk =
            static_cast<std::uint32_t>(read_disk_le(payload.first<4>()));
        if (!flush) {
            record.bytes = static_cast<std::uint32_t>(
                read_disk_le(payload.subspan<8, 4>()));
        }
    }
    if (event.version == 3) {
        const auto tid =
            static_cast<std::uint32_t>(read_disk_le(payload.last<4>()));
        if (tid != 0) {
            record.tid = tid;
        }
    }
    return record;
}

bool DiskIndex::is_candidate(const Event &event) {
    return event.opcode >= 10 && event.opcode <= 15 && event.event_id == 0 &&
           event.provider == disk_provider;
}

DiskIndex::DiskIndex(const CaptureSnapshot &capture, const DiskInput &input,
                     std::size_t candidates, std::stop_token stop)
    : candidates_(input.seen == 0 ? candidates : input.seen),
      omitted_(input.seen - input.records.size()) {
    operations_.reserve(std::min(candidates_ - omitted_, row_limit));
    std::map<std::uint64_t, Pending> pending;
    std::size_t visited = 0;
    bool pending_limited = false;
    const auto checkpoint = [&] {
        if (visited++ % 4096 == 0 && stop.stop_requested()) {
            throw std::runtime_error("CANCELLED: disk correlation cancelled");
        }
    };
    const auto ingest = [&](const DiskRecord &fields) {
        const bool start = is_start(fields.opcode);
        const auto kind = fields.opcode >= 14 ? DiskOperationKind::flush
                          : fields.opcode % 2 ? DiskOperationKind::write
                                              : DiskOperationKind::read;
        if (fields.irp == 0 || fields.time.ns == unknown_time ||
            (!start && fields.disk == unknown_os_id)) {
            ++undecoded_;
            pending.clear();
            return;
        }
        const auto time = fields.time;
        if (start) {
            if (!pending_limited) {
                auto [entry, inserted] = pending.try_emplace(
                    fields.irp, Pending{time, fields.tid, kind});
                entry->second.ambiguous |= !inserted;
                if (pending.size() > pending_limit) {
                    pending_limited = limited_ = true;
                    pending.clear();
                }
            }
            return;
        }
        if (operations_.size() == row_limit) {
            limited_ = true;
            return;
        }
        DiskOperation row{.completed = time,
                          .disk = fields.disk,
                          .bytes = fields.bytes,
                          .tid = fields.tid,
                          .cpu = fields.cpu,
                          .kind = kind};
        if (const auto entry = pending.find(fields.irp);
            entry != pending.end()) {
            const auto &first = entry->second;
            if (!first.ambiguous && first.kind == kind && first.time <= time &&
                (first.tid == fields.tid || first.tid == unknown_os_id ||
                 fields.tid == unknown_os_id)) {
                row.started = first.time;
                timed_kinds_ |= 1U << static_cast<unsigned>(row.kind);
                if (row.tid == unknown_os_id) {
                    row.tid = first.tid;
                }
                if (row.tid != unknown_os_id) {
                    const auto &identities = capture.identities();
                    row.context.thread =
                        identities.at(EntityKind::thread, row.tid, row.started);
                    if (const auto *thread = identities.by_id(
                            EntityKind::thread, row.context.thread)) {
                        row.context.process = thread->owner_instance;
                        row.pid = thread->owner_pid;
                    }
                }
            }
            pending.erase(entry);
        }
        operations_.push_back(row);
    };
    if (input.seen != 0) {
        for (const auto &record : input.records) {
            checkpoint();
            ingest(record);
        }
    } else {
        for (const auto &event : capture.events()) {
            checkpoint();
            if (is_candidate(event)) {
                ingest(read_archived_fields(capture, event));
            }
        }
    }
    std::ranges::sort(operations_, {}, &DiskOperation::completed);
}

DiskIndex::DiskIndex(const CaptureSnapshot &capture, std::stop_token stop) {
    const auto &metrics = capture.metadata().perf_metrics;
    const auto complete = [](const PerfMetric &metric) {
        return metric.type == 2 && metric.name == "block:block_rq_complete";
    };
    if (std::ranges::none_of(metrics, complete)) {
        return;
    }
    std::size_t visited = 0;
    for (const auto &event : capture.events()) {
        if (visited++ % 4096 == 0 && stop.stop_requested()) {
            throw std::runtime_error(
                "CANCELLED: block completion scan cancelled");
        }
        const auto *metric = capture.perf_metric(event.source_event);
        if (event.event_id != 9 || !metric || !complete(*metric)) {
            continue;
        }
        ++candidates_;
        std::optional<std::uint32_t> device, sectors;
        std::optional<std::int32_t> error;
        std::string_view rwbs;
        for (const auto &property : capture.properties(event)) {
            const auto name = capture.property_name(property);
            if (name == "dev" || name == "nr_sector") {
                if (const auto *value =
                        std::get_if<std::uint64_t>(&property.value);
                    value && *value <= UINT32_MAX) {
                    (name == "dev" ? device : sectors) =
                        static_cast<std::uint32_t>(*value);
                }
            } else if (name == "error") {
                if (const auto *value =
                        std::get_if<std::int64_t>(&property.value);
                    value && *value >= INT32_MIN && *value <= INT32_MAX) {
                    error = static_cast<std::int32_t>(*value);
                }
            } else if (name == "rwbs") {
                if (const auto *value =
                        std::get_if<std::string>(&property.value)) {
                    rwbs = *value;
                }
            }
        }
        if (rwbs.size() >= 2 && rwbs.front() == 'F' &&
            std::string_view("WRFDZN").find(rwbs[1]) !=
                std::string_view::npos) {
            rwbs.remove_prefix(1);
        }
        std::optional<DiskOperationKind> kind;
        if (rwbs.starts_with('R')) {
            kind = DiskOperationKind::read;
        } else if (rwbs.starts_with('W') && !rwbs.starts_with("WZ")) {
            kind = DiskOperationKind::write;
        } else if (rwbs.starts_with('F')) {
            kind = DiskOperationKind::flush;
        }
        if (!kind || !device || event.time_ns == unknown_time) {
            ++undecoded_;
            continue;
        }
        if (operations_.size() == row_limit) {
            ++omitted_;
            limited_ = true;
            continue;
        }
        constexpr auto sector_bytes = 512U;
        const bool transferred = *kind != DiskOperationKind::flush &&
                                 error == 0 && sectors &&
                                 *sectors <= UINT32_MAX / sector_bytes;
        operations_.push_back(
            {.completed = {event.time_ns, event.sequence},
             .disk = *device,
             .bytes = transferred ? *sectors * sector_bytes : 0,
             .cpu = event.cpu,
             .kind = *kind,
             .has_transfer = transferred,
             .completion_error = error.value_or(INT32_MIN)});
    }
}

} // namespace etl2md
