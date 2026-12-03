#include "etl2md/capture.hpp"

#include <algorithm>
#include <map>
#include <stdexcept>

namespace etl2md {
namespace {

constexpr ProviderId file_provider{0x90, 0xcb, 0xdc, 0x39, 0x4a, 0x3e,
                                   0x11, 0xd1, 0x84, 0xf4, 0x00, 0x00,
                                   0xf8, 0x04, 0x64, 0xe3};
constexpr auto pending_limit = 32U * 1024U;
constexpr auto name_key_limit = file_path_budget / (sizeof(std::string) + 64);
constexpr auto operation_limit = 300'000U;
constexpr std::size_t summary_block = 128;

bool names_file(unsigned opcode) {
    return opcode == 0 || opcode == 32 || opcode == 35 || opcode == 36;
}

std::uint64_t read_le(std::span<const std::byte> payload, unsigned offset,
                      unsigned width) {
    std::uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) {
        value |= std::to_integer<std::uint64_t>(payload[offset + i]) << (8 * i);
    }
    return value;
}

struct Name {
    std::uint32_t path{};
    EventTime available{};
    std::uint64_t evidence{};
};

struct Pending {
    std::size_t operation{};
    const FileRecord *source{};
    bool ambiguous{};
};

} // namespace

bool is_file_record(const Event &event) {
    return event.provider == file_provider && event.event_id == 0 &&
           (names_file(event.opcode) ||
            (event.opcode >= 64 && event.opcode <= 81));
}

FileRecord decode_file_record(const Event &event,
                              std::span<const std::byte> payload,
                              unsigned pointer_bytes,
                              std::span<const std::byte> &path) {
    FileRecord record{.time = {event.time_ns, event.sequence},
                      .cpu = event.cpu,
                      .opcode = event.opcode};
    path = {};
    if (pointer_bytes != 4 && pointer_bytes != 8) {
        return record;
    }
    const auto p = pointer_bytes;
    const auto opcode = event.opcode;
    if (names_file(opcode)) {
        if (event.version <= 3 && payload.size() >= p + 2) {
            record.key = read_le(payload, 0, p);
            path = payload.subspan(p);
        }
        return record;
    }
    if (event.version != 2 && event.version != 3) {
        return record;
    }
    const bool v2 = event.version == 2;
    if (opcode == 67 || opcode == 68) {
        const auto size_offset = 12 + (v2 ? 4 : 3) * p;
        const auto size = size_offset + 8;
        if (payload.size() != size &&
            !(p == 8 && !v2 && payload.size() == size + 4)) {
            return record;
        }
        record.key = read_le(payload, 8, p);
        const auto object_at = 8 + (v2 ? 2 : 1) * p;
        record.object = read_le(payload, object_at, p);
        record.extra = read_le(payload, object_at + p, p);
        record.value =
            static_cast<std::uint32_t>(read_le(payload, size_offset, 4));
        record.tid = static_cast<std::uint32_t>(
            read_le(payload, v2 ? 8 + p : 8 + 3 * p, 4));
    } else if (opcode == 76) {
        const auto size = 2 * p + 4;
        if (payload.size() != size &&
            !(p == 8 && !v2 && payload.size() == size + 4)) {
            return record;
        }
        record.key = read_le(payload, 0, p);
        record.extra = read_le(payload, p, p);
        record.value = static_cast<std::uint32_t>(read_le(payload, 2 * p, 4));
    } else if (opcode >= 64 && opcode <= 81 && payload.size() >= p) {
        const auto object_at = (v2 ? 2 : 1) * p;
        record.key = read_le(payload, 0, p);
        if (payload.size() >= object_at + p) {
            record.object = read_le(payload, object_at, p);
        }
        if (opcode == 64) {
            const auto path_at = 12 + (v2 ? 3 : 2) * p + (v2 ? 0 : 4);
            if (payload.size() >= path_at + 2) {
                path = payload.subspan(path_at);
            }
        }
        if ((opcode == 70 || opcode == 71 || opcode >= 79) &&
            payload.size() >= object_at + 2 * p) {
            record.extra = read_le(payload, object_at + p, p);
        }
    }
    return record;
}

FileIndex::FileIndex(FileInput input, const LifetimeIndex &identities,
                     std::stop_token stop)
    : paths_(std::move(input.paths)), seen_(input.seen),
      omitted_(input.seen - input.records.size()),
      paths_omitted_(input.paths_omitted) {
    const auto requests =
        std::ranges::count_if(input.records, [](const auto &record) {
            return record.opcode == 67 || record.opcode == 68;
        });
    if (requests == 0) {
        return;
    }
    const auto room = std::min(static_cast<std::size_t>(requests),
                               static_cast<std::size_t>(operation_limit));
    operations_.reserve(room);
    std::map<std::uint64_t, Pending> pending;
    std::map<std::uint64_t, Name> file_keys, opened;
    bool pairing_enabled = true;
    std::size_t visited = 0;
    for (const auto &record : input.records) {
        if (visited++ % 4096 == 0 && stop.stop_requested()) {
            throw std::runtime_error("CANCELLED: file correlation cancelled");
        }
        const auto opcode = record.opcode;
        if (record.key == 0 || record.time.ns == unknown_time) {
            ++undecoded_;
            if (names_file(opcode)) {
                file_keys.clear();
            } else {
                pending.clear();
                opened.clear();
            }
            continue;
        }
        if (names_file(opcode)) {
            if (opcode == 35 || record.path == 0) {
                file_keys.erase(record.key);
            } else if (file_keys.size() < name_key_limit ||
                       file_keys.contains(record.key)) {
                file_keys.insert_or_assign(
                    record.key,
                    Name{record.path, record.time, record.time.sequence});
            } else {
                correlation_limited_ = true;
            }
            continue;
        }
        if (opcode == 76) {
            const auto found = pending.find(record.key);
            if (found == pending.end()) {
                continue;
            }
            const auto first = found->second;
            pending.erase(found);
            if (first.ambiguous || first.source->time > record.time) {
                continue;
            }
            if (first.operation < operations_.size()) {
                auto &operation = operations_[first.operation];
                operation.completed = record.time;
                operation.status = record.value;
                if (record.value == 0 && record.extra <= operation.requested) {
                    operation.transferred =
                        static_cast<std::uint32_t>(record.extra);
                    operation.has_transfer = true;
                }
            } else if (first.source->opcode == 64 && record.value == 0 &&
                       first.source->path != 0 && first.source->object != 0) {
                const auto object = first.source->object;
                if (opened.size() < name_key_limit || opened.contains(object)) {
                    opened.insert_or_assign(
                        object, Name{first.source->path, record.time,
                                     first.source->time.sequence});
                } else {
                    correlation_limited_ = true;
                }
            }
            continue;
        }
        if (opcode == 64 || opcode == 66 || opcode == 70 || opcode == 71 ||
            opcode >= 79) {
            opened.erase(record.object);
        }
        if (opcode == 70 || opcode == 71 || opcode >= 79) {
            file_keys.erase(record.extra);
        }
        auto operation = std::numeric_limits<std::size_t>::max();
        if (opcode == 67 || opcode == 68) {
            if (operations_.size() == room) {
                correlation_limited_ = true;
            } else {
                FileOperation row{.started = record.time,
                                  .requested = record.value,
                                  .tid = record.tid,
                                  .cpu = record.cpu,
                                  .write = opcode == 68};
                if (const auto found = file_keys.find(record.extra);
                    found != file_keys.end() &&
                    found->second.available <= record.time) {
                    row.path = found->second.path;
                    row.name_evidence = found->second.evidence;
                } else if (const auto open = opened.find(record.object);
                           open != opened.end() &&
                           open->second.available <= record.time) {
                    row.path = open->second.path;
                    row.name_evidence = open->second.evidence;
                }
                if (record.tid != 0 && record.tid != unknown_os_id) {
                    row.context.thread = identities.at(EntityKind::thread,
                                                       record.tid, record.time);
                    if (const auto *thread = identities.by_id(
                            EntityKind::thread, row.context.thread)) {
                        row.context.process = thread->owner_instance;
                        row.pid = thread->owner_pid;
                    }
                }
                operation = operations_.size();
                operations_.push_back(row);
            }
        }
        if (pairing_enabled) {
            auto [entry, inserted] =
                pending.try_emplace(record.key, Pending{operation, &record});
            entry->second.ambiguous |= !inserted;
            if (pending.size() > pending_limit) {
                pairing_enabled = false;
                correlation_limited_ = true;
                pending.clear();
                opened.clear();
            }
        }
    }
    std::ranges::sort(operations_, {}, &FileOperation::started);
    block_totals_.reserve(operations_.size() / summary_block + 1);
    block_totals_.push_back({});
    FileSummary total;
    for (std::size_t i = 0; i < operations_.size(); ++i) {
        total.count(operations_[i]);
        if ((i + 1) % summary_block == 0) {
            block_totals_.push_back(total);
        }
    }
}

void FileSummary::count(const FileOperation &row) {
    paired += row.completed.ns != unknown_time;
    named += row.path != 0;
    (row.write ? requested_written : requested_read) += row.requested;
    if (row.has_transfer) {
        ++(row.write ? known_writes : known_reads);
        (row.write ? transferred_written : transferred_read) += row.transferred;
    }
}

FileSummary FileIndex::summarize(std::size_t first, std::size_t last) const {
    const auto first_block = (first + summary_block - 1) / summary_block;
    const auto last_block = last / summary_block;
    FileSummary summary;
    if (first_block < last_block) {
        const auto &left = block_totals_[first_block];
        const auto &right = block_totals_[last_block];
        summary = {right.requested_read - left.requested_read,
                   right.requested_written - left.requested_written,
                   right.transferred_read - left.transferred_read,
                   right.transferred_written - left.transferred_written,
                   right.paired - left.paired,
                   right.known_reads - left.known_reads,
                   right.known_writes - left.known_writes,
                   right.named - left.named};
        for (; first < first_block * summary_block; ++first) {
            summary.count(operations_[first]);
        }
        first = last_block * summary_block;
    }
    for (; first < last; ++first) {
        summary.count(operations_[first]);
    }
    return summary;
}

} // namespace etl2md
