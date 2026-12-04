#include "etl2md/module.hpp"

#include <algorithm>
#include <map>
#include <utility>

namespace etl2md {
namespace {

std::uint64_t little_endian(std::span<const std::byte> &data, unsigned width) {
    std::uint64_t value = 0;
    unsigned shift = 0;
    for (const auto byte : data.first(width)) {
        value |= std::to_integer<std::uint64_t>(byte) << shift;
        shift += 8;
    }
    data = data.subspan(width);
    return value;
}

bool consistent(const ImageRecord &first, const ImageRecord &second) {
    return (second.size == 0 || first.size == second.size) &&
           (second.checksum == 0 || first.checksum == second.checksum) &&
           (second.timestamp == 0 || first.timestamp == second.timestamp);
}

} // namespace

std::optional<ImageRecord>
decode_image_prefix(std::span<const std::byte> &payload, unsigned version,
                    unsigned opcode, unsigned pointer_bytes) {
    if ((version != 2 && version != 3) ||
        (pointer_bytes != 4 && pointer_bytes != 8) ||
        (opcode != 10 && (opcode < 2 || opcode > 4))) {
        return std::nullopt;
    }
    const auto prefix = 3 * pointer_bytes + 8 * sizeof(std::uint32_t);
    if (payload.size() < prefix) {
        return std::nullopt;
    }
    auto fields = payload.first(prefix);
    ImageRecord image{};
    image.transition =
        opcode == 10 ? Transition::start : static_cast<Transition>(opcode);
    image.base = little_endian(fields, pointer_bytes);
    image.size = little_endian(fields, pointer_bytes);
    image.pid = static_cast<std::uint32_t>(little_endian(fields, 4));
    image.checksum = static_cast<std::uint32_t>(little_endian(fields, 4));
    image.timestamp = static_cast<std::uint32_t>(little_endian(fields, 4));
    if (image.pid == unknown_os_id || image.base == 0 ||
        image.size > unknown_time - image.base ||
        (image.size == 0 && image.transition != Transition::end)) {
        return std::nullopt;
    }
    payload = payload.subspan(prefix);
    return image;
}

ModuleIndex::ModuleIndex(const LifetimeIndex &lifetimes,
                         std::vector<ImageRecord> records) {
    std::ranges::sort(records, {}, &ImageRecord::time);
    items_.reserve(static_cast<std::size_t>(std::ranges::count_if(
        records, [](const auto &record) { return record.transition != Transition::end; })));
    std::map<std::pair<std::uint32_t, std::uint64_t>, std::uint32_t> active;
    for (auto &record : records) {
        const auto process =
            lifetimes.at(EntityKind::process, record.pid, record.time);
        if (record.time.ns == unknown_time ||
            (record.pid != 0 && process == 0)) {
            continue;
        }
        const auto key = std::pair{process, record.base};
        const auto current = active.find(key);
        if (current != active.end()) {
            auto &previous = items_[current->second - 1];
            if (record.transition == Transition::end) {
                if (consistent(previous.image, record)) {
                    previous.end = record.time;
                    previous.end_evidence = record.time.sequence;
                    active.erase(current);
                }
                continue;
            }
            if (record.transition != Transition::start &&
                consistent(previous.image, record)) {
                continue;
            }
            previous.end = record.time;
            previous.end_evidence = record.time.sequence;
            active.erase(current);
        }
        if (record.transition == Transition::end) {
            continue;
        }
        const auto *owner = lifetimes.by_id(EntityKind::process, process);
        auto end = owner ? owner->end : std::nullopt;
        auto end_evidence = owner ? owner->end_evidence : 0;
        if (record.transition == Transition::rundown_end) {
            end = record.time; // Isolated final observation.
            end_evidence = 0;
        }
        const bool point = end && *end == record.time;
        items_.push_back({std::move(record), process, end, end_evidence});
        if (!point) {
            active.emplace(key, static_cast<std::uint32_t>(items_.size()));
        }
    }
    addresses_.reserve(items_.size());
    for (std::size_t index = 0; index < items_.size(); ++index) {
        addresses_.push_back({static_cast<std::uint32_t>(index + 1), 0});
    }
    const auto key = [&](const AddressEntry &entry) {
        const auto &item = items_[entry.id - 1];
        return std::pair{item.process, item.image.base};
    };
    std::ranges::stable_sort(addresses_, {}, key);
    std::uint32_t process = 0;
    std::uint64_t max_end = 0;
    for (auto &entry : addresses_) {
        const auto &item = items_[entry.id - 1];
        if (item.process != process) {
            process = item.process;
            max_end = 0;
        }
        max_end = std::max(max_end, item.image.base + item.image.size);
        entry.max_end = max_end;
    }
}

const Module *ModuleIndex::by_id(std::uint32_t id) const {
    return id != 0 && id <= items_.size() ? &items_[id - 1] : nullptr;
}

std::uint32_t ModuleIndex::at(std::uint32_t process, EventTime time,
                              std::uint64_t address) const {
    if (time.ns == unknown_time) {
        return 0;
    }
    auto entry = std::ranges::upper_bound(
        addresses_, std::pair{process, address}, {},
        [&](const auto &candidate) {
            const auto &item = items_[candidate.id - 1];
            return std::pair{item.process, item.image.base};
        });
    std::uint32_t found = 0;
    while (entry != addresses_.begin()) {
        --entry;
        const auto &item = items_[entry->id - 1];
        const auto &image = item.image;
        if (item.process != process || entry->max_end <= address) {
            break;
        }
        if (address - image.base < image.size && image.time <= time &&
            (!item.end || time < *item.end || time == image.time)) {
            if (found != 0) {
                return 0;
            }
            found = entry->id;
        }
    }
    return found;
}

} // namespace etl2md
