#include "etl2md/lifetime.hpp"

#include <algorithm>
#include <map>
#include <tuple>

namespace etl2md {
namespace {

std::uint64_t little_endian(std::span<const std::byte> bytes) {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        value |= std::to_integer<std::uint64_t>(bytes[index]) << (index * 8);
    }
    return value;
}

bool compatible(const Lifetime &current, const LifetimeRecord &record) {
    if (record.kind == EntityKind::thread) {
        return current.owner_pid == record.pid;
    }
    return !current.process_key || !record.process_key ||
           current.process_key == record.process_key;
}

bool contains(const Lifetime &item, EventTime time) {
    return time >= item.first && (!item.end || time < *item.end);
}

} // namespace

std::optional<LifetimeRecord>
decode_lifetime_prefix(EntityKind kind, unsigned version, unsigned opcode,
                       unsigned pointer_bytes,
                       std::span<const std::byte> data) {
    if (opcode < 1 || opcode > 4 || version < 2) {
        return std::nullopt;
    }
    LifetimeRecord record{.kind = kind,
                          .transition = static_cast<Transition>(opcode),
                          .image = {}};
    if (kind == EntityKind::thread) {
        if (version > 3 || data.size() < 8) {
            return std::nullopt;
        }
        record.pid = static_cast<std::uint32_t>(little_endian(data.first(4)));
        record.tid =
            static_cast<std::uint32_t>(little_endian(data.subspan(4, 4)));
        if (record.tid == 0 || record.tid == unknown_os_id || record.pid == 0) {
            return std::nullopt; // Idle threads share TID 0.
        }
    } else {
        if (version > 4 || (pointer_bytes != 4 && pointer_bytes != 8) ||
            data.size() < pointer_bytes + 16) {
            return std::nullopt;
        }
        record.process_key = little_endian(data.first(pointer_bytes));
        record.pid = static_cast<std::uint32_t>(
            little_endian(data.subspan(pointer_bytes, 4)));
        if (record.pid == 0) {
            return std::nullopt;
        }
    }
    return record.pid != unknown_os_id ? std::optional{std::move(record)}
                                       : std::nullopt;
}

LifetimeIndex::LifetimeIndex(std::vector<LifetimeRecord> records) {
    std::ranges::sort(records, {}, &LifetimeRecord::time);
    std::map<std::uint32_t, std::uint32_t> active_processes;
    std::map<std::uint32_t, std::uint32_t> active_threads;
    std::map<std::pair<std::uint32_t, std::uint64_t>, std::uint32_t>
        process_keys;
    evidence_.reserve(records.size());
    for (auto &record : records) {
        if (record.time.ns == unknown_time || record.pid == 0 ||
            record.pid == unknown_os_id ||
            (record.kind == EntityKind::thread &&
             (record.tid == 0 || record.tid == unknown_os_id))) {
            continue;
        }
        const bool is_process = record.kind == EntityKind::process;
        auto &items = (is_process ? processes_ : threads_).items;
        auto &active = is_process ? active_processes : active_threads;
        const auto raw_id = is_process ? record.pid : record.tid;
        const auto prior = active.find(raw_id);
        const auto owner = active_processes.find(record.pid);
        const std::uint32_t owner_instance =
            is_process || owner == active_processes.end() ? 0 : owner->second;
        auto *existing =
            prior == active.end() ? nullptr : &items[prior->second - 1];
        const bool owner_compatible =
            is_process || !existing || owner_instance == 0 ||
            existing->owner_instance == owner_instance ||
            (existing->owner_instance == 0 &&
             processes_.items[owner_instance - 1].first <= existing->first);
        const bool opens = record.transition == Transition::start ||
                           record.transition == Transition::rundown_start;
        const auto key = std::pair{record.pid, record.process_key};
        const auto historical = is_process && record.process_key && !opens
                                    ? process_keys.find(key)
                                    : process_keys.end();
        const bool same = existing && compatible(*existing, record) &&
                          owner_compatible &&
                          (historical == process_keys.end() ||
                           historical->second == prior->second);
        std::uint32_t id = 0;
        if (record.transition == Transition::end && same) {
            existing->end = record.time;
            existing->end_evidence = record.time.sequence;
            id = prior->second;
            active.erase(prior);
        } else if ((record.transition == Transition::rundown_start ||
                    record.transition == Transition::rundown_end) &&
                   same) {
            id = prior->second;
            if (existing->image.empty()) {
                existing->image = std::move(record.image);
            }
            if (!existing->process_key) {
                existing->process_key = record.process_key;
            }
            if (!existing->owner_instance) {
                existing->owner_instance = owner_instance;
            }
        } else if (historical != process_keys.end()) {
            id = historical->second;
        } else {
            if (opens && existing) {
                existing->end = record.time;
                existing->end_evidence = record.time.sequence;
                existing->replaced = true;
            }
            const auto end =
                opens ? std::optional<EventTime>{} : std::optional{record.time};
            const auto established_owner =
                opens || !existing ? owner_instance : 0;
            items.push_back(
                {.first = record.time,
                 .end = end,
                 .process_key = record.process_key,
                 .end_evidence = opens ? 0 : record.time.sequence,
                 .os_id = raw_id,
                 .owner_pid = is_process ? unknown_os_id : record.pid,
                 .owner_instance = established_owner,
                 .origin = record.transition,
                 .image = std::move(record.image)});
            id = static_cast<std::uint32_t>(items.size());
            if (opens) {
                active[raw_id] = id;
            }
        }
        if (is_process && record.process_key) {
            process_keys[key] = id;
        }
        evidence_.push_back(
            {record.time.sequence,
             is_process ? EventContext{id, 0}
                        : EventContext{items[id - 1].owner_instance, id}});
    }

    for (auto &thread : threads_.items) {
        if (const auto *process =
                by_id(EntityKind::process, thread.owner_instance);
            process && process->end &&
            (!thread.end || *process->end < *thread.end)) {
            thread.end = process->end;
            thread.end_evidence = process->end_evidence;
            thread.replaced = false;
            thread.owner_ended = true;
        }
    }
    for (auto *catalog : {&processes_, &threads_}) {
        for (std::size_t index = 0; index < catalog->items.size(); ++index) {
            const auto &lifetime = catalog->items[index];
            if (!lifetime.end || lifetime.first < *lifetime.end) {
                catalog->by_os_id.push_back(
                    {lifetime.os_id, static_cast<std::uint32_t>(index + 1)});
            }
        }
        std::ranges::sort(catalog->by_os_id, [&](const Lookup &left, const Lookup &right) {
            if (left.os_id != right.os_id) {
                return left.os_id < right.os_id;
            }
            return catalog->items[left.instance - 1].first <
                   catalog->items[right.instance - 1].first;
        });
    }
    std::ranges::sort(evidence_, {}, &Evidence::sequence);
}

std::span<const Lifetime> LifetimeIndex::lifetimes(EntityKind kind) const {
    return kind == EntityKind::process ? processes_.items : threads_.items;
}

const Lifetime *LifetimeIndex::by_id(EntityKind kind, std::uint32_t id) const {
    const auto items = lifetimes(kind);
    return id != 0 && id <= items.size() ? &items[id - 1] : nullptr;
}

std::uint32_t LifetimeIndex::at(EntityKind kind, std::uint32_t os_id,
                                EventTime time) const {
    if (time.ns == unknown_time || os_id == unknown_os_id) {
        return 0;
    }
    const auto &catalog = kind == EntityKind::process ? processes_ : threads_;
    const auto it = std::upper_bound(
        catalog.by_os_id.begin(), catalog.by_os_id.end(), os_id,
        [&](std::uint32_t key, const Lookup &entry) {
            return key < entry.os_id ||
                   (key == entry.os_id && time < catalog.items[entry.instance - 1].first);
        });
    if (it == catalog.by_os_id.begin()) {
        return 0;
    }
    const auto &entry = *std::prev(it);
    return entry.os_id == os_id && contains(catalog.items[entry.instance - 1], time)
               ? entry.instance : 0;
}

std::uint32_t LifetimeIndex::at(EntityKind kind, std::uint32_t os_id,
                                EventTime time, LookupCache &cache) const {
    if (time.ns == unknown_time || os_id == unknown_os_id) {
        return 0;
    }
    auto &slots = kind == EntityKind::process ? cache.processes_ : cache.threads_;
    // Mix the upper bits because Windows IDs are commonly multiples of four.
    auto &instance = slots[(os_id ^ (os_id >> 4)) % slots.size()];
    if (const auto *cached = by_id(kind, instance);
        cached && cached->os_id == os_id && contains(*cached, time)) {
        // A new lifetime closes the previous interval for the same OS ID.
        return instance;
    }
    instance = at(kind, os_id, time);
    return instance;
}

std::optional<EventContext>
LifetimeIndex::evidence(std::uint64_t sequence) const {
    const auto it =
        std::ranges::lower_bound(evidence_, sequence, {}, &Evidence::sequence);
    return it != evidence_.end() && it->sequence == sequence
               ? std::optional{it->context}
               : std::nullopt;
}

} // namespace etl2md
