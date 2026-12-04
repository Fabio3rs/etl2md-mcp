#include "etl2md/stack.hpp"
#include "etl2md/capture.hpp"

#include "../core/digest.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <tuple>
#include <utility>

namespace etl2md {
namespace {

std::uint64_t read_little_endian(std::span<const std::byte> data) {
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < data.size(); ++index) {
        value |= std::to_integer<std::uint64_t>(data[index]) << (index * 8);
    }
    return value;
}

struct WalkGroup {
    StackKey key;
    std::span<StackWalkRecord> walks;
    const Event *sample{};
    std::size_t matches{};
};

constexpr std::size_t max_frames = 192;

enum class StackDomain { unknown, user, kernel };

StackDomain domain(std::uint64_t address) {
    if (address != 0 && address <= 0x00007fffffffffffULL) {
        return StackDomain::user;
    }
    if (address >= 0xffff800000000000ULL) {
        return StackDomain::kernel;
    }
    return StackDomain::unknown;
}

bool in_domain(std::span<const std::uint64_t> frames, StackDomain space) {
    return std::ranges::all_of(
        frames, [space](auto address) { return domain(address) == space; });
}

struct StackFragment {
    const StackWalkRecord *walk{};
    const StackDefinition *definition{};
    std::span<const std::uint64_t> frames;

    [[nodiscard]] bool matches(const StackFragment &other) const {
        return walk->pid == other.walk->pid &&
               std::ranges::equal(frames, other.frames);
    }

    [[nodiscard]] std::size_t cached_bytes() const {
        return definition ? frames.size_bytes() : 0;
    }
};

auto cache_position(const auto &record) {
    return std::pair{record.arrival_ticks, record.evidence};
}

} // namespace

std::uint64_t relative_counter_ns(std::int64_t timestamp, std::int64_t origin,
                                  std::uint64_t frequency) {
    constexpr std::uint64_t ns_per_second = 1'000'000'000;
    if (origin < 0 || timestamp < origin || frequency == 0 ||
        frequency > unknown_time / ns_per_second) {
        return unknown_time;
    }
    const auto elapsed = static_cast<std::uint64_t>(timestamp - origin);
    const auto seconds = elapsed / frequency;
    const auto fractional_ns =
        (elapsed % frequency) * ns_per_second / frequency;
    if (seconds > (unknown_time - 1 - fractional_ns) / ns_per_second) {
        return unknown_time;
    }
    return seconds * ns_per_second + fractional_ns;
}

std::optional<StackWalkRecord>
decode_stack_walk(std::span<const std::byte> data, unsigned version,
                  unsigned pointer_bytes) {
    constexpr std::size_t prefix_bytes = 16;
    if (version != 2 || (pointer_bytes != 4 && pointer_bytes != 8) ||
        data.size() < prefix_bytes + pointer_bytes) {
        return std::nullopt;
    }
    auto addresses = data.subspan(prefix_bytes);
    if (addresses.size() % pointer_bytes != 0 ||
        addresses.size() / pointer_bytes > max_frames) {
        return std::nullopt;
    }
    StackWalkRecord walk{};
    walk.key.ticks = read_little_endian(data.first(8));
    walk.pid =
        static_cast<std::uint32_t>(read_little_endian(data.subspan(8, 4)));
    walk.key.tid =
        static_cast<std::uint32_t>(read_little_endian(data.subspan(12, 4)));
    if (walk.key.ticks == 0 || walk.pid == unknown_os_id ||
        walk.key.tid == unknown_os_id) {
        return std::nullopt;
    }
    walk.frames.reserve(addresses.size() / pointer_bytes);
    while (!addresses.empty()) {
        walk.frames.push_back(
            read_little_endian(addresses.first(pointer_bytes)));
        addresses = addresses.subspan(pointer_bytes);
    }
    return walk;
}

std::optional<StackWalkRecord>
decode_stack_reference(std::span<const std::byte> data, unsigned version,
                       unsigned pointer_bytes, bool kernel) {
    if (version != 2 || pointer_bytes != 8 || data.size() != 24) {
        return std::nullopt;
    }
    StackWalkRecord walk{};
    walk.key.ticks = read_little_endian(data.first(8));
    walk.pid =
        static_cast<std::uint32_t>(read_little_endian(data.subspan(8, 4)));
    walk.key.tid =
        static_cast<std::uint32_t>(read_little_endian(data.subspan(12, 4)));
    walk.cache_key = read_little_endian(data.last(8));
    walk.kernel = kernel;
    if (walk.key.ticks == 0 || walk.pid == unknown_os_id ||
        walk.key.tid == unknown_os_id || walk.cache_key == 0) {
        return std::nullopt;
    }
    return walk;
}

std::optional<StackDefinition>
decode_stack_definition(std::span<const std::byte> data, unsigned version,
                        unsigned pointer_bytes) {
    if (pointer_bytes != 8 || data.size() < pointer_bytes) {
        return std::nullopt;
    }
    StackDefinition definition{};
    definition.cache_key = read_little_endian(data.first(pointer_bytes));
    if (definition.cache_key == 0) {
        return std::nullopt;
    }
    auto addresses = data.subspan(pointer_bytes);
    if (version != 2 || addresses.empty() ||
        addresses.size() % pointer_bytes != 0 ||
        addresses.size() / pointer_bytes > max_frames ||
        domain(read_little_endian(addresses.last(pointer_bytes))) ==
            StackDomain::unknown) {
        // Keep the generation boundary even if its frames cannot be decoded.
        return definition;
    }
    definition.frames.reserve(addresses.size() / pointer_bytes);
    while (!addresses.empty()) {
        definition.frames.push_back(
            read_little_endian(addresses.first(pointer_bytes)));
        addresses = addresses.subspan(pointer_bytes);
    }
    return definition;
}

bool stack_definition_matches(const StackDefinition &definition, bool kernel) {
    const auto space = definition.frames.empty() ? StackDomain::unknown : domain(definition.frames.back());
    return space == StackDomain::unknown || (space == StackDomain::kernel) == kernel;
}

StackIndex::StackIndex(const CaptureSnapshot &capture,
                       std::vector<StackWalkRecord> records,
                       std::vector<StackDefinition> definitions,
                       std::size_t remaining_bytes) {
    if (records.empty()) {
        return;
    }
    std::ranges::sort(definitions, {}, cache_position<StackDefinition>);
    std::map<std::pair<std::uint64_t, bool>,
             std::vector<const StackDefinition *>>
        generations;
    for (const auto &definition : definitions) {
        if (stack_definition_matches(definition, false)) {
            generations[{definition.cache_key, false}].push_back(&definition);
        }
        if (stack_definition_matches(definition, true)) {
            generations[{definition.cache_key, true}].push_back(&definition);
        }
    }
    const auto resolve =
        [&](const StackWalkRecord &walk) -> const StackDefinition * {
        const auto found = generations.find({walk.cache_key, walk.kernel});
        if (found == generations.end()) {
            return nullptr;
        }
        const auto &timeline = found->second;
        const auto next = std::ranges::upper_bound(
            timeline, cache_position(walk), {},
            [](const auto *entry) { return cache_position(*entry); });
        return next == timeline.end() || (*next)->frames.empty() ? nullptr
                                                                 : *next;
    };
    std::ranges::sort(records, [](const auto &a, const auto &b) {
        return std::tie(a.key, a.evidence) < std::tie(b.key, b.evidence);
    });
    std::vector<WalkGroup> groups;
    for (auto walk = records.begin(); walk != records.end();) {
        const auto range = std::ranges::equal_range(
            walk, records.end(), walk->key, {}, &StackWalkRecord::key);
        groups.push_back({walk->key, {range.begin(), range.end()}});
        walk = range.end();
    }
    for (const auto index : capture.profile_event_indices()) {
        const auto &event = capture.events()[index];
        const auto ticks = capture.metadata().source == CaptureSource::perf
                               ? event.sequence
                               : event.sample_ticks;
        if (ticks != 0) {
            const StackKey key{ticks, event.sample.thread_id, event.cpu};
            const auto match =
                std::ranges::lower_bound(groups, key, {}, &WalkGroup::key);
            if (match != groups.end() && match->key == key) {
                match->sample = &event;
                ++match->matches;
            }
        }
    }
    std::map<std::uint64_t, std::vector<std::uint32_t>> buckets;
    for (const auto &group : groups) {
        if (group.matches == 0) {
            continue;
        }
        if (group.matches != 1) {
            ambiguous_ += group.matches;
            continue;
        }
        const auto &sample = *group.sample;
        const auto context = capture.context(sample);
        const auto &lifetimes = capture.identities();
        const auto *process =
            lifetimes.by_id(EntityKind::process, context.process);
        const auto *thread =
            lifetimes.by_id(EntityKind::thread, context.thread);
        const auto expected_pid = process  ? process->os_id
                                  : thread ? thread->owner_pid
                                           : unknown_os_id;
        const auto ip = sample.sample.instruction_pointer;
        const bool kernel_sample = capture.metadata().pointer_size == 8 &&
                                   domain(ip) == StackDomain::kernel;
        StackFragment chosen;
        StackFragment user;
        bool conflicting = false;
        bool other_fragment = false;
        for (const auto &candidate : group.walks) {
            const auto *definition =
                candidate.cache_key ? resolve(candidate) : nullptr;
            unresolved_refs_ += candidate.cache_key && !definition;
            if (expected_pid != unknown_os_id &&
                candidate.pid != expected_pid) {
                continue;
            }
            const StackFragment fragment{&candidate, definition,
                                         definition ? definition->frames
                                                    : candidate.frames};
            if (!fragment.frames.empty() && fragment.frames.front() == ip) {
                if (!chosen.walk) {
                    chosen = fragment;
                } else if (!chosen.matches(fragment)) {
                    conflicting = true;
                }
            } else if (kernel_sample && !candidate.kernel &&
                       !fragment.frames.empty() &&
                       in_domain(fragment.frames, StackDomain::user)) {
                if (!user.walk) {
                    user = fragment;
                } else if (!user.matches(fragment)) {
                    other_fragment = true;
                }
            } else {
                other_fragment = true;
            }
        }
        if (conflicting) {
            ++ambiguous_;
            continue;
        }
        if (!chosen.walk) {
            ++rejected_;
            continue;
        }
        const bool joined = user.walk && !other_fragment &&
                            chosen.walk->pid == user.walk->pid &&
                            chosen.frames.size() <= max_frames &&
                            user.frames.size() <= max_frames &&
                            in_domain(chosen.frames, StackDomain::kernel);
        other_fragment |= user.walk && !joined;
        std::array<std::uint64_t, 2 * max_frames> combined;
        auto chosen_frames = chosen.frames;
        if (joined) {
            auto tail = std::ranges::copy(chosen.frames, combined.begin()).out;
            const auto end = std::ranges::copy(user.frames, tail).out;
            chosen_frames = {combined.begin(), end};
        }
        const StackScope scope{
            context.process, context.process ? 0 : context.thread,
            (context.process || context.thread) ? 0 : sample.sequence};
        Digest digest;
        digest.add(scope.process);
        digest.add(scope.thread);
        digest.add(scope.sample);
        digest.add(chosen.walk->pid);
        for (const auto address : chosen_frames) {
            digest.add(address);
        }
        auto &bucket = buckets[digest.value()];
        const auto existing = std::ranges::find_if(bucket, [&](auto id) {
            const auto &path = paths_[id - 1];
            return path.scope == scope && path.raw_pid == chosen.walk->pid &&
                   std::ranges::equal(path.frames, chosen_frames);
        });
        std::uint32_t id = 0;
        if (existing == bucket.end()) {
            const auto cost =
                chosen.cached_bytes() + (joined ? user.cached_bytes() : 0);
            if (cost > remaining_bytes) {
                *this = StackIndex();
                over_budget_ = true;
                return;
            }
            remaining_bytes -= cost;
            paths_.push_back(
                {scope,
                 chosen.walk->pid,
                 {chosen_frames.begin(), chosen_frames.end()},
                 sample.sequence,
                 chosen.walk->evidence,
                 chosen.definition ? chosen.definition->evidence : 0,
                 sample.time_ns,
                 joined ? user.walk->evidence : 0,
                 joined && user.definition ? user.definition->evidence : 0});
            id = static_cast<std::uint32_t>(paths_.size());
            bucket.push_back(id);
        } else {
            id = *existing;
        }
        links_.push_back(
            {sample.sequence, chosen.walk->evidence, id, other_fragment});
        fragments_ += other_fragment;
        keyed_ += chosen.definition || (joined && user.definition);
        joined_ += joined;
    }
    std::ranges::sort(links_, {}, &SampleStack::sample);
}

const SampleStack *StackIndex::for_sample(std::uint64_t sequence) const {
    const auto it =
        std::ranges::lower_bound(links_, sequence, {}, &SampleStack::sample);
    return it != links_.end() && it->sample == sequence ? &*it : nullptr;
}

const SampleStack *StackIndex::for_sample(std::uint64_t sequence,
                                          std::size_t &hint) const {
    hint = std::min(hint, links_.size());
    if (hint < links_.size() && links_[hint].sample == sequence) {
        return &links_[hint++];
    }
    if ((hint == 0 || links_[hint - 1].sample < sequence) &&
        (hint == links_.size() || sequence < links_[hint].sample)) {
        return nullptr;
    }
    const auto it =
        std::ranges::lower_bound(links_, sequence, {}, &SampleStack::sample);
    hint = static_cast<std::size_t>(it - links_.begin());
    return it != links_.end() && it->sample == sequence ? &links_[hint++]
                                                        : nullptr;
}

const StackPath *StackIndex::path(std::uint32_t id) const {
    return id > 0 && id <= paths_.size() ? &paths_[id - 1] : nullptr;
}

} // namespace etl2md
