#include "decoder.hpp"

#include <bit>

namespace etl2md::perf {

using perf_wire::require;

void Decoder::store_stat(Event &event, const StatReading &reading, bool partial,
                const StatReading *previous,
                std::uint64_t interval) {
    const auto start = input_.properties.values.size();
    bool complete = true;
    const auto save = [&](std::string_view name, std::uint64_t value) {
        complete &= retain_property(event, name, value);
    };
    save("perf.stat.id", reading.id);
    complete &= retain_property(
        event, "perf.stat.cpu",
        std::int64_t{std::bit_cast<std::int32_t>(reading.cpu)});
    save("perf.stat.thread_index", reading.thread);
    save("perf.stat.value", reading.value);
    save("perf.stat.time_enabled_ns", reading.enabled);
    save("perf.stat.time_running_ns", reading.running);
    if (previous && reading.value >= previous->value &&
        reading.enabled >= previous->enabled &&
        reading.running >= previous->running) {
        const auto enabled = reading.enabled - previous->enabled;
        const auto running = reading.running - previous->running;
        const auto value = reading.value - previous->value;
        if (running <= enabled && (running != 0 || value == 0)) {
            constexpr auto derived_fields = 5;
            if (property_room() >=
                    derived_fields * 2 * sizeof(Property) &&
                input_.properties.values.size() <=
                    UINT32_MAX - derived_fields) {
                save("perf.stat.delta", value);
                save("perf.stat.delta_enabled_ns", enabled);
                save("perf.stat.delta_running_ns", running);
                save("perf.stat.interval_ns", interval);
                save("perf.stat.previous_event", previous->event_index + 1);
            } else {
                complete = false;
                event.payload_state = PayloadState::budget_exceeded;
            }
        }
    }
    finish_properties(event, start, partial || !complete);
}

void Decoder::flush_stat_round(std::optional<std::uint64_t> elapsed,
                      std::stop_token stop) {
    const bool ordered =
        elapsed && (!stat_last_elapsed_ || *elapsed > *stat_last_elapsed_);
    StatRound current;
    if (ordered && !stat_incomplete_) {
        std::size_t seen = 0;
        for (const auto &reading : stat_pending_) {
            if (seen++ % 4096 == 0 && stop.stop_requested()) {
                throw std::runtime_error(
                    "CANCELLED: perf stat ingestion cancelled");
            }
            if (auto [it, added] =
                    current.try_emplace(reading.key(), reading);
                !added) {
                it->second.reset();
            }
        }
    }
    const auto interval =
        ordered && stat_last_elapsed_ ? *elapsed - *stat_last_elapsed_ : 0;
    auto events = input_.events.view();
    std::size_t seen = 0;
    for (const auto &reading : stat_pending_) {
        if (seen++ % 4096 == 0 && stop.stop_requested()) {
            throw std::runtime_error(
                "CANCELLED: perf stat ingestion cancelled");
        }
        auto &event = events[reading.event_index];
        const StatReading *earlier = nullptr;
        if (interval != 0 && event.source_event != 0 && !current.empty()) {
            const auto key = reading.key();
            const auto previous = stat_previous_.find(key);
            if (previous != stat_previous_.end() && current.at(key)) {
                const auto &candidate = previous->second;
                if (candidate) {
                    earlier = &*candidate;
                }
            }
        }
        store_stat(event, reading, false, earlier, interval);
    }
    stat_pending_.clear();
    stat_previous_ = std::move(current);
    if (ordered) {
        stat_last_elapsed_ = elapsed;
    }
    stat_incomplete_ = false;
}

void Decoder::decode_stat_record(Event &event, std::span<const char> payload,
                        std::stop_token stop) {
    Bytes fields(payload, big_);
    auto start = input_.properties.values.size();
    bool complete = true;
    const auto save = [&](std::string_view name, std::uint64_t value) {
        complete &= retain_property(event, name, value);
    };
    switch (event.event_id) {
    case Record::thread_map: {
        flush_stat_round(std::nullopt, stop);
        start = input_.properties.values.size();
        const auto count = fields.get<std::uint64_t>();
        require(count <= fields.remaining() / 24 &&
                    count * 24 == fields.remaining(),
                "PERF_INVALID: invalid thread map size");
        stat_threads_.clear();
        stat_threads_.reserve(static_cast<std::size_t>(count));
        for (std::uint64_t i = 0; i < count; ++i) {
            const auto tid = fields.get<std::uint64_t>();
            stat_threads_.push_back(tid < unknown_os_id && tid != 0
                                        ? static_cast<std::uint32_t>(tid)
                                        : unknown_os_id);
            fields.skip(16); // comm.
        }
        save("perf.stat.thread_map_size", count);
        break;
    }
    case Record::stat_config: {
        flush_stat_round(std::nullopt, stop);
        start = input_.properties.values.size();
        const auto count = fields.get<std::uint64_t>();
        require(count <= fields.remaining() / 16 &&
                    count * 16 == fields.remaining(),
                "PERF_INVALID: invalid stat config size");
        constexpr std::array names{
            "perf.stat.aggr_mode", "perf.stat.interval_ms",
            "perf.stat.scale", "perf.stat.aggr_level"};
        std::array<std::optional<std::uint64_t>, names.size()> values{};
        std::array<bool, names.size()> seen{};
        for (std::uint64_t i = 0; i < count; ++i) {
            const auto tag = fields.get<std::uint64_t>();
            const auto value = fields.get<std::uint64_t>();
            if (tag >= values.size()) {
                complete = false;
            } else if (seen[tag]) {
                values[tag].reset();
                complete = false;
            } else {
                seen[tag] = true;
                values[tag] = value;
            }
        }
        for (std::size_t i = 0; i < names.size(); ++i) {
            if (const auto value = values[i]) {
                save(names[i], *value);
            }
        }
        break;
    }
    case Record::stat: {
        const auto id = fields.get<std::uint64_t>();
        if (const auto found = ids_.find(id); found != ids_.end()) {
            event.source_event = found->second;
        }
        const auto cpu = fields.get<std::uint32_t>();
        const auto thread = fields.get<std::uint32_t>();
        event.cpu = cpu < missing_cpu ? static_cast<std::uint16_t>(cpu)
                                      : missing_cpu;
        if (thread < stat_threads_.size()) {
            event.header_tid = stat_threads_[thread];
        }
        const StatReading reading{id,
                                  fields.get<std::uint64_t>(),
                                  fields.get<std::uint64_t>(),
                                  fields.get<std::uint64_t>(),
                                  cpu,
                                  thread,
                                  input_.events.size()};
        const bool partial = fields.remaining() != 0;
        if (partial || stat_pending_.size() >=
                           budget_ / 16 / (6 * sizeof(StatReading))) {
            stat_incomplete_ = true;
            store_stat(event, reading, partial);
        } else {
            stat_pending_.push_back(reading);
        }
        return;
    }
    case Record::stat_round: {
        const auto type = fields.get<std::uint64_t>();
        const auto elapsed = fields.get<std::uint64_t>();
        stat_rounds_ = true;
        if (type <= 1 && elapsed != unknown_time &&
            fields.remaining() == 0) {
            event.time_ns = elapsed;
        } else {
            complete = false;
        }
        flush_stat_round(complete ? std::optional{elapsed} : std::nullopt,
                         stop);
        if (type == 1) {
            stat_previous_.clear();
        }
        start = input_.properties.values.size();
        save("perf.stat.round_type", type);
        save("perf.stat.elapsed_ns", elapsed);
        break;
    }
    }
    finish_properties(event, start, !complete || fields.remaining() != 0);
}

void Decoder::assign_stat_times(const std::stop_token &stop) {
    // Stat rounds use elapsed time, independent of the kernel event clock.
    const bool elapsed_clock = first_ == unknown_time;
    auto events = input_.events.view();
    std::size_t first_record = 0;
    for (std::size_t i = 0; i < events.size(); ++i) {
        if (i % 4096 == 0 && stop.stop_requested()) {
            throw std::runtime_error(
                "CANCELLED: perf stat normalization cancelled");
        }
        auto &round = events[i];
        if (round.event_id != Record::stat_round) {
            continue;
        }
        if (!elapsed_clock || round.time_ns == unknown_time ||
            round.time_ns < last_) {
            round.time_ns = unknown_time;
        } else {
            first_ = 0;
            last_ = round.time_ns;
            for (; first_record < i; ++first_record) {
                if (first_record % 4096 == 0 && stop.stop_requested()) {
                    throw std::runtime_error(
                        "CANCELLED: perf stat normalization cancelled");
                }
                auto &counter = events[first_record];
                if (counter.event_id == Record::stat) {
                    counter.time_ns = round.time_ns;
                }
            }
        }
        first_record = i + 1;
    }
}

} // namespace etl2md::perf
