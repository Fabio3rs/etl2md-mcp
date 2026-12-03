#include "etl2md/capture.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <iostream>
#include <stdexcept>

namespace {

using namespace etl2md;
using Clock = std::chrono::steady_clock;
constexpr std::size_t runs = 9;

struct Key {
    std::uint32_t tid{};
    EventTime time;
};

std::uint32_t linear(std::span<const Lifetime> threads, const Key &key) {
    const auto match = std::ranges::find_if(threads, [&](const Lifetime &item) {
        return item.os_id == key.tid && item.first <= key.time &&
               (!item.end || key.time < *item.end);
    });
    return match == threads.end()
               ? 0
               : static_cast<std::uint32_t>(match - threads.begin() + 1);
}

template <typename Lookup>
double measure(std::span<const Key> keys, Lookup lookup,
               std::uint64_t &checksum) {
    auto start = Clock::now();
    for (const auto &key : keys) {
        checksum += lookup(key);
    }
    return std::chrono::duration<double, std::nano>(Clock::now() - start)
               .count() /
           static_cast<double>(keys.size());
}

void run(const CaptureSnapshot &snapshot) {
    std::vector<Key> keys;
    for (const auto index : snapshot.profile_event_indices()) {
        const auto &event = snapshot.events()[index];
        if (event.time_ns != unknown_time) {
            keys.push_back(
                {event.sample.thread_id, {event.time_ns, event.sequence}});
        }
    }
    const auto &identities = snapshot.identities();
    const auto threads = identities.lifetimes(EntityKind::thread);
    if (keys.empty() || threads.empty()) {
        throw std::runtime_error(
            "benchmark requires CPU samples and thread lifetimes");
    }
    const auto scan = [&](const Key &key) { return linear(threads, key); };
    const auto lookup = [&](const Key &key) {
        return identities.at(EntityKind::thread, key.tid, key.time);
    };
    std::size_t resolved = 0;
    for (const auto &key : keys) {
        const auto id = lookup(key);
        if (id != scan(key)) {
            throw std::runtime_error("indexed and linear lifetimes disagree");
        }
        resolved += id != 0;
    }
    std::array<double, runs> linear_ns{}, indexed_ns{};
    std::uint64_t linear_sum = 0, indexed_sum = 0;
    for (std::size_t index = 0; index < runs; ++index) {
        if (index % 2) {
            indexed_ns[index] = measure(keys, lookup, indexed_sum);
            linear_ns[index] = measure(keys, scan, linear_sum);
        } else {
            linear_ns[index] = measure(keys, scan, linear_sum);
            indexed_ns[index] = measure(keys, lookup, indexed_sum);
        }
    }
    if (linear_sum != indexed_sum) {
        throw std::runtime_error("benchmark checksums disagree");
    }
    std::ranges::sort(linear_ns);
    std::ranges::sort(indexed_ns);
    std::cout
        << "threads,lookups,resolved,linear_p50_ns,indexed_p50_ns,checksum\n"
        << threads.size() << ',' << keys.size() << ',' << resolved << ','
        << linear_ns[runs / 2] << ',' << indexed_ns[runs / 2] << ','
        << indexed_sum << '\n';
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 2) {
        std::cerr << "Usage: etl2md_lifetime_lookup_bench FILE.etl\n";
        return 2;
    }
    try {
        const auto snapshot = etl2md::open_etl(argv[1]);
        if (!snapshot) {
            throw std::runtime_error(snapshot.error());
        }
        run(*snapshot);
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
