#include "etl2md/capture.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <iostream>
#include <stdexcept>

namespace {

constexpr std::size_t runs = 5;
using Clock = std::chrono::steady_clock;

struct Record {
    std::string revision;
    std::size_t events{};
    std::size_t with_fields{};
    std::size_t budget_limited{};
    std::array<double, runs> times{};
};

void measure(const std::filesystem::path &path, etl2md::SchemaCache mode,
             Record &record, std::size_t run, std::size_t budget) {
    const auto start = Clock::now();
    const auto capture = etl2md::open_etl(path, budget, {}, mode);
    const auto elapsed = Clock::now() - start;
    if (!capture) {
        throw std::runtime_error(capture.error());
    }
    if (run == 0) {
        record.revision = capture->revision();
        record.events = capture->events().size();
        const auto &payload = capture->payload_counts();
        record.with_fields =
            payload[static_cast<std::size_t>(etl2md::PayloadState::decoded)] +
            payload[static_cast<std::size_t>(etl2md::PayloadState::partial)];
        record.budget_limited = payload[static_cast<std::size_t>(
            etl2md::PayloadState::budget_exceeded)];
    } else if (record.revision != capture->revision()) {
        throw std::runtime_error("capture changed between runs");
    }
    record.times[run] =
        std::chrono::duration<double, std::milli>(elapsed).count();
}

void print(std::string_view policy, Record &record) {
    std::ranges::sort(record.times);
    std::cout << policy << ',' << record.events << ',' << record.with_fields
              << ',' << record.budget_limited << ',' << record.times[runs / 2]
              << ',' << record.times.front() << ',' << record.times.back()
              << '\n';
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) {
        std::cerr << "Usage: etl2md_schema_cache_bench FILE.etl [BUDGET_MIB]\n";
        return 2;
    }
    std::size_t mib = 2048;
    if (argc == 3) {
        const std::string_view raw(argv[2]);
        const auto *first = raw.data();
        const auto *end = first + raw.size();
        const auto parsed = std::from_chars(first, end, mib);
        if (parsed.ec != std::errc{} || parsed.ptr != end || mib < 16 ||
            mib > 2048) {
            std::cerr << "Expected a budget from 16 to 2048 MiB\n";
            return 2;
        }
    }
    const auto bytes = mib * 1024U * 1024U;
    try {
        Record cached, uncached;
        for (std::size_t run = 0; run < runs; ++run) {
            if (run % 2 == 0) {
                measure(argv[1], etl2md::SchemaCache::bypass, uncached, run,
                        bytes);
                measure(argv[1], etl2md::SchemaCache::reuse, cached, run,
                        bytes);
            } else {
                measure(argv[1], etl2md::SchemaCache::reuse, cached, run,
                        bytes);
                measure(argv[1], etl2md::SchemaCache::bypass, uncached, run,
                        bytes);
            }
        }
        std::cout << "schema_policy,events,events_with_fields,budget_limited_"
                     "events,p50_ms,min_ms,max_ms\n";
        print("reuse", cached);
        print("bypass", uncached);
        if (cached.revision != uncached.revision) {
            throw std::runtime_error(
                "schema caching changed the retained representation");
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
