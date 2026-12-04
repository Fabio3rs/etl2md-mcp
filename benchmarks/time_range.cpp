#include "../src/query/ready_statistics.hpp"
#include "etl2md/compare.hpp"
#include "etl2md/query.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <iostream>
#include <stdexcept>

namespace {

using namespace etl2md;
using Clock = std::chrono::steady_clock;
constexpr std::size_t event_count = 1'000'000;
constexpr std::size_t samples = 31;
constexpr std::size_t queries_per_sample = 10;

std::size_t count(std::span<const Event> events, const EventFilter &filter) {
    return static_cast<std::size_t>(std::ranges::count_if(
        events, [&](const Event &event) { return matches(event, filter); }));
}

void measure(std::span<const Event> events, std::size_t width) {
    std::array<double, samples> indexed_times{}, scan_times{};
    std::size_t indexed_checksum = 0, scan_checksum = 0;
    const auto run = [&](bool indexed, std::size_t sample,
                         std::size_t &checksum) {
        const auto start = Clock::now();
        for (std::size_t query = 0; query < queries_per_sample; ++query) {
            const auto origin = ((sample * queries_per_sample + query) * 1543) %
                                (event_count - width + 1);
            EventFilter filter{};
            filter.from_ns = origin * 100;
            filter.to_ns = (origin + width) * 100;
            filter.header_tid = 11;
            checksum +=
                count(indexed ? select_time(events, filter) : events, filter);
        }
        return std::chrono::duration<double, std::micro>(Clock::now() - start)
                   .count() /
               queries_per_sample;
    };

    for (std::size_t sample = 0; sample < samples; ++sample) {
        if (sample % 2 != 0) {
            indexed_times[sample] = run(true, sample, indexed_checksum);
            scan_times[sample] = run(false, sample, scan_checksum);
        } else {
            scan_times[sample] = run(false, sample, scan_checksum);
            indexed_times[sample] = run(true, sample, indexed_checksum);
        }
    }
    if (scan_checksum != indexed_checksum) {
        throw std::runtime_error("time index changed query matches");
    }
    std::ranges::sort(indexed_times);
    std::ranges::sort(scan_times);
    constexpr std::size_t median = samples / 2;
    constexpr std::size_t p95 = (95 * samples + 99) / 100 - 1;
    std::cout << width << ',' << scan_times[median] << ',' << scan_times[p95]
              << ',' << indexed_times[median] << ',' << indexed_times[p95]
              << ',' << indexed_checksum << '\n';
}

void measure_disk(const CaptureSnapshot &capture) {
    const auto operations = capture.disk().operations();
    if (operations.empty() || capture.disk().limited() ||
        capture.disk().omitted() != 0 || capture.disk().undecoded() != 0) {
        return;
    }
    constexpr auto width_ns = 10'000'000;
    std::array<double, samples> bounded_header_times{}, disk_index_times{};
    const auto disk_time = [](const DiskOperation &row) {
        return row.completed.ns;
    };
    const auto headers = [&](std::uint64_t from, std::uint64_t to) {
        const EventFilter filter{.from_ns = from, .to_ns = to};
        return std::ranges::count_if(
            select_time(capture.events(), filter), [](const Event &event) {
                return DiskIndex::is_candidate(event) &&
                       (event.opcode == 10 || event.opcode == 11 ||
                        event.opcode == 14);
            });
    };
    const auto indexed = [&](std::uint64_t from, std::uint64_t to) {
        return std::ranges::lower_bound(operations, to, {}, disk_time) -
               std::ranges::lower_bound(operations, from, {}, disk_time);
    };
    std::size_t selected = 0;
    for (std::size_t sample = 0; sample < samples; ++sample) {
        const auto batch = [&](const auto &count_window, double &elapsed) {
            std::array<std::size_t, queries_per_sample> counts{};
            const auto start = Clock::now();
            for (std::size_t i = 0; i < counts.size(); ++i) {
                const auto anchor =
                    ((sample * counts.size() + i) * 1543) % operations.size();
                const auto from = disk_time(operations[anchor]);
                counts[i] = count_window(from, from + width_ns);
            }
            elapsed =
                std::chrono::duration<double, std::micro>(Clock::now() - start)
                    .count() /
                counts.size();
            return counts;
        };
        std::array<std::size_t, queries_per_sample> expected{}, actual{};
        if (sample % 2 == 0) {
            expected = batch(headers, bounded_header_times[sample]);
            actual = batch(indexed, disk_index_times[sample]);
        } else {
            actual = batch(indexed, disk_index_times[sample]);
            expected = batch(headers, bounded_header_times[sample]);
        }
        if (actual != expected) {
            throw std::runtime_error(
                "disk index changed completion window counts");
        }
        for (const auto count : actual) {
            selected += count;
        }
    }
    std::ranges::sort(bounded_header_times);
    std::ranges::sort(disk_index_times);
    constexpr std::size_t p95 = (95 * samples + 99) / 100 - 1;
    std::cout << "disk_completions,window_ns,header_p50_us,header_p95_us,"
                 "disk_index_p50_us,disk_index_p95_us,matched_checksum\n"
              << operations.size() << ',' << width_ns << ','
              << bounded_header_times[samples / 2] << ','
              << bounded_header_times[p95] << ','
              << disk_index_times[samples / 2] << ',' << disk_index_times[p95]
              << ',' << selected << '\n';
}

void measure_file_summaries(const std::filesystem::path &path) {
    const auto capture = open_etl(path, default_store_bytes, {},
                                  SchemaCache::reuse, EventBacking::disk);
    if (!capture || capture->files().operations().empty()) {
        throw std::runtime_error(capture ? "no file requests"
                                         : capture.error());
    }
    const auto &index = capture->files();
    const auto rows = index.operations();
    const auto scan = [&](std::size_t first, std::size_t last) {
        FileSummary summary;
        for (const auto &row : rows.subspan(first, last - first)) {
            summary.count(row);
        }
        return summary;
    };
    std::cout << "rows,scan_p50_us,index_p50_us\n";
    for (const auto width :
         {std::min(rows.size(), std::size_t{64}),
          std::min(rows.size(), std::size_t{4096}), rows.size()}) {
        std::array<double, samples> scan_us{}, index_us{};
        for (std::size_t pass = 0; pass < samples; ++pass) {
            const auto first = pass * 1543 % (rows.size() - width + 1);
            const auto measure = [&](const auto &run, double &elapsed) {
                const auto start = Clock::now();
                const auto result = run(first, first + width);
                elapsed = std::chrono::duration<double, std::micro>(
                              Clock::now() - start)
                              .count();
                return result;
            };
            const auto indexed = [&](auto begin, auto end) {
                return index.summarize(begin, end);
            };
            const auto scan_result =
                pass % 2 == 0 ? measure(scan, scan_us[pass]) : FileSummary{};
            const auto result = measure(indexed, index_us[pass]);
            const auto expected =
                pass % 2 == 0 ? scan_result : measure(scan, scan_us[pass]);
            if (result != expected) {
                throw std::runtime_error(
                    "file summary index changed selection totals");
            }
        }
        std::ranges::sort(scan_us);
        std::ranges::sort(index_us);
        std::cout << width << ',' << scan_us[samples / 2] << ','
                  << index_us[samples / 2] << '\n';
    }
}

void measure_timeline(const std::filesystem::path &path) {
    const auto capture = open_etl(path, default_store_bytes, {},
                                  SchemaCache::reuse, EventBacking::disk);
    if (!capture) {
        throw std::runtime_error(capture.error());
    }
    const QuerySpec spec{.view = View::timeline, .limit = 500};
    const auto indexed = [&] {
        auto result = execute_query(*capture, spec);
        if (!result || result->items.empty()) {
            throw std::runtime_error(result ? "empty timeline"
                                            : result.error());
        }
        return result;
    };
    const auto layout = indexed();
    const auto width = layout->timeline->width;
    const auto window =
        select_time(capture->events(), {.from_ns = layout->timeline->from,
                                        .to_ns = layout->timeline->to});
    std::vector<std::uint64_t> counts(layout->items.size());
    std::array<double, samples> scan_us{}, indexed_us{};
    for (std::size_t pass = 0; pass < samples; ++pass) {
        const auto measure = [](const auto &work, double &elapsed) {
            const auto start = Clock::now();
            work();
            elapsed =
                std::chrono::duration<double, std::micro>(Clock::now() - start)
                    .count();
        };
        const auto scan = [&] {
            std::ranges::fill(counts, 0);
            for (const auto &event : window) {
                ++counts[event.time_ns / width];
            }
        };
        Result<QueryResult> result;
        const auto query = [&] { result = indexed(); };
        if (pass % 2 == 0) {
            measure(scan, scan_us[pass]);
            measure(query, indexed_us[pass]);
        } else {
            measure(query, indexed_us[pass]);
            measure(scan, scan_us[pass]);
        }
        for (std::size_t i = 0; i < counts.size(); ++i) {
            if (counts[i] != std::get<TimelineRow>(result->items[i]).sum) {
                throw std::runtime_error(
                    "indexed timeline changed bucket counts");
            }
        }
    }
    std::ranges::sort(scan_us);
    std::ranges::sort(indexed_us);
    std::cout << "events,buckets,linear_p50_us,indexed_query_p50_us\n"
              << window.size() << ',' << counts.size() << ','
              << scan_us[samples / 2] << ',' << indexed_us[samples / 2] << '\n';
}

void measure_compare(const std::filesystem::path &path) {
    const auto first = open_etl(path, default_store_bytes, {},
                                SchemaCache::reuse, EventBacking::disk);
    const auto second = open_etl(path, default_store_bytes, {},
                                 SchemaCache::reuse, EventBacking::disk);
    if (!first || !second) {
        throw std::runtime_error(first ? second.error() : first.error());
    }
    CompareSpec spec{.view = View::cpu_hotspots, .limit = 25};
    std::array<double, samples> independent_us{}, repeated_us{};
    for (std::size_t i = 0; i < samples; ++i) {
        const auto measure = [&](const CaptureSnapshot &candidate,
                                 double &elapsed) {
            const auto start = Clock::now();
            auto page = compare_markdown(*first, candidate, spec);
            elapsed =
                std::chrono::duration<double, std::micro>(Clock::now() - start)
                    .count();
            if (!page || page->returned == 0) {
                throw std::runtime_error(page ? "no mapped CPU groups"
                                              : page.error());
            }
            return page;
        };
        const auto first_result = i % 2 == 0
                                      ? measure(*second, independent_us[i])
                                      : measure(*first, repeated_us[i]);
        const auto last_result = i % 2 == 0
                                     ? measure(*first, repeated_us[i])
                                     : measure(*second, independent_us[i]);
        if (first_result->text != last_result->text) {
            throw std::runtime_error(
                "comparison reuse changed the Markdown page");
        }
    }
    std::ranges::sort(independent_us);
    std::ranges::sort(repeated_us);
    std::cout << "samples,independent_snapshots_p50_us,same_snapshot_p50_us\n"
              << first->profile_samples() << ',' << independent_us[samples / 2]
              << ',' << repeated_us[samples / 2] << '\n';
}

void measure_ready_ranks(const std::filesystem::path &path) {
    const auto capture = open_etl(path);
    if (!capture || capture->scheduler().ready_intervals().empty()) {
        throw std::runtime_error(capture ? "no ready intervals"
                                         : capture.error());
    }
    std::vector<ReadyObservation> observations;
    for (const auto &row : capture->scheduler().ready_intervals()) {
        observations.push_back(
            {row.latency.last.ns - row.latency.first.ns, observations.size()});
    }
    std::vector<ReadyObservation> scratch(observations.size());
    std::array<double, samples> sort_us{}, select_us{};
    const auto full_sort = [](std::span<ReadyObservation> entries) {
        std::ranges::sort(entries);
        const auto count = entries.size();
        return ReadyRanks{entries[duration_rank(count, 500)].ns,
                          entries[duration_rank(count, 950)].ns,
                          entries[duration_rank(count, 990)], entries.back().ns};
    };
    for (std::size_t pass = 0; pass < samples; ++pass) {
        const auto measure = [&](auto algorithm, double &elapsed) {
            std::ranges::copy(observations, scratch.begin());
            const auto start = Clock::now();
            const auto stats = algorithm(scratch);
            elapsed =
                std::chrono::duration<double, std::micro>(Clock::now() - start)
                    .count();
            return stats;
        };
        const auto sorted_first = pass % 2 == 0;
        const auto early = sorted_first ? measure(full_sort, sort_us[pass])
                                        : measure(ready_ranks, select_us[pass]);
        const auto late = sorted_first ? measure(ready_ranks, select_us[pass])
                                       : measure(full_sort, sort_us[pass]);
        if (early.p50 != late.p50 || early.p95 != late.p95 ||
            early.p99 != late.p99 || early.max != late.max) {
            throw std::runtime_error(
                "rank selection changed the ready statistics or P99 evidence");
        }
    }
    std::ranges::sort(sort_us);
    std::ranges::sort(select_us);
    std::cout << "ready_intervals,sort_p50_us,select_p50_us\n"
              << observations.size() << ',' << sort_us[samples / 2] << ','
              << select_us[samples / 2] << '\n';
}

void measure_etl(const std::filesystem::path &path) {
    constexpr std::size_t ingestion_runs = 7;
    std::array<double, ingestion_runs> ingestion{};
    Result<CaptureSnapshot> capture = std::unexpected("no capture loaded");
    for (auto &elapsed : ingestion) {
        const auto start = Clock::now();
        auto read = open_etl(path);
        elapsed =
            std::chrono::duration<double, std::milli>(Clock::now() - start)
                .count();
        if (!read) {
            throw std::runtime_error(read.error());
        }
        capture = std::move(read);
    }
    std::ranges::sort(ingestion);
    std::cout << "etl_bytes,events,open_p50_ms,open_min_ms,open_max_ms\n"
              << std::filesystem::file_size(path) << ','
              << capture->events().size() << ','
              << ingestion[ingestion_runs / 2] << ',' << ingestion.front()
              << ',' << ingestion.back() << '\n';

    measure_disk(*capture);
    if (capture->profile_samples() == 0) {
        return;
    }
    auto query = QuerySpec{};
    query.view = View::cpu_hotspots;
    std::array<double, samples> query_time{}, render_time{};
    std::size_t bytes = 0;
    for (std::size_t run = 0; run < samples; ++run) {
        const auto start = Clock::now();
        const auto selected = execute_query(*capture, query);
        const auto rendering = Clock::now();
        if (!selected) {
            throw std::runtime_error(selected.error());
        }
        const auto markdown = render_markdown(*capture, query, *selected);
        const auto end = Clock::now();
        if (!markdown) {
            throw std::runtime_error(markdown.error());
        }
        query_time[run] =
            std::chrono::duration<double, std::micro>(rendering - start)
                .count();
        render_time[run] =
            std::chrono::duration<double, std::micro>(end - rendering).count();
        bytes = markdown->text.size();
    }
    std::ranges::sort(query_time);
    std::ranges::sort(render_time);
    constexpr std::size_t p95 = (95 * samples + 99) / 100 - 1;
    std::cout << "cpu_samples,query_p50_us,query_p95_us,render_p50_us,render_"
                 "p95_us,markdown_bytes\n"
              << capture->profile_samples() << ',' << query_time[samples / 2]
              << ',' << query_time[p95] << ',' << render_time[samples / 2]
              << ',' << render_time[p95] << ',' << bytes << '\n';
}

} // namespace

int main(int argc, char **argv) {
    if (argc == 3 && std::string_view(argv[1]) == "--compare") {
        try {
            measure_compare(argv[2]);
            return 0;
        } catch (const std::exception &error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    if (argc == 3 && std::string_view(argv[1]) == "--ready-ranks") {
        try {
            measure_ready_ranks(argv[2]);
            return 0;
        } catch (const std::exception &error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    if (argc == 3 && std::string_view(argv[1]) == "--timeline") {
        try {
            measure_timeline(argv[2]);
            return 0;
        } catch (const std::exception &error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    if (argc == 3 && std::string_view(argv[1]) == "--file-summaries") {
        try {
            measure_file_summaries(argv[2]);
            return 0;
        } catch (const std::exception &error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    if (argc == 2) {
        try {
            measure_etl(argv[1]);
            return 0;
        } catch (const std::exception &error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    if (argc != 1) {
        std::cerr << "Usage: etl2md_time_range_bench "
                     "[--file-summaries|--timeline|--ready-ranks|--compare] "
                     "[FILE.etl]\n";
        return 2;
    }
    std::vector<Event> events;
    events.reserve(event_count);
    for (std::size_t index = 0; index < event_count; ++index) {
        events.push_back(
            {.sequence = index + 1,
             .time_ns = index * 100,
             .header_tid = static_cast<std::uint32_t>(index % 16)});
    }
    const CaptureSnapshot capture({}, std::move(events));
    std::cout << "width,scan_p50_us,scan_p95_us,index_p50_us,index_p95_us,"
                 "matched_checksum\n";
    for (const auto width : {1000U, 100000U, 1000000U}) {
        measure(capture.events(), width);
    }
}
