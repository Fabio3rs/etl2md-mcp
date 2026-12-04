#include "etl2md/index.hpp"
#include "etl2md/query.hpp"
#include "process_memory.hpp"

#include <array>
#include <charconv>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <utility>

namespace {

using Clock = std::chrono::steady_clock;
using Nanoseconds = std::chrono::nanoseconds;

template <typename T> T number(std::string_view value) {
    T result{};
    const auto *first = value.data();
    const auto *end = first + value.size();
    const auto parsed = std::from_chars(first, end, result);
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
        throw std::runtime_error("expected a decimal number");
    }
    return result;
}

} // namespace

int main(int argc, char **argv) {
    using namespace etl2md;
    if (argc != 6 && argc != 7) {
        std::cerr << "Usage: etl2md_query_layers_bench TRACE INDEX MARKDOWN "
                     "LIMIT SAMPLED_TID|all [cpu|cpu-process|cpu-buckets|file|scheduler|usb-threshold|usb-findings]\n";
        return 2;
    }
    try {
        const std::string_view scenario = argc == 7 ? argv[6] : "cpu";
        QuerySpec spec{.view = View::cpu_hotspots};
        spec.limit = number<std::size_t>(argv[4]);
        if (scenario == "cpu-process") {
            spec.group_by = {{GroupDimension::process, {}}};
            spec.sort_keys = {{GroupSortField::count, SortOrder::desc}};
            spec.metrics = {QueryMeasure::count};
        } else if (scenario == "cpu-buckets") {
            spec.group_by = {{GroupDimension::time_bucket, {}}, {GroupDimension::cpu, {}}};
            spec.bucket_ns = 10;
            spec.sort_keys = {{GroupSortField::count, SortOrder::desc}};
            spec.metrics = {QueryMeasure::count};
        } else if (scenario == "file") {
            spec.view = View::file_io;
            spec.group_by = {{GroupDimension::fd, {}}};
            spec.sort = QuerySort::p99_desc;
            spec.metrics = {QueryMeasure::count, QueryMeasure::p99,
                            QueryMeasure::known_durations, QueryMeasure::bytes};
        } else if (scenario == "scheduler") {
            spec.view = View::timeline;
            spec.metric = TimelineMetric::scheduled_ns;
            spec.bucket_ns = 10'000'000;
            spec.sort_keys = {{GroupSortField::sum, SortOrder::desc}};
            spec.metrics = {QueryMeasure::observed, QueryMeasure::sum, QueryMeasure::max};
        } else if (scenario == "usb-threshold") {
            spec.view = View::timeline;
            spec.metric = TimelineMetric::usb_transfer_ns;
            spec.bucket_ns = 100'000'000;
            spec.threshold = 100'000'000;
            spec.group_by = {{GroupDimension::pipe, {}}};
            spec.sort_keys = {{GroupSortField::at_or_above_threshold, SortOrder::desc}};
            spec.metrics = {QueryMeasure::observed, QueryMeasure::at_or_above_threshold,
                            QueryMeasure::p99, QueryMeasure::max};
        } else if (scenario == "usb-findings") {
            spec.view = View::findings;
            spec.rule = FindingRule::usb_latency;
            spec.threshold = 100'000'000;
        } else if (scenario != "cpu") {
            throw std::runtime_error("unknown benchmark scenario");
        }
        if (scenario == "cpu" && std::string_view(argv[5]) != "all") {
            spec.filter.sample_tid = number<std::uint32_t>(argv[5]);
        }

        const auto start = Clock::now();
        const auto capture = open_index(argv[2], argv[1]);
        const auto opened = Clock::now();
        if (!capture) {
            throw std::runtime_error(capture.error());
        }

        const auto open_peaks = process_memory_peaks();
        std::string reference;
        std::array<Nanoseconds, 30> query_times{}, render_times{};
        std::array<ProcessMemoryPeaks, 30> query_peaks{};
        for (std::size_t i = 0; i < query_times.size(); ++i) {
            const auto begin = Clock::now();
            const auto result = execute_query(*capture, spec);
            const auto selected = Clock::now();
            if (!result) {
                throw std::runtime_error(result.error());
            }
            auto page = render_markdown(*capture, spec, *result);
            const auto rendered = Clock::now();
            if (!page) {
                throw std::runtime_error(page.error());
            }
            if (i == 0) {
                reference = std::move(page->text);
            } else if (page->text != reference) {
                throw std::runtime_error(
                    "core queries produced different pages");
            }
            query_times[i] = selected - begin;
            render_times[i] = rendered - selected;
            if (i == 0 || i == 9 || i == 29) {
                query_peaks[i] = process_memory_peaks();
            }
        }
        {
            std::ofstream output(argv[3], std::ios::binary);
            output.exceptions(std::ios::failbit | std::ios::badbit);
            output << reference;
            output.close();
        }
        const auto print_peaks = [](const ProcessMemoryPeaks &peaks) {
            for (const auto value : {peaks.resident_bytes, peaks.commit_bytes}) {
                std::cout << ',';
                if (value) {
                    std::cout << *value;
                }
            }
        };
        std::cout << "open_ns,query_ns,render_ns,open_peak_resident_bytes,open_peak_commit_bytes,"
                     "peak_resident_bytes,peak_commit_bytes\n";
        for (std::size_t i = 0; i < query_times.size(); ++i) {
            std::cout << Nanoseconds(opened - start).count() << ','
                      << query_times[i].count() << ','
                      << render_times[i].count();
            print_peaks(open_peaks);
            print_peaks(query_peaks[i]);
            std::cout << '\n';
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
