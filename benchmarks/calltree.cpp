#include "../src/query/calltree.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <iostream>
#include <stdexcept>

namespace {

using namespace etl2md;
using Clock = std::chrono::steady_clock;
constexpr std::size_t runs = 21;
constexpr std::size_t max_depth = 32;

double measure(const StackIndex &stacks, std::span<const PathSamples> weights,
               const CallTree &reference) {
    const auto start = Clock::now();
    const auto result = build_calltree(stacks, weights, max_depth, {});
    const auto elapsed = Clock::now() - start;
    if (!result || result->rows != reference.rows ||
        result->depth_limited_samples != reference.depth_limited_samples) {
        throw std::runtime_error("call tree entries differ from the reference");
    }
    return std::chrono::duration<double, std::micro>(elapsed).count();
}

void run(const CaptureSnapshot &capture,
         std::optional<std::uint32_t> selected_tid) {
    const auto &stacks = capture.stacks();
    std::vector<PathSamples> individual;
    for (const auto index : capture.profile_event_indices()) {
        const auto &event = capture.events()[index];
        if (selected_tid && event.sample.thread_id != *selected_tid) {
            continue;
        }
        if (const auto *link = stacks.for_sample(event.sequence)) {
            individual.push_back({link->stack, event.sequence, 1});
        }
    }
    if (individual.empty()) {
        throw std::runtime_error(
            "benchmark requires a selection of linked CPU samples");
    }
    std::stable_sort(individual.begin(), individual.end(),
                     [](const PathSamples &a, const PathSamples &b) {
                         return a.stack < b.stack;
                     });
    std::vector<PathSamples> grouped;
    for (const auto &sample : individual) {
        if (grouped.empty() || grouped.back().stack != sample.stack) {
            grouped.push_back(sample);
        } else {
            ++grouped.back().count;
        }
    }
    const auto reference = build_calltree(stacks, individual, max_depth, {});
    if (!reference) {
        throw std::runtime_error(reference.error());
    }
    std::array<double, runs> replay_times{}, grouped_times{};
    for (std::size_t index = 0; index < runs; ++index) {
        if (index % 2) {
            grouped_times[index] = measure(stacks, grouped, *reference);
            replay_times[index] = measure(stacks, individual, *reference);
        } else {
            replay_times[index] = measure(stacks, individual, *reference);
            grouped_times[index] = measure(stacks, grouped, *reference);
        }
    }
    std::ranges::sort(replay_times);
    std::ranges::sort(grouped_times);
    std::cout
        << "linked_samples,distinct_paths,nodes,replay_p50_us,grouped_p50_us\n"
        << individual.size() << ',' << grouped.size() << ','
        << reference->rows.size() << ',' << replay_times[runs / 2] << ','
        << grouped_times[runs / 2] << '\n';
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) {
        std::cerr << "Usage: etl2md_calltree_bench FILE.etl [SAMPLED_TID]\n";
        return 2;
    }
    try {
        std::optional<std::uint32_t> tid;
        if (argc == 3) {
            const std::string_view value(argv[2]);
            std::uint32_t parsed{};
            const auto *first = value.data();
            const auto *end = first + value.size();
            const auto result = std::from_chars(first, end, parsed);
            if (result.ec != std::errc{} || result.ptr != end) {
                throw std::runtime_error("invalid sampled TID");
            }
            tid = parsed;
        }
        const auto capture = etl2md::open_etl(argv[1]);
        if (!capture) {
            throw std::runtime_error(capture.error());
        }
        run(*capture, tid);
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
