#include "etl2md/index.hpp"
#include "etl2md/query.hpp"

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
    if (argc != 6) {
        std::cerr << "Usage: etl2md_query_layers_bench TRACE INDEX MARKDOWN "
                     "LIMIT SAMPLED_TID|all\n";
        return 2;
    }
    try {
        QuerySpec spec{.view = View::cpu_hotspots};
        spec.limit = number<std::size_t>(argv[4]);
        if (std::string_view(argv[5]) != "all") {
            spec.filter.sample_tid = number<std::uint32_t>(argv[5]);
        }

        const auto start = Clock::now();
        const auto capture = open_index(argv[2], argv[1]);
        const auto opened = Clock::now();
        if (!capture) {
            throw std::runtime_error(capture.error());
        }

        std::string reference;
        std::array<Nanoseconds, 30> query_times{}, render_times{};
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
        }
        {
            std::ofstream output(argv[3], std::ios::binary);
            output.exceptions(std::ios::failbit | std::ios::badbit);
            output << reference;
            output.close();
        }
        std::cout << "open_ns,query_ns,render_ns\n";
        for (std::size_t i = 0; i < query_times.size(); ++i) {
            std::cout << Nanoseconds(opened - start).count() << ','
                      << query_times[i].count() << ','
                      << render_times[i].count() << '\n';
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
