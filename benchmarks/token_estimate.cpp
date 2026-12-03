#include "../src/format/token_estimate.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>

int main(int argc, char **argv) {
    if (argc < 2) {
        std::cerr
            << "usage: etl2md_token_estimate_bench PAGE.md [PAGE.md ...]\n";
        return 2;
    }
    try {
        using Clock = std::chrono::steady_clock;
        constexpr std::size_t repetitions = 1000;
        // Keep each estimator call inside the measured loop under optimization.
        auto *volatile estimate = &etl2md::estimate_token_units;
        std::cout << "bytes,estimated_tokens,p50_ns,mib_per_second\n";
        for (int index = 1; index < argc; ++index) {
            std::ifstream file(argv[index], std::ios::binary);
            std::string text{std::istreambuf_iterator<char>(file), {}};
            if (!file || text.empty()) {
                throw std::runtime_error("expected a readable nonempty page");
            }
            std::array<double, 7> samples{};
            std::size_t total = 0;
            for (auto &sample : samples) {
                const auto start = Clock::now();
                for (std::size_t run = 0; run < repetitions; ++run) {
                    total += estimate(text);
                }
                sample = std::chrono::duration<double, std::nano>(Clock::now() -
                                                                  start)
                             .count() /
                         repetitions;
            }
            std::ranges::sort(samples);
            const auto median = samples[samples.size() / 2];
            const auto units = total / (samples.size() * repetitions);
            constexpr double mib_in_bytes = 1024.0 * 1024.0;
            std::cout << text.size() << ','
                      << (units + etl2md::token_units - 1) / etl2md::token_units
                      << ',' << median << ','
                      << static_cast<double>(text.size()) * 1e9 /
                             (median * mib_in_bytes)
                      << '\n';
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
