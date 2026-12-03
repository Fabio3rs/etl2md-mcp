#include "etl2md/index.hpp"
#include "etl2md/query.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <iostream>

int main(int argc, char **argv) {
    using namespace etl2md;
    namespace fs = std::filesystem;
    using clock = std::chrono::steady_clock;
    using milliseconds = std::chrono::duration<double, std::milli>;

    if (argc != 3) {
        std::cerr << "usage: etl2md_index_bench TRACE.etl NEW_INDEX.etli\n";
        return 2;
    }
    const fs::path trace(argv[1]), index(argv[2]);
    const auto write_start = clock::now();
    const auto written = index_etl(trace, index);
    const milliseconds write_time = clock::now() - write_start;
    if (!written) {
        std::cerr << written.error() << '\n';
        return 1;
    }

    enum Mode { native, standalone, verified, count };
    constexpr std::array names{"native", "standalone", "verified"};
    constexpr int repetitions = 9;
    std::array<std::array<double, repetitions>, count> elapsed{};
    const auto open = [&](int mode) {
        if (mode == native) {
            return open_etl(trace);
        }
        return mode == standalone ? open_index(index)
                                  : open_index(index, trace);
    };
    const QuerySpec query{.view = View::overview};
    std::string expected;
    for (int pass = 0; pass < repetitions; ++pass) {
        for (int position = 0; position < count; ++position) {
            const auto mode = (pass + position) % count;
            const auto start = clock::now();
            const auto capture = open(mode);
            elapsed[mode][pass] = milliseconds(clock::now() - start).count();
            if (!capture) {
                std::cerr << capture.error() << '\n';
                return 1;
            }
            const auto page = query_markdown(*capture, query);
            if (!page) {
                std::cerr << page.error() << '\n';
                return 1;
            }
            if (expected.empty()) {
                expected = page->text;
            }
            if (page->text != expected) {
                std::cerr << "index changed the capture overview\n";
                return 1;
            }
        }
    }
    std::cout << "source_bytes,index_bytes,build_ms\n"
              << fs::file_size(trace) << ',' << fs::file_size(index) << ','
              << write_time.count() << "\nmode,open_p50_ms\n";
    for (int mode = 0; mode < count; ++mode) {
        std::ranges::sort(elapsed[mode]);
        std::cout << names[mode] << ',' << elapsed[mode][repetitions / 2]
                  << '\n';
    }
}
