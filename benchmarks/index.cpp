#include "../src/core/open_capture.hpp"
#include "etl2md/index.hpp"
#include "etl2md/query.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
using Milliseconds = std::chrono::duration<double, std::milli>;

double elapsed_since(Clock::time_point start) {
    return Milliseconds(Clock::now() - start).count();
}

struct Measurements {
    double read_decode{}, snapshot{};
};

etl2md::Result<etl2md::CaptureSnapshot> timed_native(const std::filesystem::path &trace,
                                                    Measurements &measured) {
    const auto start = Clock::now();
    auto input = etl2md::read_raw_capture(trace, etl2md::EventBacking::memory, {});
    const auto decoded = Clock::now();
    if (!input) {
        return std::unexpected(std::move(input.error()));
    }
    etl2md::CaptureSnapshot capture(std::move(*input));
    measured.snapshot = elapsed_since(decoded);
    measured.read_decode = Milliseconds(decoded - start).count();
    return capture;
}

double scan_source(const std::filesystem::path &trace, std::uintmax_t size) {
    std::array<char, 64 * 1024> buffer{};
    const auto start = Clock::now();
    std::ifstream source(trace, std::ios::binary);
    std::uintmax_t total{};
    do {
        source.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        total += static_cast<std::uintmax_t>(source.gcount());
    } while (source);
    if (!source.eof() || source.bad() || total != size) {
        throw std::runtime_error("source scan failed or capture size changed");
    }
    return elapsed_since(start);
}

void print_distribution(std::string_view phase, std::vector<double> values) {
    std::ranges::sort(values);
    const auto rank = [&](std::size_t percentile) {
        return values[(percentile * values.size() + 99) / 100 - 1];
    };
    std::cout << phase << ',' << rank(50) << ',' << rank(95) << ',' << rank(99) << '\n';
}

} // namespace

int main(int argc, char **argv) try {
    using namespace etl2md;
    namespace fs = std::filesystem;

    const bool phases = argc == 4 && std::string_view(argv[3]) == "--phases";
    if (argc != 3 && !phases) {
        std::cerr << "usage: etl2md_index_bench RAW_CAPTURE NEW_INDEX.etli [--phases]\n";
        return 2;
    }
    const fs::path trace(argv[1]), index(argv[2]);
    const auto source_bytes = fs::file_size(trace);
    const QuerySpec query{.view = View::overview};
    std::string expected;
    std::size_t records{};
    const auto verify = [&](const CaptureSnapshot &capture) {
        const auto page = query_markdown(capture, query);
        if (!page) {
            throw std::runtime_error(page.error());
        }
        if (expected.empty()) {
            expected = page->text;
            records = capture.events().size();
        } else if (page->text != expected) {
            throw std::runtime_error("index changed the capture overview");
        }
    };
    Measurements first;
    if (phases) {
        const auto capture = timed_native(trace, first);
        if (!capture) {
            throw std::runtime_error(capture.error());
        }
        verify(*capture);
    }

    const auto write_start = Clock::now();
    const auto written = index_capture(trace, index);
    const auto write_time = elapsed_since(write_start);
    if (!written) {
        throw std::runtime_error(written.error());
    }

    enum Mode { native, standalone, verified, count };
    constexpr std::array names{"native", "standalone", "verified"};
    const int repetitions = phases ? 31 : 9;
    std::array<std::vector<double>, count> elapsed;
    std::vector<double> scans, decodes, snapshots;
    const auto open = [&](int mode, Measurements &measured) {
        if (mode == native) {
            return phases ? timed_native(trace, measured) : open_capture_file(trace);
        }
        return mode == standalone ? open_index(index)
                                  : open_index(index, trace);
    };
    for (int pass = 0; pass < repetitions; ++pass) {
        for (int position = 0; position < count; ++position) {
            const auto mode = (pass + position) % count;
            Measurements measured;
            const auto start = Clock::now();
            const auto capture = open(mode, measured);
            elapsed[mode].push_back(elapsed_since(start));
            if (!capture) {
                throw std::runtime_error(capture.error());
            }
            if (phases && mode == native) {
                decodes.push_back(measured.read_decode);
                snapshots.push_back(measured.snapshot);
            }
            verify(*capture);
        }
        if (phases) {
            scans.push_back(scan_source(trace, source_bytes));
        }
    }
    std::cout << "source_bytes,index_bytes,build_ms\n"
              << source_bytes << ',' << fs::file_size(index) << ','
              << write_time << '\n';
    if (phases) {
        std::cout << "records,first_read_decode_ms,first_snapshot_ms\n"
                  << records << ',' << first.read_decode << ',' << first.snapshot << '\n'
                  << "phase,p50_ms,p95_ms,p99_ms\n";
        print_distribution("source_scan", std::move(scans));
        print_distribution("read_decode", std::move(decodes));
        print_distribution("snapshot", std::move(snapshots));
        for (int mode = 0; mode < count; ++mode) {
            print_distribution(names[mode], std::move(elapsed[mode]));
        }
        return 0;
    }
    std::cout << "mode,open_p50_ms\n";
    for (int mode = 0; mode < count; ++mode) {
        std::ranges::sort(elapsed[mode]);
        std::cout << names[mode] << ',' << elapsed[mode][repetitions / 2]
                  << '\n';
    }
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
