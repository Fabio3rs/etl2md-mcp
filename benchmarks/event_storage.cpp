#include "etl2md/index.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <psapi.h>

#include <chrono>
#include <iostream>

int main(int argc, char **argv) {
    using namespace etl2md;
    using clock = std::chrono::steady_clock;
    if (argc != 3) {
        std::cerr << "usage: etl2md_event_storage_bench CAPTURE memory|disk\n";
        return 2;
    }
    const std::string_view mode(argv[2]);
    if (mode != "memory" && mode != "disk") {
        return 2;
    }
    const auto start = clock::now();
    const auto capture = open_capture_file(
        argv[1], mode == "disk" ? EventBacking::disk : EventBacking::memory);
    const auto elapsed =
        std::chrono::duration<double, std::milli>(clock::now() - start);
    if (!capture) {
        std::cerr << capture.error() << '\n';
        return 1;
    }
    PROCESS_MEMORY_COUNTERS_EX memory{};
    if (!GetProcessMemoryInfo(
            GetCurrentProcess(),
            reinterpret_cast<PROCESS_MEMORY_COUNTERS *>(&memory),
            sizeof(memory))) {
        std::cerr << "GetProcessMemoryInfo failed\n";
        return 1;
    }
    std::cout << "mode,events,revision,open_ms,peak_working_set_bytes,peak_"
                 "commit_bytes\n"
              << mode << ',' << capture->events().size() << ','
              << capture->revision() << ',' << elapsed.count() << ','
              << memory.PeakWorkingSetSize << ',' << memory.PeakPagefileUsage
              << '\n';
}
