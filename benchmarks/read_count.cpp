#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <evntcons.h>
#include <evntrace.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>

namespace {

using Clock = std::chrono::steady_clock;
using Seconds = std::chrono::duration<double>;

struct Counts {
    std::uint64_t records{};
    std::uint64_t buffers{};
    bool operator==(const Counts &) const = default;
};

void WINAPI on_record(EVENT_RECORD *record) noexcept {
    ++static_cast<Counts *>(record->UserContext)->records;
}

ULONG WINAPI on_buffer(EVENT_TRACE_LOGFILEW *log) noexcept {
    ++static_cast<Counts *>(log->Context)->buffers;
    return TRUE;
}

Counts count(std::wstring &name) {
    Counts counts;
    EVENT_TRACE_LOGFILEW log{};
    log.LogFileName = name.data();
    log.ProcessTraceMode =
        PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    log.Context = &counts;
    log.EventRecordCallback = on_record;
    log.BufferCallback = on_buffer;
    auto handle = OpenTraceW(&log);
    if (handle == INVALID_PROCESSTRACE_HANDLE) {
        throw std::runtime_error("OpenTraceW failed: " +
                                 std::to_string(GetLastError()));
    }
    const auto processed = ProcessTrace(&handle, 1, nullptr, nullptr);
    const auto closed = CloseTrace(handle);
    if (processed != ERROR_SUCCESS || closed != ERROR_SUCCESS) {
        throw std::runtime_error(
            "ProcessTrace/CloseTrace failed: " + std::to_string(processed) +
            "/" + std::to_string(closed));
    }
    return counts;
}

} // namespace

int wmain(int argc, wchar_t **argv) {
    if (argc != 2) {
        std::cerr << "Usage: etl2md_read_count_bench TRACE.etl\n";
        return 2;
    }
    try {
        auto name = std::filesystem::absolute(argv[1]).wstring();
        const auto bytes = std::filesystem::file_size(name);
        const auto expected = count(name);
        if (expected.records == 0) {
            throw std::runtime_error("no ETW records");
        }
        std::array<double, 9> seconds{};
        for (auto &elapsed : seconds) {
            const auto started = Clock::now();
            const auto counts = count(name);
            elapsed = Seconds(Clock::now() - started).count();
            if (counts != expected) {
                throw std::runtime_error("ETW count changed between runs");
            }
        }
        std::ranges::sort(seconds);
        const auto median = seconds[seconds.size() / 2];
        constexpr double mib = 1024.0 * 1024.0;
        std::cout << "input_bytes,records,buffers,p50_ms,min_ms,max_ms,"
                     "records_per_second,input_mib_per_second\n"
                  << bytes << ',' << expected.records << ',' << expected.buffers
                  << ',' << median * 1000 << ',' << seconds.front() * 1000
                  << ',' << seconds.back() * 1000 << ','
                  << expected.records / median << ',' << bytes / mib / median
                  << '\n';
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
