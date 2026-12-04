#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#elif defined(__linux__)
#include <sys/resource.h>
#endif

struct ProcessMemoryPeaks {
    std::optional<std::uint64_t> resident_bytes;
    std::optional<std::uint64_t> commit_bytes;
};

inline ProcessMemoryPeaks process_memory_peaks() {
#if defined(_WIN32)
    PROCESS_MEMORY_COUNTERS memory{};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory))) {
        throw std::runtime_error("GetProcessMemoryInfo failed");
    }
    return {memory.PeakWorkingSetSize, memory.PeakPagefileUsage};
#elif defined(__linux__)
    rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        throw std::runtime_error("getrusage failed");
    }
    return {static_cast<std::uint64_t>(usage.ru_maxrss) * 1024, std::nullopt};
#else
    return {};
#endif
}
