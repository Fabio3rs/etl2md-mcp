#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace etl2md {

enum class PerfTraceEncoding { integer, fixed_text, data_loc_text, rel_loc_text };

struct PerfTraceField {
    std::string name;
    std::uint32_t offset{}, size{};
    bool signed_value{};
    PerfTraceEncoding encoding{PerfTraceEncoding::integer};
};

struct PerfTraceFormat {
    std::string name;
    std::vector<PerfTraceField> fields;
    std::optional<std::uint64_t> preempt_mask;
    std::uint64_t fixed_end{};
    bool partial{};
    bool big{};
};

std::map<std::uint32_t, PerfTraceFormat>
perf_trace_formats(std::span<const char> tracing_data);

} // namespace etl2md
