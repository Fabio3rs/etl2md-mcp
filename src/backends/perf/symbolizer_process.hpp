#pragma once

#include "etl2md/capture.hpp"

#include <chrono>

namespace etl2md {

[[nodiscard]] std::filesystem::path llvm_symbolizer();
[[nodiscard]] Result<void> run_symbolizer(
    const std::filesystem::path &tool, const std::filesystem::path &object,
    std::chrono::steady_clock::time_point deadline, std::stop_token stop);

} // namespace etl2md
