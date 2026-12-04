#pragma once

#include "etl2md/capture.hpp"

namespace etl2md {

bool has_perf_magic(const std::filesystem::path &path);
Result<CaptureInput> read_perf(const std::filesystem::path &path,
                               std::size_t budget, std::stop_token stop,
                               EventBacking backing);

} // namespace etl2md
