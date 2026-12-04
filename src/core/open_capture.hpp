#pragma once

#include "etl2md/capture.hpp"

namespace etl2md {

[[nodiscard]] bool is_capture_index(const std::filesystem::path &path);

[[nodiscard]] Result<CaptureInput>
read_raw_capture(const std::filesystem::path &path, EventBacking backing,
                 std::stop_token stop);

} // namespace etl2md
