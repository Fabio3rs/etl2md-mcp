#pragma once

#include "etl2md/capture.hpp"

namespace etl2md {

[[nodiscard]] Result<void>
index_capture(const std::filesystem::path &source,
              const std::filesystem::path &destination,
              std::stop_token stop = {},
              EventBacking backing = EventBacking::memory);

[[nodiscard]] inline Result<void>
index_etl(const std::filesystem::path &source,
          const std::filesystem::path &destination, std::stop_token stop = {},
          EventBacking backing = EventBacking::memory) {
    return index_capture(source, destination, stop, backing);
}

[[nodiscard]] Result<CaptureSnapshot>
open_index(const std::filesystem::path &path,
           const std::filesystem::path &source = {}, std::stop_token stop = {},
           EventBacking backing = EventBacking::memory);

[[nodiscard]] Result<CaptureSnapshot>
open_capture_file(const std::filesystem::path &path,
                  EventBacking backing = EventBacking::memory,
                  std::stop_token stop = {});

} // namespace etl2md
