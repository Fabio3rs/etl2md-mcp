#include "open_capture.hpp"

#include "../backends/perf/read.hpp"
#include "etl2md/index.hpp"

namespace etl2md {
namespace {

std::u8string lower_extension(const std::filesystem::path &path) {
    auto extension = path.extension().u8string();
    for (auto &letter : extension) {
        if (letter >= u8'A' && letter <= u8'Z') {
            letter = static_cast<char8_t>(letter - u8'A' + u8'a');
        }
    }
    return extension;
}

} // namespace

bool is_capture_index(const std::filesystem::path &path) {
    return lower_extension(path) == u8".etli";
}

Result<CaptureInput> read_raw_capture(const std::filesystem::path &path,
                                      EventBacking backing,
                                      std::stop_token stop) {
    const auto extension = lower_extension(path);
    if (extension == u8".data" || extension == u8".perf" ||
        has_perf_magic(path)) {
        return read_perf(path, default_store_bytes, stop, backing);
    }
    return read_etl(path, default_store_bytes, stop, SchemaCache::reuse,
                    backing);
}

Result<CaptureSnapshot> open_capture_file(const std::filesystem::path &path,
                                          EventBacking backing,
                                          std::stop_token stop) {
    try {
        if (is_capture_index(path)) {
            return open_index(path, {}, stop, backing);
        }
        auto input = read_raw_capture(path, backing, stop);
        if (!input) {
            return std::unexpected(std::move(input.error()));
        }
        return CaptureSnapshot(std::move(*input), stop);
    } catch (const std::exception &error) {
        return std::unexpected(error.what());
    }
}

} // namespace etl2md
