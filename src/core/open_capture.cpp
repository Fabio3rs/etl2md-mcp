#include "etl2md/index.hpp"

namespace etl2md {

Result<CaptureSnapshot> open_capture_file(const std::filesystem::path &path,
                                          EventBacking backing,
                                          std::stop_token stop) {
    auto extension = path.extension().u8string();
    for (auto &letter : extension) {
        if (letter >= u8'A' && letter <= u8'Z') {
            letter = static_cast<char8_t>(letter - u8'A' + u8'a');
        }
    }
    return extension == u8".etli" ? open_index(path, {}, stop, backing)
                                  : open_etl(path, default_store_bytes, stop,
                                             SchemaCache::reuse, backing);
}

} // namespace etl2md
