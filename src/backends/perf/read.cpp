#include "read.hpp"
#include "decoder.hpp"

#include <fstream>
#include <stdexcept>

namespace etl2md {

bool has_perf_magic(const std::filesystem::path &path) {
    std::ifstream file(path, std::ios::binary);
    std::array<char, 8> magic{};
    if (!file.read(magic.data(), magic.size())) {
        return false;
    }
    const std::string_view value(magic.data(), magic.size());
    return value == perf::little_magic || value == perf::big_magic;
}

Result<CaptureInput> read_perf(const std::filesystem::path &path,
                               std::size_t budget, std::stop_token stop,
                               EventBacking backing) {
    try {
        perf::File file(path);
        std::array<char, perf::file_header_bytes> header{};
        perf_wire::require(file.contains({0, perf::record_header_bytes}),
                "PERF_INVALID: missing magic");
        file.read_bytes(std::span(header).first(8));
        const std::string_view magic(header.data(), 8);
        perf_wire::require(magic == perf::little_magic || magic == perf::big_magic,
                "PERF_INVALID: expected PERFILE2 magic");
        perf_wire::require(file.contains({0, header.size()}),
                "PERF_UNSUPPORTED: expected a finalized PERFILE2 file");
        file.read_bytes(std::span(header).subspan(8));
        return perf::Decoder(file, magic == perf::big_magic, budget, backing)
            .run(header, stop);
    } catch (const std::exception &error) {
        return std::unexpected(error.what());
    }
}

} // namespace etl2md
