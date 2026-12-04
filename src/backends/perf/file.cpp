#include "file.hpp"

namespace etl2md::perf {

using perf_wire::Bytes;
using perf_wire::require;

namespace {
constexpr std::size_t max_metadata_bytes = 16uz * 1024 * 1024;
} // namespace

Section section(Bytes &bytes) {
    return {bytes.get<std::uint64_t>(), bytes.get<std::uint64_t>()};
}

std::string string_field(std::span<const char> field) {
    const auto end = std::ranges::find(field, '\0');
    require(end != field.end(), "PERF_INVALID: unterminated string field");
    return {field.begin(), end};
}

File::File(const std::filesystem::path &path)
    : file_(path, std::ios::binary),
      length_(std::filesystem::file_size(path)) {
    require(static_cast<bool>(file_), "PERF_IO: cannot open file");
}

bool File::contains(Section part) const {
    return part.offset <= length_ && part.size <= length_ - part.offset;
}

void File::seek(std::uint64_t offset) {
    require(offset <= static_cast<std::uint64_t>(INT64_MAX),
            "PERF_INVALID: file offset outside supported range");
    file_.seekg(static_cast<std::streamoff>(offset));
    require(static_cast<bool>(file_), "PERF_IO: seek failed");
}

void File::read_bytes(std::span<char> data) {
    if (!data.empty()) {
        file_.read(data.data(), static_cast<std::streamsize>(data.size()));
        require(static_cast<bool>(file_), "PERF_INVALID: truncated file");
    }
}

std::vector<char> File::metadata(Section part) {
    require(contains(part) && part.size <= max_metadata_bytes,
            "PERF_INVALID: metadata section outside file or budget");
    std::vector<char> bytes(static_cast<std::size_t>(part.size));
    seek(part.offset);
    read_bytes(bytes);
    return bytes;
}

} // namespace etl2md::perf
