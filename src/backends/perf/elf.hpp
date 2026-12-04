#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace etl2md {

inline std::string build_id_hex(std::span<const char> bytes) {
    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const unsigned char byte : bytes) {
        result += hex[byte >> 4];
        result += hex[byte & 15U];
    }
    return result;
}

struct ElfSegment {
    std::uint64_t offset, address, bytes;
};

struct ElfImage {
    std::string build_id{};
    std::uint16_t machine{};
    std::uint8_t width{};
    bool big_endian{};
    std::vector<ElfSegment> code{};

    [[nodiscard]] std::optional<std::uint64_t>
    address_at(std::uint64_t offset) const;
};

[[nodiscard]] std::optional<ElfImage>
read_elf(const std::filesystem::path &path);

} // namespace etl2md
