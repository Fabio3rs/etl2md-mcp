#include "elf.hpp"

#include "wire.hpp"

#include <algorithm>
#include <fstream>
#include <string_view>

namespace etl2md {
namespace {

using perf_wire::Bytes;
using perf_wire::require;

constexpr std::size_t max_note_bytes = 1024 * 1024;
constexpr std::uint16_t max_headers = 4096;

class ElfFile {
  public:
    explicit ElfFile(const std::filesystem::path &path)
        : input_(path, std::ios::binary),
          size_(std::filesystem::file_size(path)) {}

    bool contains(std::uint64_t offset, std::uint64_t length) const {
        return offset <= size_ && length <= size_ - offset;
    }

    std::vector<char> read(std::uint64_t offset, std::size_t length) {
        require(contains(offset, length) && offset <= INT64_MAX,
                "ELF section outside file");
        std::vector<char> bytes(length);
        input_.seekg(static_cast<std::streamoff>(offset));
        require(static_cast<bool>(input_.read(
                    bytes.data(), static_cast<std::streamsize>(length))),
                "ELF file read failed");
        return bytes;
    }

  private:
    std::ifstream input_;
    std::uintmax_t size_{};
};

void read_notes(ElfFile &file, ElfImage &image, std::uint64_t offset,
                std::uint64_t length) {
    if (length > max_note_bytes) {
        return;
    }
    const auto block = file.read(offset, static_cast<std::size_t>(length));
    Bytes notes(block, image.big_endian);
    const auto note_part = [&](std::uint32_t size) {
        const auto bytes = notes.take(size);
        notes.skip((4U - size % 4U) % 4U);
        return bytes;
    };
    while (notes.remaining() >= 12) {
        const auto namesz = notes.get<std::uint32_t>();
        const auto descsz = notes.get<std::uint32_t>();
        const auto type = notes.get<std::uint32_t>();
        const auto name = note_part(namesz);
        const auto data = note_part(descsz);
        if (type == 3 &&
            std::ranges::equal(name, std::string_view("GNU\0", 4)) &&
            !data.empty() && data.size() <= 64) {
            auto id = build_id_hex(data);
            require(image.build_id.empty() || image.build_id == id,
                    "ELF contains conflicting build IDs");
            image.build_id = std::move(id);
        }
    }
}

std::uint64_t word(Bytes &header, bool wide) {
    return wide ? header.get<std::uint64_t>() : header.get<std::uint32_t>();
}

} // namespace

std::optional<std::uint64_t> ElfImage::address_at(std::uint64_t offset) const {
    std::optional<std::uint64_t> address;
    for (const auto &segment : code) {
        if (offset >= segment.offset &&
            offset - segment.offset < segment.bytes) {
            const auto candidate = segment.address + (offset - segment.offset);
            if (address && *address != candidate) {
                return std::nullopt;
            }
            address = candidate;
        }
    }
    return address;
}

std::optional<ElfImage> read_elf(const std::filesystem::path &path) {
    try {
        ElfFile file(path);
        const auto ident = file.read(0, 16);
        if (!std::ranges::equal(std::span(ident).first(4),
                                std::string_view("\x7f"
                                                 "ELF")) ||
            (ident[4] != 1 && ident[4] != 2) ||
            (ident[5] != 1 && ident[5] != 2) || ident[6] != 1) {
            return std::nullopt;
        }
        const bool wide = ident[4] == 2;
        ElfImage image{.width = static_cast<std::uint8_t>(wide ? 8 : 4),
                       .big_endian = ident[5] == 2};
        const auto raw_header = file.read(16, wide ? 48 : 36);
        Bytes header(raw_header, image.big_endian);
        const auto type = header.get<std::uint16_t>();
        if (type != 2 && type != 3) {
            return std::nullopt;
        }
        image.machine = header.get<std::uint16_t>();
        require(header.get<std::uint32_t>() == 1, "Unknown ELF version");
        header.skip(image.width); // Entry point.
        const auto program_table = word(header, wide);
        const auto section_table = word(header, wide);
        header.skip(6); // Flags and ELF header size.
        const auto program_stride = header.get<std::uint16_t>();
        const auto program_count = header.get<std::uint16_t>();
        const auto section_stride = header.get<std::uint16_t>();
        const auto section_count = header.get<std::uint16_t>();
        const auto ph_size = wide ? 56U : 32U;
        require(program_count <= max_headers &&
                    (program_count == 0 || program_stride >= ph_size) &&
                    file.contains(program_table, std::uint64_t{program_count} *
                                                     program_stride),
                "ELF program table outside file");
        for (std::uint64_t i = 0; i < program_count; ++i) {
            const auto raw_entry =
                file.read(program_table + i * program_stride, ph_size);
            Bytes entry(raw_entry, image.big_endian);
            const auto kind = entry.get<std::uint32_t>();
            auto flags = wide ? entry.get<std::uint32_t>() : 0;
            const auto offset = word(entry, wide);
            const auto address = word(entry, wide);
            entry.skip(image.width); // Physical address.
            const auto size = word(entry, wide);
            const auto memory = word(entry, wide);
            if (!wide) {
                flags = entry.get<std::uint32_t>();
            }
            if (kind == 4 && size != 0) {
                read_notes(file, image, offset, size);
            } else if (kind == 1 && size != 0 && (flags & 1U)) {
                require(size <= memory && size <= UINT64_MAX - address &&
                            file.contains(offset, size),
                        "ELF executable segment outside file");
                image.code.push_back({offset, address, size});
            }
        }
        // Some separate debug objects retain the note only as a section.
        if (image.build_id.empty() && section_count != 0) {
            const auto sh_size = wide ? 64U : 40U;
            require(
                section_count <= max_headers && section_stride >= sh_size &&
                    file.contains(section_table, std::uint64_t{section_count} *
                                                     section_stride),
                "ELF section table outside file");
            for (std::uint64_t i = 0; i < section_count; ++i) {
                const auto raw_entry =
                    file.read(section_table + i * section_stride, sh_size);
                Bytes entry(raw_entry, image.big_endian);
                entry.skip(4);
                if (entry.get<std::uint32_t>() != 7) {
                    continue;
                }
                entry.skip(2 * image.width);
                const auto offset = word(entry, wide);
                read_notes(file, image, offset, word(entry, wide));
            }
        }
        return image;
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

} // namespace etl2md
