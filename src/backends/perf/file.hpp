#pragma once

#include "wire.hpp"

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace etl2md::perf {

inline constexpr std::string_view little_magic = "PERFILE2";
inline constexpr std::string_view big_magic = "2ELIFREP";
inline constexpr std::size_t file_header_bytes = 104;
inline constexpr std::size_t record_header_bytes = 8;

struct Section {
    std::uint64_t offset{};
    std::uint64_t size{};
};

Section section(perf_wire::Bytes &bytes);
std::string string_field(std::span<const char> field);

class File {
  public:
    explicit File(const std::filesystem::path &path);
    bool contains(Section part) const;
    void seek(std::uint64_t offset);
    void read_bytes(std::span<char> data);
    std::vector<char> metadata(Section part);

  private:
    std::ifstream file_;
    std::uint64_t length_;
};

} // namespace etl2md::perf
