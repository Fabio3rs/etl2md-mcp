#pragma once

#include "etl2md/lifetime.hpp"

#include <stop_token>

namespace etl2md {

struct Event;

struct FileRecord {
    EventTime time{};
    std::uint64_t key{}; // IRP, or file key in a name record.
    std::uint64_t object{};
    std::uint64_t extra{}; // File key on I/O start, ExtraInfo on completion.
    std::uint32_t value{}; // Requested bytes or NTSTATUS.
    std::uint32_t tid{unknown_os_id};
    std::uint32_t path{};
    std::uint16_t cpu{};
    std::uint8_t opcode{};
};

struct FileInput {
    std::uint64_t seen{};
    std::uint64_t requests{};
    std::vector<FileRecord> records;
    std::vector<std::string> paths;
    std::uint64_t paths_omitted{};
};

inline constexpr auto file_record_budget = 36U * 1024U * 1024U;
inline constexpr auto file_path_budget = 2U * 1024U * 1024U;
inline constexpr std::size_t file_record_limit =
    file_record_budget / sizeof(FileRecord);

[[nodiscard]] bool is_file_record(const Event &event);
[[nodiscard]] FileRecord decode_file_record(const Event &event,
                                            std::span<const std::byte> payload,
                                            unsigned pointer_bytes,
                                            std::span<const std::byte> &path);

struct FileOperation {
    EventTime started{};
    EventTime completed{};
    EventContext context{};
    std::uint64_t name_evidence{};
    std::uint32_t path{};
    std::uint32_t requested{};
    std::uint32_t transferred{};
    std::uint32_t status{};
    std::uint32_t tid{unknown_os_id};
    std::uint32_t pid{unknown_os_id};
    std::uint16_t cpu{};
    bool write{};
    bool has_transfer{};
};

struct FileSummary {
    std::uint64_t requested_read{};
    std::uint64_t requested_written{};
    std::uint64_t transferred_read{};
    std::uint64_t transferred_written{};
    std::size_t paired{};
    std::size_t known_reads{};
    std::size_t known_writes{};
    std::size_t named{};
    void count(const FileOperation &row);
    bool operator==(const FileSummary &) const = default;
};

class FileIndex {
  public:
    FileIndex() = default;
    FileIndex(FileInput input, const LifetimeIndex &identities,
              std::stop_token stop);
    [[nodiscard]] std::span<const FileOperation> operations() const {
        return operations_;
    }
    [[nodiscard]] FileSummary summarize(std::size_t first,
                                        std::size_t last) const;
    [[nodiscard]] std::string_view path(std::uint32_t id) const {
        return id != 0 && id <= paths_.size() ? std::string_view(paths_[id - 1])
                                              : std::string_view{};
    }
    [[nodiscard]] std::size_t seen() const { return seen_; }
    [[nodiscard]] std::size_t omitted() const { return omitted_; }
    [[nodiscard]] std::size_t undecoded() const { return undecoded_; }
    [[nodiscard]] std::size_t paths_omitted() const { return paths_omitted_; }
    [[nodiscard]] bool correlation_limited() const {
        return correlation_limited_;
    }

  private:
    std::vector<FileOperation> operations_;
    std::vector<FileSummary> block_totals_;
    std::vector<std::string> paths_;
    std::size_t seen_{};
    std::size_t omitted_{};
    std::size_t undecoded_{};
    std::size_t paths_omitted_{};
    bool correlation_limited_{};
};

} // namespace etl2md
