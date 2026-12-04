#pragma once

#include "etl2md/lifetime.hpp"

#include <optional>
#include <stop_token>

namespace etl2md {

struct Event;
struct PerfMetric;
class CaptureSnapshot;

enum class FileOperationKind : std::uint8_t { read, write, sync };
[[nodiscard]] std::string_view file_operation_name(FileOperationKind kind);
[[nodiscard]] bool is_perf_file_entry(const PerfMetric &metric);

[[nodiscard]] constexpr bool is_file_request_opcode(unsigned opcode) {
    return opcode == 67 || opcode == 68 || opcode == 73;
}

struct FileRecord {
    EventTime time{};
    std::uint64_t key{}; // IRP, or file key in a name record.
    std::uint64_t object{};
    std::uint64_t extra{}; // File key on I/O start, ExtraInfo on completion.
    // Requested bytes, NTSTATUS, or a decoded flush marker for opcode 73.
    std::uint32_t value{};
    std::uint32_t tid{unknown_os_id};
    std::uint32_t path{};
    std::uint16_t cpu{};
    std::uint8_t opcode{};

    [[nodiscard]] bool is_request() const {
        // Legacy ETLI records retained opcode 73 for IRP correlation only.
        return is_file_request_opcode(opcode) && (opcode != 73 || value == 1);
    }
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
    std::uint64_t requested{};
    std::uint32_t path{};
    std::uint32_t transferred{};
    std::uint32_t status{};
    std::uint32_t tid{unknown_os_id};
    std::uint32_t pid{unknown_os_id};
    std::uint32_t source_event{};
    std::uint16_t cpu{};
    FileOperationKind kind{};
    bool has_transfer{};
    bool has_request{true};
    bool failed{};
    bool status_known{true};
    std::optional<std::int32_t> descriptor{};
};

struct FileRequestTotal {
    std::uint64_t bytes{};
    std::size_t known{};
    std::size_t wraps{}; // Each wrap represents another 2^64 bytes.
    void add(std::uint64_t value);
    [[nodiscard]] FileRequestTotal since(const FileRequestTotal &earlier) const;
    bool operator==(const FileRequestTotal &) const = default;
};

struct FileSummary {
    FileRequestTotal requested_read{};
    FileRequestTotal requested_written{};
    std::uint64_t transferred_read{};
    std::uint64_t transferred_written{};
    std::size_t paired{};
    std::size_t known_reads{};
    std::size_t known_writes{};
    std::size_t named{};
    std::size_t failed{};
    void count(const FileOperation &row);
    bool operator==(const FileSummary &) const = default;
};

class FileIndex {
  public:
    FileIndex() = default;
    FileIndex(FileInput input, const LifetimeIndex &identities,
              std::stop_token stop);
    FileIndex(const CaptureSnapshot &perf, std::stop_token stop);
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
    [[nodiscard]] std::size_t unmatched_exits() const {
        return unmatched_exits_;
    }
    [[nodiscard]] bool pairing_censored() const { return pairing_censored_; }
    [[nodiscard]] bool correlation_limited() const {
        return correlation_limited_;
    }
    [[nodiscard]] bool has_duration(FileOperationKind kind) const {
        return known_durations_[static_cast<std::size_t>(kind)];
    }

  private:
    void build_totals();
    std::vector<FileOperation> operations_;
    std::vector<FileSummary> block_totals_;
    std::vector<std::string> paths_;
    bool known_durations_[3]{};
    std::size_t seen_{};
    std::size_t omitted_{};
    std::size_t undecoded_{};
    std::size_t paths_omitted_{};
    std::size_t unmatched_exits_{};
    bool correlation_limited_{};
    bool pairing_censored_{};
};

} // namespace etl2md
