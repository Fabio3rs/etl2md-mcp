#include "etl2md/index.hpp"

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <bcrypt.h>

#include <algorithm>
#include <bit>
#include <concepts>
#include <cstring>
#include <fstream>
#include <random>
#include <stdexcept>
#include <utility>

namespace etl2md {
namespace {

namespace fs = std::filesystem;
constexpr std::size_t block_bytes = 64 * 1024;
constexpr std::uintmax_t max_archive_bytes = 1280U * 1024U * 1024U;
constexpr std::uint32_t max_string_bytes = 64 * 1024;
constexpr std::array magic{'E', 'T', 'L', '2', 'M', 'D', 'I', '1'};
constexpr std::array scheduler_magic{'E', 'T', 'L', '2', 'M', 'D', 'I', '2'};
constexpr std::array ready_magic{'E', 'T', 'L', '2', 'M', 'D', 'I', '3'};
constexpr std::array disk_magic{'E', 'T', 'L', '2', 'M', 'D', 'I', '4'};
constexpr std::array file_magic{'E', 'T', 'L', '2', 'M', 'D', 'I', '5'};
using Sha256 = std::array<std::byte, 32>;
static_assert(std::endian::native == std::endian::little);
static_assert(sizeof(double) == sizeof(std::uint64_t) &&
              std::numeric_limits<double>::is_iec559);

void require(bool condition, const char *error) {
    if (!condition) {
        throw std::runtime_error(error);
    }
}

void cancelled(std::stop_token stop) {
    require(!stop.stop_requested(), "CANCELLED: index operation cancelled");
}

class Hash {
  public:
    Hash() {
        require(BCryptOpenAlgorithmProvider(
                    &algorithm_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0,
                "INDEX_IO: cannot initialize SHA-256");
        if (BCryptCreateHash(algorithm_, &hash_, nullptr, 0, nullptr, 0, 0) !=
            0) {
            BCryptCloseAlgorithmProvider(algorithm_, 0);
            throw std::runtime_error("INDEX_IO: cannot create SHA-256 hash");
        }
    }
    ~Hash() {
        BCryptDestroyHash(hash_);
        BCryptCloseAlgorithmProvider(algorithm_, 0);
    }
    Hash(const Hash &) = delete;
    Hash &operator=(const Hash &) = delete;

    void add(std::span<std::byte> bytes) {
        require(BCryptHashData(hash_, reinterpret_cast<PUCHAR>(bytes.data()),
                               static_cast<ULONG>(bytes.size()), 0) == 0,
                "INDEX_IO: SHA-256 update failed");
    }

    Sha256 finish() {
        Sha256 result{};
        require(BCryptFinishHash(hash_, reinterpret_cast<PUCHAR>(result.data()),
                                 static_cast<ULONG>(result.size()), 0) == 0,
                "INDEX_IO: SHA-256 finalization failed");
        return result;
    }

  private:
    BCRYPT_ALG_HANDLE algorithm_{};
    BCRYPT_HASH_HANDLE hash_{};
};

Sha256 fingerprint(const fs::path &source, std::stop_token stop) {
    require(fs::is_regular_file(source), "INPUT_ERROR: expected a source ETL");
    std::ifstream file(source, std::ios::binary);
    require(file.is_open(), "INPUT_ERROR: cannot read source ETL");
    std::array<std::byte, block_bytes> buffer;
    Hash hash;
    do {
        cancelled(stop);
        file.read(reinterpret_cast<char *>(buffer.data()), buffer.size());
        if (const auto count = file.gcount(); count != 0) {
            hash.add(std::span(buffer).first(static_cast<std::size_t>(count)));
        }
    } while (file.good());
    require(file.eof() && !file.bad(), "INPUT_ERROR: source ETL read failed");
    return hash.finish();
}

class Writer {
  public:
    static constexpr bool reading = false;
    Writer(const fs::path &path, std::stop_token stop)
        : file_(path, std::ios::binary), stop_(stop) {
        require(file_.is_open(), "INDEX_IO: cannot open index staging file");
    }

    void bytes(std::span<std::byte> source) {
        while (!source.empty()) {
            const auto count =
                std::min(source.size(), buffer_.size() - loaded_);
            std::memcpy(buffer_.data() + loaded_, source.data(), count);
            loaded_ += count;
            source = source.subspan(count);
            if (loaded_ == buffer_.size()) {
                flush();
            }
        }
    }

    void finish() {
        flush();
        const auto checksum = hash_.finish();
        file_.write(reinterpret_cast<const char *>(checksum.data()),
                    checksum.size());
        file_.close();
        require(!file_.fail(), "INDEX_IO: could not finalize staged index");
    }

  private:
    void flush() {
        cancelled(stop_);
        require(loaded_ <= max_archive_bytes - Sha256{}.size() - written_,
                "BUDGET_EXCEEDED: index exceeds its disk budget");
        auto block = std::span(buffer_).first(loaded_);
        if (!block.empty()) {
            hash_.add(block);
            file_.write(reinterpret_cast<const char *>(block.data()),
                        static_cast<std::streamsize>(block.size()));
            require(file_.good(), "INDEX_IO: could not write staged index");
            written_ += loaded_;
            loaded_ = 0;
        }
    }

    std::ofstream file_;
    std::stop_token stop_;
    Hash hash_;
    std::array<std::byte, block_bytes> buffer_;
    std::size_t loaded_{};
    std::size_t written_{};
};

class Reader {
  public:
    static constexpr bool reading = true;
    Reader(const fs::path &path, std::stop_token stop)
        : file_(path, std::ios::binary), stop_(stop) {
        require(file_.is_open(), "INDEX_IO: cannot open indexed capture");
        const auto size = fs::file_size(path);
        require(
            size >= magic.size() + 2 * Sha256{}.size() &&
                size <= max_archive_bytes,
            "INDEX_INVALID: index file size is outside the supported range");
        unread_ = static_cast<std::size_t>(size) - Sha256{}.size();
    }

    void bytes(std::span<std::byte> target) {
        require(target.size() <= remaining(), "INDEX_INVALID: truncated index");
        while (!target.empty()) {
            if (offset_ == loaded_) {
                cancelled(stop_);
                loaded_ = std::min(buffer_.size(), unread_);
                offset_ = 0;
                unread_ -= loaded_;
                auto block = std::span(buffer_).first(loaded_);
                require(static_cast<bool>(file_.read(
                            reinterpret_cast<char *>(block.data()),
                            static_cast<std::streamsize>(block.size()))),
                        "INDEX_INVALID: truncated index block");
                hash_.add(block);
            }
            const auto count = std::min(target.size(), loaded_ - offset_);
            std::memcpy(target.data(), buffer_.data() + offset_, count);
            target = target.subspan(count);
            offset_ += count;
        }
    }

    std::size_t remaining() const { return unread_ + loaded_ - offset_; }

    void allocate(std::uint64_t count, std::size_t element_bytes) {
        require(count <= remaining() && count <= budget_ / element_bytes,
                "INDEX_INVALID: index section exceeds its bounds");
        budget_ -= static_cast<std::size_t>(count) * element_bytes;
    }

    void finish() {
        Sha256 expected{};
        require(remaining() == 0 &&
                    static_cast<bool>(
                        file_.read(reinterpret_cast<char *>(expected.data()),
                                   expected.size())) &&
                    file_.peek() == std::char_traits<char>::eof() &&
                    !file_.bad() && hash_.finish() == expected,
                "INDEX_INVALID: capture index checksum or length mismatch");
    }

  private:
    std::ifstream file_;
    std::stop_token stop_;
    Hash hash_;
    std::array<std::byte, block_bytes> buffer_;
    std::size_t unread_{};
    std::size_t loaded_{};
    std::size_t offset_{};
    std::size_t budget_{default_store_bytes};
};

template <typename Archive, typename T>
    requires((std::integral<T> && !std::same_as<T, bool>) ||
             std::same_as<T, double>)
void field(Archive &archive, T &value) {
    archive.bytes(std::as_writable_bytes(std::span(&value, 1)));
}

template <typename Archive> void field(Archive &archive, bool &value) {
    std::uint8_t bit = value;
    field(archive, bit);
    require(bit <= 1, "INDEX_INVALID: invalid boolean");
    value = bit != 0;
}

template <typename Archive, typename T>
    requires std::is_enum_v<T>
void field(Archive &archive, T &value) {
    auto tag = static_cast<std::underlying_type_t<T>>(value);
    field(archive, tag);
    value = static_cast<T>(tag);
}

template <typename Archive> void field(Archive &archive, std::string &value) {
    require(value.size() <= max_string_bytes,
            "INDEX_INVALID: string exceeds bounds");
    auto size = static_cast<std::uint32_t>(value.size());
    field(archive, size);
    if constexpr (Archive::reading) {
        require(size <= max_string_bytes, "INDEX_INVALID: oversized string");
        archive.allocate(size, 1);
        value.resize(size);
    }
    archive.bytes(std::as_writable_bytes(std::span(value)));
    if constexpr (Archive::reading) {
        require(value.empty() ||
                    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                        value.data(), static_cast<int>(size),
                                        nullptr, 0) != 0,
                "INDEX_INVALID: malformed UTF-8");
    }
}

template <typename Archive> void field(Archive &archive, PropertyValue &value) {
    auto tag = static_cast<std::uint8_t>(value.index());
    field(archive, tag);
    if constexpr (Archive::reading) {
        switch (tag) {
        case 0:
            value.emplace<0>();
            break;
        case 1:
            value.emplace<1>();
            break;
        case 2:
            value.emplace<2>();
            break;
        case 3:
            value.emplace<3>();
            break;
        case 4:
            value.emplace<4>();
            break;
        default:
            throw std::runtime_error("INDEX_INVALID: unknown property type");
        }
    }
    std::visit([&](auto &item) { field(archive, item); }, value);
}

template <typename Archive, typename... T>
void fields(Archive &archive, T &...values) {
    (field(archive, values), ...);
}

template <typename Archive> void field(Archive &a, EventTime &v) {
    fields(a, v.ns, v.sequence);
}

template <typename Archive> void field(Archive &a, Property &v) {
    fields(a, v.name, v.value);
}

template <typename Archive> void field(Archive &a, Event &v) {
    fields(a, v.sequence, v.time_ns);
    a.bytes(std::as_writable_bytes(std::span(v.provider)));
    fields(a, v.header_pid, v.header_tid, v.cpu, v.event_id, v.payload_bytes,
           v.version, v.opcode, v.level, v.profile_state,
           v.sample.instruction_pointer, v.sample.thread_id, v.first_property,
           v.property_count, v.payload_state, v.lifecycle, v.sample_ticks);
    require(v.profile_state <= ProfileState::decoded &&
                v.payload_state <= PayloadState::specialized,
            "INDEX_INVALID: unknown event state");
}

template <typename Archive> void field(Archive &a, LifetimeRecord &v) {
    fields(a, v.time, v.process_key, v.pid, v.tid, v.kind, v.transition,
           v.image);
    require(v.kind <= EntityKind::thread && v.transition >= Transition::start &&
                v.transition <= Transition::rundown_end,
            "INDEX_INVALID: unknown process or thread transition");
}

template <typename Archive> void field(Archive &a, ImageRecord &v) {
    fields(a, v.time, v.base, v.size, v.pid, v.checksum, v.timestamp,
           v.transition, v.path);
    require(v.base != 0 && v.size <= unknown_time - v.base &&
                v.transition >= Transition::start &&
                v.transition <= Transition::rundown_end,
            "INDEX_INVALID: malformed image range or transition");
}

template <typename Archive, typename T>
void sequence(Archive &archive, std::vector<T> &items,
              std::uint64_t maximum = default_store_bytes) {
    std::uint64_t count = items.size();
    field(archive, count);
    require(count <= maximum, "INDEX_INVALID: too many section records");
    if constexpr (Archive::reading) {
        archive.allocate(count, sizeof(T));
        items.resize(static_cast<std::size_t>(count));
    }
    for (auto &item : items) {
        field(archive, item);
    }
}

template <typename Archive> void field(Archive &a, StackWalkRecord &v) {
    fields(a, v.key.ticks, v.key.tid, v.key.cpu, v.pid, v.evidence, v.cache_key,
           v.arrival_ticks, v.kernel);
    sequence(a, v.frames, 192);
}

template <typename Archive> void field(Archive &a, StackDefinition &v) {
    fields(a, v.cache_key, v.arrival_ticks, v.evidence);
    sequence(a, v.frames, 192);
}

template <typename Archive> void field(Archive &a, ScheduleSwitch &v) {
    fields(a, v.time, v.threads.incoming, v.threads.outgoing, v.cpu);
}

template <typename Archive> void field(Archive &a, ReadyNotice &v) {
    fields(a, v.time, v.tid, v.flags);
}

template <typename Archive> void field(Archive &a, DiskRecord &v) {
    fields(a, v.time, v.irp, v.disk, v.bytes, v.tid, v.cpu, v.opcode);
}

template <typename Archive> void field(Archive &a, FileRecord &v) {
    fields(a, v.time, v.key, v.object, v.extra, v.value, v.tid, v.path, v.cpu,
           v.opcode);
}

template <typename Archive>
void event_sequence(Archive &archive, RecordStore<Event> &events,
                    std::size_t resident_limit) {
    std::uint64_t count = events.size();
    field(archive, count);
    const bool disk = events.backing() == EventBacking::disk;
    const auto limit = disk ? disk_event_bytes / sizeof(Event) : resident_limit;
    require(count <= limit,
            "BUDGET_EXCEEDED: index event count exceeds storage limit");
    if constexpr (Archive::reading) {
        constexpr std::size_t event_wire_bytes = 78;
        require(count <= archive.remaining() / event_wire_bytes,
                "INDEX_INVALID: truncated event section");
        if (!disk) {
            archive.allocate(count, sizeof(Event));
        }
        events.resize(static_cast<std::size_t>(count));
    }
    for (auto &event : events.view()) {
        field(archive, event);
    }
}

template <typename Archive>
void capture(Archive &a, CaptureInput &input, unsigned version) {
    auto &m = input.metadata;
    fields(a, m.start_filetime, m.duration_ns, m.cpu_count, m.pointer_size,
           m.buffers_read, m.buffers_lost, m.events_lost, m.metadata_records,
           m.lifecycle_budget_exceeded, m.raw_clock_hz, m.stack_walks,
           m.malformed_walks, m.stack_references, m.stack_definitions,
           m.malformed_cache_records, m.stack_budget_exceeded, m.image_records,
           m.unsupported_images, m.image_budget_exceeded);
    std::uint64_t stack_remaining = input.stack_remaining;
    field(a, stack_remaining);
    require(stack_remaining <= default_store_bytes / 16,
            "INDEX_INVALID: stack budget exceeds the reader limit");
    input.stack_remaining = static_cast<std::size_t>(stack_remaining);
    constexpr auto property_budget = default_store_bytes / 4;
    constexpr auto lifecycle_budget = default_store_bytes / 32;
    constexpr auto stack_budget = default_store_bytes / 16;
    constexpr auto image_budget = default_store_bytes / 8;
    constexpr auto scheduler_budget = default_store_bytes / 16;
    constexpr auto ready_budget = default_store_bytes / 16;
    constexpr auto event_budget = default_store_bytes - property_budget -
                                  lifecycle_budget - stack_budget -
                                  image_budget;
    if (version >= 2) {
        field(a, input.scheduler.seen);
        sequence(a, input.scheduler.switches,
                 scheduler_budget / scheduler_record_cost);
    }
    if (version >= 3) {
        for (auto &entry : input.scheduler.switches) {
            fields(a, entry.threads.outgoing_state, entry.threads.wait_reason);
        }
        field(a, input.scheduler.ready_seen);
        sequence(a, input.scheduler.ready, ready_budget / ready_record_cost);
    }
    if (version >= 4) {
        field(a, input.disk.seen);
        sequence(a, input.disk.records,
                 disk_analysis_budget / disk_record_cost);
    }
    std::size_t file_bytes = 0;
    if (version >= 5) {
        fields(a, input.files.seen, input.files.requests,
               input.files.paths_omitted);
        sequence(a, input.files.records, file_record_limit);
        sequence(a, input.files.paths,
                 file_path_budget / (2 * sizeof(std::string)));
        for (const auto &path : input.files.paths) {
            file_bytes += path.size() + 2 * sizeof(std::string);
            require(file_bytes <= file_path_budget,
                    "INDEX_INVALID: file path budget exceeded");
        }
        file_bytes += 2 * sizeof(FileRecord) * input.files.records.size();
    }
    const auto event_bytes =
        event_budget -
        (input.scheduler.switches.empty() ? 0 : scheduler_budget) -
        (input.scheduler.has_ready_evidence() ? ready_budget : 0) -
        input.disk.records.size() * disk_record_cost - file_bytes;
    sequence(a, input.properties.names, property_budget / sizeof(std::string));
    sequence(a, input.properties.values, property_budget / sizeof(Property));
    event_sequence(a, input.events,
                   event_bytes / (sizeof(Event) + sizeof(std::size_t)));
    sequence(a, input.lifecycle,
             lifecycle_budget / (3 * sizeof(LifetimeRecord) + 64));
    sequence(a, input.walks,
             stack_budget / (3 * sizeof(StackWalkRecord) + 256));
    sequence(a, input.definitions,
             stack_budget / (3 * sizeof(StackDefinition) + 256));
    sequence(a, input.images,
             image_budget / (3 * sizeof(ImageRecord) + sizeof(Module) + 80));
}

void validate(const CaptureInput &input) {
    std::uint64_t sequence = 0;
    const auto prop_count = input.properties.values.size();
    for (const auto &event : input.events.view()) {
        require(
            event.sequence == ++sequence &&
                event.first_property <= prop_count &&
                event.property_count <= prop_count - event.first_property,
            "INDEX_INVALID: event sequence or property reference is invalid");
    }
    for (const auto &property : input.properties.values) {
        require(property.name < input.properties.names.size(),
                "INDEX_INVALID: property name reference is invalid");
    }
    const auto valid_event = [&](std::uint64_t value) {
        return value != 0 && value <= sequence;
    };
    for (const auto &record : input.lifecycle) {
        require(valid_event(record.time.sequence),
                "INDEX_INVALID: lifecycle evidence is invalid");
    }
    for (const auto &record : input.images) {
        require(valid_event(record.time.sequence),
                "INDEX_INVALID: image evidence is invalid");
    }
    for (const auto &record : input.walks) {
        require(valid_event(record.evidence),
                "INDEX_INVALID: stack evidence is invalid");
    }
    for (const auto &record : input.definitions) {
        require(valid_event(record.evidence),
                "INDEX_INVALID: definition evidence is invalid");
    }
    require(input.scheduler.switches.size() <= input.scheduler.seen &&
                input.scheduler.seen <= sequence,
            "INDEX_INVALID: scheduler counts are invalid");
    std::uint64_t previous_switch = 0;
    for (const auto &record : input.scheduler.switches) {
        require(valid_event(record.time.sequence) &&
                    record.time.sequence > previous_switch,
                "INDEX_INVALID: scheduler evidence is invalid");
        previous_switch = record.time.sequence;
        const auto &event = input.events.view()[previous_switch - 1];
        require(event.opcode == 36 && event.time_ns == record.time.ns &&
                    event.cpu == record.cpu,
                "INDEX_INVALID: scheduler evidence does not match its header");
    }
    require(input.scheduler.ready.size() <= input.scheduler.ready_seen &&
                input.scheduler.ready_seen <= sequence - input.scheduler.seen,
            "INDEX_INVALID: ReadyThread counts are invalid");
    std::uint64_t previous_ready = 0;
    for (const auto &record : input.scheduler.ready) {
        require(valid_event(record.time.sequence) &&
                    record.time.sequence > previous_ready,
                "INDEX_INVALID: ReadyThread evidence is invalid");
        previous_ready = record.time.sequence;
        const auto &event = input.events.view()[previous_ready - 1];
        require(
            event.opcode == 50 && event.time_ns == record.time.ns,
            "INDEX_INVALID: ReadyThread evidence does not match its header");
    }
    require(input.disk.records.size() <= input.disk.seen &&
                input.disk.seen <= sequence - input.scheduler.seen -
                                       input.scheduler.ready_seen,
            "INDEX_INVALID: disk event counts are invalid");
    std::uint64_t previous_disk = 0;
    for (const auto &record : input.disk.records) {
        require(valid_event(record.time.sequence) &&
                    record.time.sequence > previous_disk,
                "INDEX_INVALID: disk evidence is invalid");
        previous_disk = record.time.sequence;
        const auto &event = input.events.view()[previous_disk - 1];
        require(DiskIndex::is_candidate(event) &&
                    event.opcode == record.opcode &&
                    event.time_ns == record.time.ns && event.cpu == record.cpu,
                "INDEX_INVALID: disk evidence does not match its header");
    }
    require(input.files.records.size() <= input.files.seen &&
                input.files.requests <= input.files.seen &&
                input.files.paths_omitted <= input.files.seen &&
                input.files.seen <= sequence - input.scheduler.seen -
                                        input.scheduler.ready_seen -
                                        input.disk.seen,
            "INDEX_INVALID: file event counts are invalid");
    std::uint64_t previous_file = 0;
    std::uint64_t retained_requests = 0;
    for (const auto &record : input.files.records) {
        require(valid_event(record.time.sequence) &&
                    record.time.sequence > previous_file &&
                    record.path <= input.files.paths.size(),
                "INDEX_INVALID: file evidence or path reference is invalid");
        previous_file = record.time.sequence;
        const auto &event = input.events.view()[previous_file - 1];
        retained_requests += record.opcode == 67 || record.opcode == 68;
        require(is_file_record(event) && event.opcode == record.opcode &&
                    event.time_ns == record.time.ns && event.cpu == record.cpu,
                "INDEX_INVALID: file evidence does not match its header");
    }
    require(retained_requests <= input.files.requests,
            "INDEX_INVALID: retained file request count is invalid");
}

class Stage {
  public:
    explicit Stage(const fs::path &parent) {
        std::random_device random;
        for (int attempt = 0; attempt < 8; ++attempt) {
            directory = parent / ("etl2md-index-" + std::to_string(random()));
            temporary = directory / "capture.tmp";
            if (fs::create_directory(directory)) {
                return;
            }
        }
        throw std::runtime_error(
            "INDEX_IO: could not reserve index staging directory");
    }
    ~Stage() {
        std::error_code ignored;
        fs::remove(temporary, ignored);
        fs::remove(directory, ignored);
    }
    Stage(const Stage &) = delete;
    Stage &operator=(const Stage &) = delete;

    const fs::path &file() const noexcept { return temporary; }

  private:
    fs::path directory;
    fs::path temporary;
};

} // namespace

Result<void> index_etl(const fs::path &source, const fs::path &destination,
                       std::stop_token stop, EventBacking backing) {
    try {
        const auto target = fs::absolute(destination);
        require(!fs::exists(target),
                "INDEX_EXISTS: destination must be a new file");
        auto checksum = fingerprint(source, stop);
        auto input = read_etl(source, default_store_bytes, stop,
                              SchemaCache::reuse, backing);
        if (!input) {
            return std::unexpected(std::move(input.error()));
        }
        require(fingerprint(source, stop) == checksum,
                "INPUT_CHANGED: ETL fingerprint changed during indexing");
        Stage stage(fs::canonical(target.parent_path()));
        const auto &temporary = stage.file();
        {
            Writer writer(temporary, stop);
            const unsigned version = input->files.requests != 0              ? 5
                                     : input->disk.seen != 0                 ? 4
                                     : input->scheduler.has_ready_evidence() ? 3
                                     : input->scheduler.seen != 0 ? 2
                                                                  : 1;
            auto header = version == 5   ? file_magic
                          : version == 4 ? disk_magic
                          : version == 3 ? ready_magic
                          : version == 2 ? scheduler_magic
                                         : magic;
            writer.bytes(std::as_writable_bytes(std::span(header)));
            writer.bytes(checksum);
            capture(writer, *input, version);
            writer.finish();
        }
        cancelled(stop);
        require(
            MoveFileExW(temporary.c_str(), target.c_str(),
                        MOVEFILE_WRITE_THROUGH) != 0,
            "INDEX_IO: could not publish the index without replacing a file");
        return {};
    } catch (const std::exception &error) {
        return std::unexpected(error.what());
    }
}

Result<CaptureSnapshot> open_index(const fs::path &path, const fs::path &source,
                                   std::stop_token stop, EventBacking backing) {
    try {
        cancelled(stop);
        require(fs::is_regular_file(path),
                "INDEX_IO: expected a regular index file");
        Reader reader(path, stop);
        std::array<char, magic.size()> signature{};
        reader.bytes(std::as_writable_bytes(std::span(signature)));
        const unsigned version = signature == file_magic        ? 5
                                 : signature == disk_magic      ? 4
                                 : signature == ready_magic     ? 3
                                 : signature == scheduler_magic ? 2
                                 : signature == magic           ? 1
                                                                : 0;
        require(version != 0, "INDEX_INVALID: unsupported index format");
        Sha256 checksum{};
        reader.bytes(checksum);
        if (!source.empty()) {
            require(
                fingerprint(source, stop) == checksum,
                "INDEX_STALE: source ETL does not match the indexed capture");
        }
        CaptureInput input{};
        input.events = RecordStore<Event>(backing);
        capture(reader, input, version);
        reader.finish();
        validate(input);
        cancelled(stop);
        return CaptureSnapshot(std::move(input), stop);
    } catch (const std::exception &error) {
        return std::unexpected(error.what());
    }
}

} // namespace etl2md
