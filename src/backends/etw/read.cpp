#include "etl2md/capture.hpp"
#include "tdh_decode.hpp"

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <evntrace.h>

#include <evntcons.h>

#include <algorithm>
#include <exception>
#include <utility>

namespace etl2md {
namespace {

// EventTraceGuid identifies ETW's own log header and metadata.
constexpr GUID trace_metadata{0x68fdd900,
                              0x4a3e,
                              0x11d1,
                              {0x84, 0xf4, 0x00, 0x00, 0xf8, 0x04, 0x64, 0xe3}};
constexpr GUID perf_info{0xce1dbfb4,
                         0x137e,
                         0x4da6,
                         {0x87, 0xb0, 0x3f, 0x59, 0xaa, 0x10, 0x2c, 0xbc}};
constexpr unsigned sample_profile_opcode = 46;
constexpr unsigned cswitch_opcode = 36;
constexpr unsigned ready_thread_opcode = 50;
constexpr GUID image_provider{0x2cb15d1d,
                              0x5fc1,
                              0x11d2,
                              {0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x11, 0xf5, 0x18}};
constexpr GUID stack_provider{0xdef2fe46,
                              0x7bd6,
                              0x4b80,
                              {0xbd, 0x94, 0xf5, 0x7f, 0xe2, 0x0d, 0x0c, 0xe3}};
constexpr unsigned stack_walk_opcode = 32;
constexpr unsigned stack_key_delete = 35;
constexpr unsigned stack_key_rundown = 36;
constexpr unsigned stack_key_kernel = 37;
constexpr unsigned stack_key_user = 38;
constexpr unsigned clock_qpc = 1;
constexpr unsigned clock_filetime = 2;
constexpr std::uint64_t filetime_frequency = 10'000'000;
constexpr GUID process_provider{
    0x3d6fa8d0,
    0xfe05,
    0x11d0,
    {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
constexpr GUID thread_provider{
    0x3d6fa8d1,
    0xfe05,
    0x11d0,
    {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};

} // namespace

ProviderId normalize_guid(const GUID &guid) {
    return {static_cast<std::uint8_t>(guid.Data1 >> 24),
            static_cast<std::uint8_t>(guid.Data1 >> 16),
            static_cast<std::uint8_t>(guid.Data1 >> 8),
            static_cast<std::uint8_t>(guid.Data1),
            static_cast<std::uint8_t>(guid.Data2 >> 8),
            static_cast<std::uint8_t>(guid.Data2),
            static_cast<std::uint8_t>(guid.Data3 >> 8),
            static_cast<std::uint8_t>(guid.Data3),
            guid.Data4[0],
            guid.Data4[1],
            guid.Data4[2],
            guid.Data4[3],
            guid.Data4[4],
            guid.Data4[5],
            guid.Data4[6],
            guid.Data4[7]};
}

namespace {

struct Trace {
    TRACEHANDLE handle{INVALID_PROCESSTRACE_HANDLE};
    ~Trace() { close(); }
    void close() {
        if (handle != INVALID_PROCESSTRACE_HANDLE) {
            CloseTrace(handle);
            handle = INVALID_PROCESSTRACE_HANDLE;
        }
    }
};

struct ReadState {
    RecordStore<Event> events;
    TdhDecoder decoder;
    std::vector<LifetimeRecord> lifecycle;
    std::vector<StackWalkRecord> walks;
    std::vector<StackDefinition> definitions;
    std::vector<ImageRecord> images;
    SchedulerInput scheduler;
    DiskInput disk;
    FileInput files;
    std::size_t limit;
    std::size_t lifecycle_remaining;
    std::size_t stack_remaining;
    std::size_t image_remaining;
    std::size_t scheduler_budget;
    std::size_t ready_budget;
    std::size_t disk_budget;
    bool disk_retention_limited{};
    bool file_retention_limited{};
    std::size_t file_path_remaining;
    bool ready_budget_reserved{};
    std::stop_token stop;
    std::int64_t origin{};
    std::uint32_t metadata_records{};
    std::uint32_t buffers_read{};
    std::uint32_t stack_walks{};
    std::uint32_t malformed_walks{};
    std::uint32_t stack_references{};
    std::uint32_t stack_definitions{};
    std::uint32_t malformed_cache_records{};
    std::uint32_t image_records{};
    std::uint32_t unsupported_images{};
    std::uint64_t raw_frequency{};
    std::optional<std::int64_t> raw_origin;
    bool missing_anchor{};
    bool stack_over_budget{};
    bool image_over_budget{};
    bool over_budget{};
    bool lifecycle_over_budget{};
    std::exception_ptr error;
};

void reserve_analysis_budget(ReadState &state, std::size_t &budget) {
    if (state.events.backing() == EventBacking::memory) {
        constexpr auto header_cost = sizeof(Event) + sizeof(std::size_t);
        const auto reserve = (budget + header_cost - 1) / header_cost;
        if (reserve > state.limit - state.events.capacity() ||
            state.events.size() >= state.limit - reserve) {
            budget = 0;
        } else {
            state.limit -= reserve;
        }
    }
}

void reserve_ready_budget(ReadState &state) {
    if (!state.ready_budget_reserved) {
        reserve_analysis_budget(state, state.ready_budget);
        state.ready_budget_reserved = true;
    }
}

void retain_disk_record(ReadState &state, DiskRecord record) {
    ++state.disk.seen;
    auto &records = state.disk.records;
    const auto limit = state.disk_budget / disk_record_cost;
    if (state.disk_retention_limited || records.size() == limit) {
        return;
    }
    if (records.size() == records.capacity()) {
        const auto capacity = std::min(
            limit, std::max(disk_initial_capacity, records.capacity() * 2));
        auto additional = (capacity - records.capacity()) * disk_record_cost;
        reserve_analysis_budget(state, additional);
        if (additional == 0) {
            state.disk_retention_limited = true;
            return;
        }
        records.reserve(capacity);
    }
    records.push_back(record);
}

void retain_file_record(ReadState &state, const Event &event,
                        std::span<const std::byte> payload,
                        unsigned pointer_bytes) {
    auto &files = state.files;
    ++files.seen;
    files.requests += event.opcode == 67 || event.opcode == 68;
    auto &records = files.records;
    if (state.file_retention_limited || records.size() == file_record_limit) {
        return;
    }
    if (records.size() == records.capacity()) {
        const auto capacity =
            std::min(file_record_limit,
                     std::max(std::size_t{256}, records.capacity() * 2));
        auto additional =
            (capacity - records.capacity()) * 2 * sizeof(FileRecord);
        reserve_analysis_budget(state, additional);
        if (additional == 0) {
            state.file_retention_limited = true;
            return;
        }
        records.reserve(capacity);
    }
    std::span<const std::byte> path;
    auto record = decode_file_record(event, payload, pointer_bytes, path);
    if (!path.empty() && record.opcode != 35 && record.key != 0) {
        if (state.file_path_remaining != 0) {
            auto name = utf16_payload_text(path);
            const auto cost = name.size() + 2 * sizeof(std::string);
            if (!name.empty() && name.size() <= 4096 &&
                cost <= state.file_path_remaining) {
                auto reservation = cost;
                reserve_analysis_budget(state, reservation);
                if (reservation != 0) {
                    state.file_path_remaining -= cost;
                    files.paths.push_back(std::move(name));
                    record.path =
                        static_cast<std::uint32_t>(files.paths.size());
                }
            }
        }
        files.paths_omitted += record.path == 0;
    }
    records.push_back(record);
}

template <typename Record>
void retain_analysis_record(std::vector<Record> &records, std::size_t budget,
                            std::size_t record_cost, Record record) {
    const auto limit = budget / record_cost;
    if (records.size() == limit) {
        return;
    }
    if (records.size() == records.capacity()) {
        records.reserve(std::min(
            limit, std::max(std::size_t{256}, records.capacity() * 2)));
    }
    records.push_back(record);
}

void retain_image(ReadState &state, const Event &event,
                  std::span<const std::byte> payload, unsigned pointer_bytes) {
    ++state.image_records;
    if (state.image_over_budget) {
        return;
    }
    auto image = decode_image_prefix(payload, event.version, event.opcode,
                                     pointer_bytes);
    if (!image || event.time_ns == unknown_time) {
        ++state.unsupported_images;
        return;
    }
    image->path = utf16_payload_text(payload);
    image->time = {event.time_ns, event.sequence};
    const auto cost =
        3 * sizeof(ImageRecord) + sizeof(Module) + 80 + 2 * image->path.size();
    if (cost > state.image_remaining) {
        state.images.clear();
        state.image_over_budget = true;
        return;
    }
    state.image_remaining -= cost;
    state.images.push_back(std::move(*image));
}

template <typename Record>
void retain_stack_record(ReadState &state, std::vector<Record> &target,
                         Record record) {
    const auto cost = 3 * sizeof(Record) + 256 +
                      2 * sizeof(std::uint64_t) * record.frames.size();
    if (cost > state.stack_remaining) {
        state.walks.clear();
        state.definitions.clear();
        state.stack_over_budget = true;
        return;
    }
    state.stack_remaining -= cost;
    target.push_back(std::move(record));
}

void retain_stack_evidence(ReadState &state, const Event &event,
                           std::span<const std::byte> payload,
                           unsigned pointer_bytes, std::int64_t timestamp) {
    const auto opcode = event.opcode;
    const bool can_decode =
        state.raw_origin && timestamp > 0 && !state.stack_over_budget;
    if (opcode == stack_walk_opcode || opcode == stack_key_kernel ||
        opcode == stack_key_user) {
        const bool inline_walk = opcode == stack_walk_opcode;
        ++(inline_walk ? state.stack_walks : state.stack_references);
        if (!can_decode) {
            return;
        }
        auto walk =
            inline_walk
                ? decode_stack_walk(payload, event.version, pointer_bytes)
                : decode_stack_reference(payload, event.version, pointer_bytes,
                                         opcode == stack_key_kernel);
        if (!walk) {
            ++(inline_walk ? state.malformed_walks
                           : state.malformed_cache_records);
            return;
        }
        walk->key.cpu = event.cpu;
        walk->evidence = event.sequence;
        if (!inline_walk) {
            walk->arrival_ticks = static_cast<std::uint64_t>(timestamp);
        }
        retain_stack_record(state, state.walks, std::move(*walk));
    } else if (opcode == stack_key_delete || opcode == stack_key_rundown) {
        ++state.stack_definitions;
        if (!can_decode) {
            return;
        }
        auto definition =
            decode_stack_definition(payload, event.version, pointer_bytes);
        state.malformed_cache_records +=
            !definition || definition->frames.empty();
        if (definition) {
            definition->arrival_ticks = static_cast<std::uint64_t>(timestamp);
            definition->evidence = event.sequence;
            retain_stack_record(state, state.definitions,
                                std::move(*definition));
        }
    }
}

void WINAPI on_event(EVENT_RECORD *record) noexcept {
    auto &state = *static_cast<ReadState *>(record->UserContext);
    if (state.error || state.over_budget || state.missing_anchor ||
        state.stop.stop_requested()) {
        return;
    }
    try {
        const auto &header = record->EventHeader;
        const auto &descriptor = header.EventDescriptor;
        if (IsEqualGUID(header.ProviderId, trace_metadata)) {
            ++state.metadata_records;
            if (state.raw_frequency && !state.raw_origin &&
                descriptor.Opcode == 0 && header.TimeStamp.QuadPart >= 0) {
                state.raw_origin = header.TimeStamp.QuadPart;
            }
            return;
        }
        if (state.raw_frequency && !state.raw_origin) {
            state.missing_anchor = true;
            return;
        }
        if (state.events.size() == state.limit) {
            state.over_budget = true;
            return;
        }
        if (state.events.size() == state.events.capacity()) {
            const auto capacity = state.events.capacity();
            state.events.reserve(
                capacity == 0
                    ? std::min(state.limit, std::size_t{4096})
                    : capacity + std::min(capacity, state.limit - capacity));
        }
        const auto cpu = (header.Flags & EVENT_HEADER_FLAG_PROCESSOR_INDEX) != 0
                             ? record->BufferContext.ProcessorIndex
                             : record->BufferContext.ProcessorNumber;
        Event event{
            .sequence = state.events.size() + 1,
            .time_ns =
                state.raw_origin
                    ? relative_counter_ns(header.TimeStamp.QuadPart,
                                          *state.raw_origin,
                                          state.raw_frequency)
                    : relative_ns(header.TimeStamp.QuadPart, state.origin),
            .provider = normalize_guid(header.ProviderId),
            .header_pid = header.ProcessId,
            .header_tid = header.ThreadId,
            .cpu = static_cast<std::uint16_t>(cpu),
            .event_id = descriptor.Id,
            .payload_bytes = record->UserDataLength,
            .version = descriptor.Version,
            .opcode = descriptor.Opcode,
            .level = descriptor.Level,
        };
        const bool classic =
            (header.Flags & EVENT_HEADER_FLAG_CLASSIC_HEADER) != 0;
        const bool x86 = (header.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
        const bool x64 = (header.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
        const auto pointer_bytes = x86 == x64 ? 0U : x86 ? 4U : 8U;
        const auto payload =
            record->UserData
                ? std::span(static_cast<const std::byte *>(record->UserData),
                            record->UserDataLength)
                : std::span<const std::byte>{};
        if (descriptor.Opcode == sample_profile_opcode && classic &&
            IsEqualGUID(header.ProviderId, perf_info)) {
            event.profile_state = ProfileState::unsupported;
            if (!payload.empty() && pointer_bytes != 0) {
                const auto sample = decode_profile_sample(
                    payload, pointer_bytes, descriptor.Version);
                if (sample) {
                    event.sample = *sample;
                    event.profile_state = ProfileState::decoded;
                    event.payload_state = PayloadState::specialized;
                    if (state.raw_origin && event.time_ns != unknown_time) {
                        event.sample_ticks = static_cast<std::uint64_t>(
                            header.TimeStamp.QuadPart);
                    }
                }
            }
        } else {
            state.decoder.decode(*record, event);
        }
        if (classic && descriptor.Opcode == cswitch_opcode &&
            IsEqualGUID(header.ProviderId, thread_provider)) {
            if (state.scheduler.seen++ == 0) {
                reserve_analysis_budget(state, state.scheduler_budget);
            }
            const auto threads = decode_cswitch(payload, event.version);
            retain_analysis_record(
                state.scheduler.switches, state.scheduler_budget,
                scheduler_record_cost,
                {{event.time_ns, event.sequence}, threads, event.cpu});
            if (threads.leaves_ready() && !state.scheduler.switches.empty() &&
                state.scheduler.switches.back().time.sequence ==
                    event.sequence) {
                reserve_ready_budget(state);
            }
        }
        if (classic && descriptor.Opcode == ready_thread_opcode &&
            IsEqualGUID(header.ProviderId, thread_provider)) {
            reserve_ready_budget(state);
            ++state.scheduler.ready_seen;
            retain_analysis_record(
                state.scheduler.ready, state.ready_budget, ready_record_cost,
                decode_ready_thread(payload, event.version,
                                    {event.time_ns, event.sequence}));
        }
        if (classic && DiskIndex::is_candidate(event)) {
            retain_disk_record(
                state, decode_disk_record(event, payload, pointer_bytes));
        }
        if (classic && is_file_record(event)) {
            retain_file_record(state, event, payload, pointer_bytes);
        }
        if (classic && IsEqualGUID(header.ProviderId, stack_provider)) {
            retain_stack_evidence(state, event, payload, pointer_bytes,
                                  header.TimeStamp.QuadPart);
        }
        if (classic &&
            (event.opcode == 10 || (event.opcode >= 2 && event.opcode <= 4)) &&
            IsEqualGUID(header.ProviderId, image_provider)) {
            retain_image(state, event, payload, pointer_bytes);
        }
        if (classic && descriptor.Opcode >= 1 && descriptor.Opcode <= 4) {
            const bool process =
                IsEqualGUID(header.ProviderId, process_provider);
            event.lifecycle =
                process || IsEqualGUID(header.ProviderId, thread_provider);
            if (event.lifecycle && !state.lifecycle_over_budget) {
                auto entry = decode_lifetime_prefix(
                    process ? EntityKind::process : EntityKind::thread,
                    descriptor.Version, descriptor.Opcode, pointer_bytes,
                    payload);
                if (entry && event.time_ns != unknown_time) {
                    entry->time = {event.time_ns, event.sequence};
                    if (process && entry->transition != Transition::end) {
                        entry->image = process_image_name(*record);
                    }
                    const auto cost = 3 * sizeof(LifetimeRecord) + 64 +
                                      2 * entry->image.size();
                    if (cost > state.lifecycle_remaining) {
                        state.lifecycle.clear();
                        state.lifecycle_over_budget = true;
                    } else {
                        state.lifecycle_remaining -= cost;
                        state.lifecycle.push_back(std::move(*entry));
                    }
                }
            }
        }
        state.events.push_back(event);
    } catch (...) {
        state.error = std::current_exception();
    }
}

ULONG WINAPI on_buffer(EVENT_TRACE_LOGFILEW *log) noexcept {
    auto &state = *static_cast<ReadState *>(log->Context);
    ++state.buffers_read;
    return !state.error && !state.over_budget && !state.missing_anchor &&
           !state.stop.stop_requested();
}

} // namespace

Result<CaptureInput> read_etl(const std::filesystem::path &path,
                              std::size_t max_store_bytes, std::stop_token stop,
                              SchemaCache schema_cache, EventBacking backing) {
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: ETL read cancelled");
    }
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) {
        return std::unexpected("INPUT_ERROR: expected a readable ETL file");
    }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) {
        return std::unexpected("INPUT_ERROR: cannot read ETL file size");
    }
    const auto modified = std::filesystem::last_write_time(path, ec);
    if (ec) {
        return std::unexpected("INPUT_ERROR: cannot read ETL file timestamp");
    }

    const auto property_budget = max_store_bytes / 4;
    const auto lifecycle_budget = max_store_bytes / 32;
    const auto stack_budget = max_store_bytes / 16;
    const auto image_budget = max_store_bytes / 8;
    const auto event_limit =
        backing == EventBacking::disk
            ? disk_event_bytes / sizeof(Event)
            : (max_store_bytes - property_budget - lifecycle_budget -
               stack_budget - image_budget) /
                  (sizeof(Event) + sizeof(std::size_t));
    ReadState state{
        .events = RecordStore<Event>{backing},
        .decoder = TdhDecoder(property_budget, schema_cache),
        .lifecycle = {},
        .walks = {},
        .definitions = {},
        .images = {},
        .scheduler = {},
        .disk = {},
        .files = {},
        .limit = event_limit,
        .lifecycle_remaining = lifecycle_budget,
        .stack_remaining = stack_budget,
        .image_remaining = image_budget,
        .scheduler_budget = max_store_bytes / 16,
        .ready_budget = max_store_bytes / 16,
        .disk_budget = std::min(max_store_bytes / 32, disk_analysis_budget),
        .file_path_remaining = std::min(
            max_store_bytes / 128, static_cast<std::size_t>(file_path_budget)),
        .stop = stop,
        .raw_origin = {},
        .error = {}};
    auto name = path.wstring();
    EVENT_TRACE_LOGFILEW log{};
    Trace trace;
    const auto open = [&](bool raw) {
        trace.close();
        log = {};
        log.LogFileName = name.data();
        log.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD |
                               (raw ? PROCESS_TRACE_MODE_RAW_TIMESTAMP : 0);
        log.Context = &state;
        log.EventRecordCallback = on_event;
        log.BufferCallback = on_buffer;
        trace.handle = OpenTraceW(&log);
        state.origin = log.LogfileHeader.StartTime.QuadPart;
        return trace.handle != INVALID_PROCESSTRACE_HANDLE;
    };
    if (!open(true)) {
        return std::unexpected("INPUT_ERROR: OpenTraceW failed (" +
                               std::to_string(GetLastError()) + ")");
    }
    const auto clock = log.LogfileHeader.ReservedFlags;
    const auto frequency = log.LogfileHeader.PerfFreq.QuadPart;
    if (clock == clock_qpc && frequency > 0 &&
        static_cast<std::uint64_t>(frequency) <= unknown_time / 1'000'000'000) {
        state.raw_frequency = static_cast<std::uint64_t>(frequency);
    } else if (clock == clock_filetime && state.origin > 0) {
        state.raw_frequency = filetime_frequency;
        state.raw_origin = state.origin;
    } else if (!open(false)) {
        return std::unexpected(
            "INPUT_ERROR: could not open ETL with converted timestamps");
    }
    auto status = ProcessTrace(&trace.handle, 1, nullptr, nullptr);
    if (state.missing_anchor && !stop.stop_requested()) {
        state.missing_anchor = false;
        state.raw_frequency = 0;
        state.raw_origin.reset();
        state.buffers_read = 0;
        state.metadata_records = 0;
        if (!open(false)) {
            return std::unexpected(
                "INPUT_ERROR: could not reopen ETL with converted timestamps");
        }
        status = ProcessTrace(&trace.handle, 1, nullptr, nullptr);
    }
    const auto &header = log.LogfileHeader;
    if (state.error) {
        std::rethrow_exception(state.error);
    }
    if (state.over_budget) {
        return std::unexpected(
            "BUDGET_EXCEEDED: could not retain ETL event headers");
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: ETL read cancelled");
    }
    if (status != ERROR_SUCCESS) {
        return std::unexpected("INPUT_ERROR: ProcessTrace failed (" +
                               std::to_string(status) + ")");
    }
    if (std::filesystem::file_size(path, ec) != size || ec ||
        std::filesystem::last_write_time(path, ec) != modified || ec) {
        return std::unexpected("INPUT_CHANGED: ETL changed during ingestion");
    }
    state.scheduler.ready_budget = state.ready_budget;
    return CaptureInput{
        {.start_filetime =
             state.origin > 0 ? static_cast<std::uint64_t>(state.origin) : 0,
         .duration_ns = relative_ns(header.EndTime.QuadPart, state.origin),
         .cpu_count = header.NumberOfProcessors,
         .pointer_size = header.PointerSize,
         .buffers_read = state.buffers_read,
         .buffers_lost = header.BuffersLost,
         .events_lost = header.EventsLost,
         .metadata_records = state.metadata_records,
         .lifecycle_budget_exceeded = state.lifecycle_over_budget,
         .raw_clock_hz = state.raw_origin ? state.raw_frequency : 0,
         .stack_walks = state.stack_walks,
         .malformed_walks = state.malformed_walks,
         .stack_references = state.stack_references,
         .stack_definitions = state.stack_definitions,
         .malformed_cache_records = state.malformed_cache_records,
         .stack_budget_exceeded = state.stack_over_budget,
         .image_records = state.image_records,
         .unsupported_images = state.unsupported_images,
         .image_budget_exceeded = state.image_over_budget},
        std::move(state.events),
        state.decoder.take_properties(),
        std::move(state.lifecycle),
        std::move(state.walks),
        std::move(state.definitions),
        state.stack_remaining,
        std::move(state.images),
        std::move(state.scheduler),
        std::move(state.disk),
        std::move(state.files),
    };
}

} // namespace etl2md
