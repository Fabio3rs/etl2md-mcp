#include "read.hpp"
#include "elf.hpp"
#include "trace_format.hpp"
#include "wire.hpp"

#include <algorithm>
#include <bit>
#include <fstream>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>

namespace etl2md {
namespace {
using perf_wire::Bytes;
using perf_wire::require;

// On-disk perf_header and Linux's perf_event UAPI, independent of host headers.
constexpr std::string_view little_magic = "PERFILE2";
constexpr std::string_view big_magic = "2ELIFREP";
constexpr std::size_t file_header_bytes = 104;
constexpr std::size_t record_header_bytes = 8;
constexpr std::size_t max_metadata_bytes = 16uz * 1024 * 1024;
constexpr std::uint64_t ip_bit = 1, tid_bit = 1 << 1, time_bit = 1 << 2,
                        addr_bit = 1 << 3, read_bit = 1 << 4,
                        chain_bit = 1 << 5, id_bit = 1 << 6, cpu_bit = 1 << 7,
                        period_bit = 1 << 8, stream_bit = 1 << 9,
                        raw_bit = 1 << 10, identifier_bit = 1 << 16;
constexpr auto trailer_bits =
    tid_bit | time_bit | id_bit | stream_bit | cpu_bit | identifier_bit;
constexpr std::uint16_t missing_cpu = UINT16_MAX;
constexpr std::uint16_t comm_exec = 1 << 13;
constexpr std::uint16_t mmap_build_id = 1 << 14, header_build_id_size = 1 << 15;

enum Record : std::uint32_t {
    mmap = 1,
    lost = 2,
    comm = 3,
    exit = 4,
    throttle = 5,
    unthrottle = 6,
    fork = 7,
    read = 8,
    sample = 9,
    mmap2 = 10,
    lost_samples = 13,
    thread_switch = 14,
    cpu_switch = 15,
    tracing_data = 66,
    auxtrace_info = 70,
    auxtrace = 71,
    thread_map = 73,
    stat_config = 75,
    stat = perf_stat_record_type,
    stat_round = 77,
    compressed = 81,
    finished_init = 82,
    compressed2 = 83,
};

struct Section {
    std::uint64_t offset{};
    std::uint64_t size{};
};

Section section(Bytes &bytes) {
    return {bytes.get<std::uint64_t>(), bytes.get<std::uint64_t>()};
}

class File {
  public:
    explicit File(const std::filesystem::path &path)
        : file_(path, std::ios::binary),
          length_(std::filesystem::file_size(path)) {
        require(static_cast<bool>(file_), "PERF_IO: cannot open file");
    }

    bool contains(Section part) const {
        return part.offset <= length_ && part.size <= length_ - part.offset;
    }

    void seek(std::uint64_t offset) {
        require(offset <= static_cast<std::uint64_t>(INT64_MAX),
                "PERF_INVALID: file offset outside supported range");
        file_.seekg(static_cast<std::streamoff>(offset));
        require(static_cast<bool>(file_), "PERF_IO: seek failed");
    }

    void read_bytes(std::span<char> data) {
        if (!data.empty()) {
            file_.read(data.data(), static_cast<std::streamsize>(data.size()));
            require(static_cast<bool>(file_), "PERF_INVALID: truncated file");
        }
    }

    std::vector<char> metadata(Section part) {
        require(contains(part) && part.size <= max_metadata_bytes,
                "PERF_INVALID: metadata section outside file or budget");
        std::vector<char> bytes(static_cast<std::size_t>(part.size));
        seek(part.offset);
        read_bytes(bytes);
        return bytes;
    }

  private:
    std::ifstream file_;
    std::uint64_t length_;
};

std::string string_field(std::span<const char> field) {
    const auto end = std::ranges::find(field, '\0');
    require(end != field.end(), "PERF_INVALID: unterminated string field");
    return {field.begin(), end};
}

struct Attribute {
    std::uint64_t read_format{};
    std::uint64_t sample_type{};
    bool has_trailer{};
    bool has_ids{};
};

struct Id {
    std::uint64_t value{};
    std::uint64_t time{unknown_time};
    std::uint32_t pid{unknown_os_id};
    std::uint32_t tid{unknown_os_id};
    std::uint16_t cpu{missing_cpu};
    bool valid{true};
};

std::uint16_t cpu_number(Bytes &bytes) {
    const auto cpu = bytes.get<std::uint32_t>();
    bytes.skip(4); // Reserved.
    return cpu < missing_cpu ? static_cast<std::uint16_t>(cpu) : missing_cpu;
}

Id trailer(Bytes bytes, std::uint64_t flags) {
    Id info;
    if (flags & tid_bit) {
        info.pid = bytes.get<std::uint32_t>();
        info.tid = bytes.get<std::uint32_t>();
    }
    if (flags & time_bit) {
        info.time = bytes.get<std::uint64_t>();
    }
    if (flags & id_bit) {
        info.value = bytes.get<std::uint64_t>();
    }
    if (flags & stream_bit) {
        bytes.skip(8);
    }
    if (flags & cpu_bit) {
        info.cpu = cpu_number(bytes);
    }
    if (flags & identifier_bit) {
        const auto identifier = bytes.get<std::uint64_t>();
        info.valid = !info.value || info.value == identifier;
        info.value = identifier;
    }
    return info;
}

std::string default_metric_name(std::uint32_t type, std::uint64_t config) {
    constexpr std::array software{"cpu-clock", "task-clock", "page-faults",
                                  "context-switches", "cpu-migrations"};
    constexpr std::array hardware{"cycles",           "instructions",
                                  "cache-references", "cache-misses",
                                  "branches",         "branch-misses"};
    if (type == 0 && config < hardware.size()) {
        return hardware[config];
    }
    if (type == 1 && config < software.size()) {
        return software[config];
    }
    return "type=" + std::to_string(type) + "/config=" + std::to_string(config);
}

class Decoder {
  public:
    Decoder(File &file, bool big, std::size_t budget, EventBacking backing)
        : file_(file), big_(big), budget_(budget),
          event_limit_((backing == EventBacking::disk ? disk_event_bytes
                                                      : budget - budget / 4) /
                       sizeof(Event)) {
        input_.metadata.source = CaptureSource::perf;
        input_.metadata.raw_clock_hz = 1'000'000'000;
        input_.events = RecordStore<Event>(backing);
    }

    CaptureInput run(std::span<const char> header,
                     const std::stop_token &stop) {
        Bytes fields(header.subspan(8), big_);
        const auto header_size = fields.get<std::uint64_t>();
        require(header_size >= file_header_bytes &&
                    file_.contains({0, header_size}),
                "PERF_UNSUPPORTED: expected a finalized PERFILE2 file");
        const auto stride = fields.get<std::uint64_t>();
        const auto attrs = section(fields);
        const auto data = section(fields);
        fields.skip(16); // Obsolete event types section.
        require(file_.contains(attrs) && file_.contains(data) &&
                    attrs.offset >= header_size &&
                    data.offset >= attrs.offset &&
                    attrs.size <= data.offset - attrs.offset,
                "PERF_INVALID: overlapping or out-of-range sections");
        load_attributes(attrs, stride);
        load_features(fields, data);
        read_records(data, stop);
        if (!stat_pending_.empty()) {
            flush_stat_round(std::nullopt, stop);
        }
        if (stat_rounds_) {
            assign_stat_times(stop);
        }
        normalize_times(stop);
        auto &meta = input_.metadata;
        meta.pointer_size = pointer_size_;
        if (reported_cpus_ != 0) {
            meta.cpu_count = reported_cpus_;
        }
        input_.stack_remaining = budget_ / 16;
        return std::move(input_);
    }

  private:
    void load_attributes(Section attrs, std::uint64_t stride) {
        require(stride >= 64 + 16 && stride <= 4096 && attrs.size != 0 &&
                    attrs.size % stride == 0 && attrs.size / stride <= 256,
                "PERF_INVALID: invalid attribute table size");
        const auto raw = file_.metadata(attrs);
        Bytes table(raw, big_);
        while (table.remaining()) {
            const auto row = table.take(static_cast<std::size_t>(stride));
            Bytes fields(row, big_);
            const auto type = fields.get<std::uint32_t>();
            const auto size = fields.get<std::uint32_t>();
            require(size >= 64 && size <= stride - 16,
                    "PERF_INVALID: invalid perf_event_attr size");
            const auto config = fields.get<std::uint64_t>();
            const auto target = fields.get<std::uint64_t>();
            const auto flags = fields.get<std::uint64_t>();
            const auto format = fields.get<std::uint64_t>();
            const auto mode = fields.take(8);
            const auto attr_flag = [&](unsigned bit) {
                // Big-endian bitfields start at the most significant bit of each byte.
                const auto shift = big_ ? 7 - bit % 8 : bit % 8;
                return (static_cast<unsigned char>(mode[bit / 8]) & (1U << shift)) != 0;
            };
            const bool has_trailer = attr_flag(18); // sample_id_all
            PerfRecording recording{.target = target, .frequency = attr_flag(10)};
            for (const auto &[flag, name] : PerfRecording::scope_flags) {
                if (attr_flag(static_cast<unsigned>(std::countr_zero(flag)))) {
                    recording.scope |= flag;
                }
            }
            fields.skip(8); // Wakeup threshold and breakpoint type.
            recording.config1 = fields.get<std::uint64_t>();
            if (size >= 72) {
                recording.config2 = fields.get<std::uint64_t>();
            }
            if (size >= 136) {
                fields.skip(56); // config3 begins at offset 128.
                recording.config3 = fields.get<std::uint64_t>();
            }
            auto id_fields = Bytes(row.last(16), big_);
            const auto id_table = section(id_fields);
            require(id_table.size % 8 == 0 &&
                        id_table.size / 8 <= max_ids - ids_.size(),
                    "PERF_INVALID: invalid attribute ID table size");
            const auto id_bytes = file_.metadata(id_table);
            Bytes ids(id_bytes, big_);
            const auto index =
                static_cast<std::uint32_t>(attributes_.size() + 1);
            while (ids.remaining()) {
                const auto id = ids.get<std::uint64_t>();
                require(id != 0 && ids_.emplace(id, index).second,
                        "PERF_INVALID: duplicate or zero event ID");
            }
            attributes_.push_back(
                {format, flags, has_trailer, id_table.size != 0});
            input_.metadata.perf_metrics.push_back(
                {.type = type, .config = config, .sample_type = flags,
                 .name = default_metric_name(type, config), .recording = recording});
            if (flags & (id_bit | identifier_bit)) {
                const auto offset =
                    (flags & identifier_bit)
                        ? 0U
                        : 8U * std::popcount(flags & (ip_bit | tid_bit |
                                                      time_bit | addr_bit));
                sample_id_offsets_.insert(offset);
            }
            if (has_trailer) {
                trailer_layouts_.insert(flags & trailer_bits);
            }
        }
    }

    void load_features(Bytes &header, Section data) {
        std::array<std::uint64_t, 4> features{};
        std::size_t count = 0;
        for (auto &value : features) {
            value = header.get<std::uint64_t>();
            count += std::popcount(value);
        }
        const auto descriptors =
            file_.metadata({data.offset + data.size, count * 16});
        Bytes list(descriptors, big_);
        for (std::size_t bit = 0; bit < 256; ++bit) {
            if (!(features[bit / 64] & (1ULL << (bit % 64)))) {
                continue;
            }
            const auto feature = section(list);
            require(file_.contains(feature),
                    "PERF_INVALID: feature outside file");
            // HEADER_TRACING_DATA, HEADER_ARCH, HEADER_NRCPUS and
            // HEADER_EVENT_DESC.
            if (bit != 1 && bit != 2 && bit != 6 && bit != 7 && bit != 12) {
                continue;
            }
            const auto bytes = file_.metadata(feature);
            Bytes fields(bytes, big_);
            if (bit == 1) {
                trace_formats_ = perf_trace_formats(bytes);
            } else if (bit == 2) {
                build_ids(fields);
            } else if (bit == 6) {
                const auto arch =
                    string_field(fields.take(fields.get<std::uint32_t>()));
                if (arch == "x86_64" || arch == "aarch64" || arch == "s390x" ||
                    arch == "ppc64" || arch == "ppc64le" || arch == "riscv64") {
                    pointer_size_ = 8;
                }
            } else if (bit == 7) {
                fields.skip(4); // Available processors.
                reported_cpus_ = fields.get<std::uint32_t>();
            } else {
                event_names(fields);
            }
        }
        for (auto &metric : input_.metadata.perf_metrics) {
            if (metric.type == 2 && metric.config <= UINT32_MAX) {
                const auto format = trace_formats_.find(
                    static_cast<std::uint32_t>(metric.config));
                if (format != trace_formats_.end()) {
                    metric.name = format->second.name;
                }
            }
        }
        const auto &metrics = input_.metadata.perf_metrics;
        const auto has_tracepoint = [&](std::string_view name) {
            return std::ranges::any_of(metrics, [&](const auto &metric) {
                return metric.type == 2 && metric.name == name;
            });
        };
        if (has_tracepoint("syscalls:sys_enter_futex") && has_tracepoint("syscalls:sys_exit_futex")) {
            futex_reserve_ = std::min<std::size_t>(1024 * 1024, budget_ / 64);
        }
    }

    void build_ids(Bytes &fields) {
        while (fields.remaining() != 0) {
            const auto type = fields.get<std::uint32_t>();
            const auto misc = fields.get<std::uint16_t>();
            const auto size = fields.get<std::uint16_t>();
            require(size >= 37, "PERF_INVALID: truncated build ID record");
            Bytes record(fields.take(size - 8), big_);
            const auto pid = record.get<std::uint32_t>();
            const auto id = record.take(20);
            const auto id_size = (misc & header_build_id_size)
                                     ? record.get<std::uint8_t>()
                                     : (record.skip(1), 20U);
            record.skip(3);
            require(id_size <= id.size(), "PERF_INVALID: oversized build ID");
            const auto path = record.c_string();
            if ((type != 0 && type != 67) || (misc & 7U) != 2 || path.empty() ||
                id_size == 0) {
                continue;
            }
            require(build_ids_.size() < 65536,
                    "BUDGET_EXCEEDED: build ID catalog exceeds record limit");
            auto identity = build_id_hex(id.first(id_size));
            const auto [entry, inserted] =
                build_ids_.try_emplace({pid, std::string(path)}, identity);
            if (!inserted && entry->second != identity) {
                entry->second.clear();
            }
        }
    }

    void event_names(Bytes &fields) {
        const auto count = fields.get<std::uint32_t>();
        const auto stride = fields.get<std::uint32_t>();
        require(count <= 256 && stride >= 16 && stride <= 4096,
                "PERF_INVALID: event description table size");
        for (std::uint32_t i = 0; i < count; ++i) {
            Bytes attr(fields.take(stride), big_);
            const auto type = attr.get<std::uint32_t>();
            attr.skip(4);
            const auto config = attr.get<std::uint64_t>();
            const auto id_count = fields.get<std::uint32_t>();
            auto name = string_field(fields.take(fields.get<std::uint32_t>()));
            require(id_count <= fields.remaining() / 8,
                    "PERF_INVALID: truncated event description IDs");
            std::uint32_t index = 0;
            bool ambiguous = false;
            for (std::uint32_t j = 0; j < id_count; ++j) {
                const auto found = ids_.find(fields.get<std::uint64_t>());
                if (found != ids_.end()) {
                    ambiguous |= index != 0 && index != found->second;
                    index = found->second;
                }
            }
            auto &metrics = input_.metadata.perf_metrics;
            if (!index && count == metrics.size()) {
                index = i + 1;
            }
            if (!ambiguous && index && !name.empty() && name.size() <= 512 &&
                metrics[index - 1].type == type &&
                metrics[index - 1].config == config) {
                metrics[index - 1].name = std::move(name);
            }
        }
    }

    std::uint32_t select_sample(std::span<const char> payload) const {
        if (attributes_.size() == 1) {
            return 1;
        }
        std::uint32_t selected = 0;
        for (const auto offset : sample_id_offsets_) {
            if (offset + 8 > payload.size()) {
                continue;
            }
            Bytes id(payload.subspan(offset, 8), big_);
            const auto found = ids_.find(id.get<std::uint64_t>());
            if (found == ids_.end()) {
                continue;
            }
            const auto flags = attributes_[found->second - 1].sample_type;
            const bool correct_offset =
                (flags & identifier_bit)
                    ? offset == 0
                    : (flags & id_bit) &&
                          offset ==
                              8U * std::popcount(flags & (ip_bit | tid_bit |
                                                          time_bit | addr_bit));
            if (correct_offset) {
                if (selected != 0 && selected != found->second) {
                    return 0;
                }
                selected = found->second;
            }
        }
        return selected;
    }

    std::pair<Id, std::size_t> select_trailer(std::span<const char> payload,
                                              std::size_t minimum) const {
        std::optional<std::pair<Id, std::size_t>> selected;
        for (const auto flags : trailer_layouts_) {
            const auto length = 8uz * std::popcount(flags);
            if (length > payload.size() - minimum) {
                continue;
            }
            const auto id = trailer(Bytes(payload.last(length), big_), flags);
            if (!id.valid) {
                continue;
            }
            if (id.value) {
                const auto found = ids_.find(id.value);
                if (found == ids_.end()) {
                    continue;
                }
                const auto &attribute = attributes_[found->second - 1];
                if (!attribute.has_trailer ||
                    (attribute.sample_type & trailer_bits) != flags) {
                    continue;
                }
            } else if (trailer_layouts_.size() != 1 ||
                       ((flags & (id_bit | identifier_bit)) && id.time != 0)) {
                continue;
            }
            if (selected) {
                return {};
            }
            selected = {{id, length}};
        }
        return selected.value_or(std::pair<Id, std::size_t>{});
    }

    void decode_sample(Event &event, std::span<const char> payload) {
        const auto index = select_sample(payload);
        if (!index) {
            event.profile_state = ProfileState::unsupported;
            ++input_.metadata.source_unsupported_records;
            return;
        }
        const auto &attr = attributes_[index - 1];
        const auto flags = attr.sample_type;
        const auto property_start = input_.properties.values.size();
        Bytes fields(payload, big_);
        const auto identifier =
            (flags & identifier_bit) ? fields.get<std::uint64_t>() : 0;
        const auto ip = (flags & ip_bit) ? fields.get<std::uint64_t>() : 0;
        if (flags & tid_bit) {
            event.header_pid = fields.get<std::uint32_t>();
            event.header_tid = fields.get<std::uint32_t>();
        }
        if (flags & time_bit) {
            event.time_ns = fields.get<std::uint64_t>();
        }
        if (flags & addr_bit) {
            fields.skip(8);
        }
        const auto id =
            (flags & id_bit) ? fields.get<std::uint64_t>() : identifier;
        require(!identifier || id == identifier,
                "PERF_INVALID: conflicting sample IDs");
        if (attr.has_ids && (flags & (id_bit | identifier_bit))) {
            const auto found = ids_.find(id);
            require(found != ids_.end() && found->second == index,
                    "PERF_INVALID: sample ID not in its attribute");
        }
        event.source_event = index;
        if (flags & stream_bit) {
            fields.skip(8);
        }
        if (flags & cpu_bit) {
            event.cpu = cpu_number(fields);
        }
        if (flags & period_bit) {
            event.sample_ticks = fields.get<std::uint64_t>();
        }
        bool partial =
            (flags & read_bit) && !decode_read(event, fields, attr.read_format);
        const auto &metric = input_.metadata.perf_metrics[index - 1];
        const auto type = metric.type;
        const bool cpu_profile =
            type != 2 && type != 5; // TRACEPOINT and BREAKPOINT.
        if (cpu_profile && (flags & (ip_bit | tid_bit | time_bit)) ==
                               (ip_bit | tid_bit | time_bit)) {
            event.profile_state = ProfileState::decoded;
            event.sample = {ip, event.header_tid};
        } else if (cpu_profile) {
            event.profile_state = ProfileState::unsupported;
        }
        if (flags & chain_bit) {
            const auto frame_count = fields.get<std::uint64_t>();
            require(frame_count <= fields.remaining() / 8,
                    "PERF_INVALID: truncated callchain");
            const auto frames =
                fields.take(static_cast<std::size_t>(frame_count) * 8);
            const bool profile = event.profile_state == ProfileState::decoded;
            const bool switch_out = type == 2 && metric.name == "sched:sched_switch";
            if ((profile || switch_out) && frame_count) {
                add_walk(event, Bytes(frames, big_), frame_count, profile);
            }
        }
        if (flags & raw_bit) {
            const auto size = fields.get<std::uint32_t>();
            const auto raw = fields.take(size);
            partial |= !decode_tracepoint(event, raw);
            // The raw field and its leading u32 size are padded to eight bytes.
            const auto padding = (8 - (size + 4) % 8) % 8;
            if (padding <= fields.remaining()) {
                fields.skip(padding);
            }
        }
        partial |= fields.remaining() != 0;
        finish_properties(event, property_start, partial);
    }

    void finish_properties(Event &event, std::size_t property_start,
                           bool partial) {
        event.first_property = static_cast<std::uint32_t>(property_start);
        event.property_count = static_cast<std::uint16_t>(
            input_.properties.values.size() - property_start);
        if (event.payload_state != PayloadState::budget_exceeded) {
            event.payload_state = partial ? PayloadState::partial
                                  : event.property_count != 0
                                      ? PayloadState::decoded
                                      : PayloadState::specialized;
        }
        input_.metadata.source_unsupported_records += partial;
    }

    std::size_t property_room(bool futex = false) const {
        const auto total = budget_ / 8 - property_bytes_;
        const auto reserved = futex_reserve_ - std::min(futex_reserve_, futex_property_bytes_);
        return futex ? total : total - std::min(total, reserved);
    }

    bool retain_property(Event &event, std::string_view field,
                         PropertyValue value, bool futex = false) {
        auto &properties = input_.properties;
        const auto *text = std::get_if<std::string>(&value);
        const auto cost = 2 * sizeof(Property) + (text ? text->size() + 1 : 0);
        if (cost > property_room(futex) ||
            properties.values.size() == UINT32_MAX) {
            event.payload_state = PayloadState::budget_exceeded;
            return false;
        }
        auto name = property_names_.find(field);
        if (name == property_names_.end()) {
            name = property_names_
                       .emplace(field, static_cast<std::uint32_t>(
                                           properties.names.size()))
                       .first;
            properties.names.emplace_back(field);
        }
        properties.values.push_back({name->second, std::move(value)});
        property_bytes_ += cost;
        if (futex) {
            futex_property_bytes_ += cost;
        }
        return true;
    }

    bool decode_read(Event &event, Bytes &bytes, std::uint64_t format) {
        // PERF_FORMAT_{TOTAL_TIME_ENABLED,TOTAL_TIME_RUNNING,ID,GROUP,LOST}.
        constexpr std::uint64_t time_enabled = 1, time_running = 2, id = 4,
                                grouped = 8, lost = 16;
        constexpr std::uint64_t retained_members = 64;
        require((format &
                 ~(time_enabled | time_running | id | grouped | lost)) == 0,
                "PERF_UNSUPPORTED: read_format flags");
        const bool group = (format & grouped) != 0;
        const auto count = group ? bytes.get<std::uint64_t>() : 1;
        const auto single = group ? 0 : bytes.get<std::uint64_t>();
        const auto enabled = (format & time_enabled)
                                 ? std::optional{bytes.get<std::uint64_t>()}
                                 : std::nullopt;
        const auto running = (format & time_running)
                                 ? std::optional{bytes.get<std::uint64_t>()}
                                 : std::nullopt;
        const auto stride =
            8uz * (std::popcount(format & (id | lost)) + (group ? 1 : 0));
        require(stride == 0 || count <= bytes.remaining() / stride,
                "PERF_INVALID: truncated sample counters");
        if (event.event_id == Record::read &&
            count * stride != bytes.remaining()) {
            return false;
        }
        bool complete = retain_property(event, "perf.read.nr", count);
        if (enabled) {
            complete &=
                retain_property(event, "perf.read.time_enabled_ns", *enabled);
        }
        if (running) {
            complete &=
                retain_property(event, "perf.read.time_running_ns", *running);
        }
        const auto retained = std::min(count, retained_members);
        for (std::uint64_t member = 0; member < retained; ++member) {
            const auto prefix = "perf.read." + std::to_string(member);
            const auto value = group ? bytes.get<std::uint64_t>() : single;
            complete &= retain_property(event, prefix + ".value", value);
            std::uint64_t metric = group ? 0 : event.source_event;
            if (format & id) {
                const auto raw_id = bytes.get<std::uint64_t>();
                complete &= retain_property(event, prefix + ".id", raw_id);
                const auto found = ids_.find(raw_id);
                metric = found == ids_.end() ? 0 : found->second;
            }
            if (metric != 0) {
                complete &= retain_property(event, prefix + ".event", metric);
                if (event.event_id == Record::read && !group) {
                    if (event.source_event == 0) {
                        event.source_event = static_cast<std::uint32_t>(metric);
                    } else {
                        complete &= event.source_event == metric;
                    }
                }
            }
            if (format & lost) {
                complete &= retain_property(event, prefix + ".lost",
                                            bytes.get<std::uint64_t>());
            }
        }
        bytes.skip(static_cast<std::size_t>(count - retained) * stride);
        return complete && retained == count;
    }

    void decode_read_record(Event &event, std::span<const char> payload) {
        constexpr std::size_t minimum =
            16; // PID, TID and a value or group count.
        require(payload.size() >= minimum,
                "PERF_INVALID: truncated counter record");
        const auto [id, length] = select_trailer(payload, minimum);
        const auto trailer_flags = [](const Attribute &attribute) {
            return attribute.has_trailer ? attribute.sample_type & trailer_bits
                                         : 0;
        };
        const Attribute *layout = nullptr;
        if (const auto found = ids_.find(id.value); found != ids_.end()) {
            event.source_event = found->second;
            layout = &attributes_[event.source_event - 1];
        } else {
            const auto &first = attributes_.front();
            const auto flags = trailer_flags(first);
            if (length == 8uz * std::popcount(flags) &&
                std::ranges::all_of(
                    attributes_, [&](const Attribute &attribute) {
                        return trailer_flags(attribute) == flags &&
                               attribute.read_format == first.read_format;
                    })) {
                layout = &first;
                if (attributes_.size() == 1) {
                    event.source_event = 1;
                }
            }
        }
        Bytes fields(payload.first(payload.size() - length), big_);
        event.header_pid = fields.get<std::uint32_t>();
        event.header_tid = fields.get<std::uint32_t>();
        if (!layout) {
            ++input_.metadata.source_unsupported_records;
            return;
        }
        event.time_ns = id.time;
        event.cpu = id.cpu;
        const auto start = input_.properties.values.size();
        const bool complete = decode_read(event, fields, layout->read_format);
        finish_properties(event, start, !complete || fields.remaining() != 0);
    }

    struct StatReading {
        std::uint64_t id, value, enabled, running;
        std::uint32_t cpu, thread;
        std::size_t event_index;

        [[nodiscard]] auto key() const { return std::tuple(id, cpu, thread); }
    };

    using StatKey = std::tuple<std::uint64_t, std::uint32_t, std::uint32_t>;
    using StatRound = std::map<StatKey, std::optional<StatReading>>;

    void store_stat(Event &event, const StatReading &reading, bool partial,
                    const StatReading *previous = nullptr,
                    std::uint64_t interval = 0) {
        const auto start = input_.properties.values.size();
        bool complete = true;
        const auto save = [&](std::string_view name, std::uint64_t value) {
            complete &= retain_property(event, name, value);
        };
        save("perf.stat.id", reading.id);
        complete &= retain_property(
            event, "perf.stat.cpu",
            std::int64_t{std::bit_cast<std::int32_t>(reading.cpu)});
        save("perf.stat.thread_index", reading.thread);
        save("perf.stat.value", reading.value);
        save("perf.stat.time_enabled_ns", reading.enabled);
        save("perf.stat.time_running_ns", reading.running);
        if (previous && reading.value >= previous->value &&
            reading.enabled >= previous->enabled &&
            reading.running >= previous->running) {
            const auto enabled = reading.enabled - previous->enabled;
            const auto running = reading.running - previous->running;
            const auto value = reading.value - previous->value;
            if (running <= enabled && (running != 0 || value == 0)) {
                constexpr auto derived_fields = 5;
                if (property_room() >=
                        derived_fields * 2 * sizeof(Property) &&
                    input_.properties.values.size() <=
                        UINT32_MAX - derived_fields) {
                    save("perf.stat.delta", value);
                    save("perf.stat.delta_enabled_ns", enabled);
                    save("perf.stat.delta_running_ns", running);
                    save("perf.stat.interval_ns", interval);
                    save("perf.stat.previous_event", previous->event_index + 1);
                } else {
                    complete = false;
                    event.payload_state = PayloadState::budget_exceeded;
                }
            }
        }
        finish_properties(event, start, partial || !complete);
    }

    // Store each reading's properties together once both round boundaries are
    // known.
    void flush_stat_round(std::optional<std::uint64_t> elapsed,
                          std::stop_token stop) {
        const bool ordered =
            elapsed && (!stat_last_elapsed_ || *elapsed > *stat_last_elapsed_);
        StatRound current;
        if (ordered && !stat_incomplete_) {
            std::size_t seen = 0;
            for (const auto &reading : stat_pending_) {
                if (seen++ % 4096 == 0 && stop.stop_requested()) {
                    throw std::runtime_error(
                        "CANCELLED: perf stat ingestion cancelled");
                }
                if (auto [it, added] =
                        current.try_emplace(reading.key(), reading);
                    !added) {
                    it->second.reset();
                }
            }
        }
        const auto interval =
            ordered && stat_last_elapsed_ ? *elapsed - *stat_last_elapsed_ : 0;
        auto events = input_.events.view();
        std::size_t seen = 0;
        for (const auto &reading : stat_pending_) {
            if (seen++ % 4096 == 0 && stop.stop_requested()) {
                throw std::runtime_error(
                    "CANCELLED: perf stat ingestion cancelled");
            }
            auto &event = events[reading.event_index];
            const StatReading *earlier = nullptr;
            if (interval != 0 && event.source_event != 0 && !current.empty()) {
                const auto key = reading.key();
                const auto previous = stat_previous_.find(key);
                if (previous != stat_previous_.end() && current.at(key)) {
                    const auto &candidate = previous->second;
                    if (candidate) {
                        earlier = &*candidate;
                    }
                }
            }
            store_stat(event, reading, false, earlier, interval);
        }
        stat_pending_.clear();
        stat_previous_ = std::move(current);
        if (ordered) {
            stat_last_elapsed_ = elapsed;
        }
        stat_incomplete_ = false;
    }

    void decode_stat_record(Event &event, std::span<const char> payload,
                            std::stop_token stop) {
        Bytes fields(payload, big_);
        auto start = input_.properties.values.size();
        bool complete = true;
        const auto save = [&](std::string_view name, std::uint64_t value) {
            complete &= retain_property(event, name, value);
        };
        switch (event.event_id) {
        case Record::thread_map: {
            flush_stat_round(std::nullopt, stop);
            start = input_.properties.values.size();
            const auto count = fields.get<std::uint64_t>();
            require(count <= fields.remaining() / 24 &&
                        count * 24 == fields.remaining(),
                    "PERF_INVALID: invalid thread map size");
            stat_threads_.clear();
            stat_threads_.reserve(static_cast<std::size_t>(count));
            for (std::uint64_t i = 0; i < count; ++i) {
                const auto tid = fields.get<std::uint64_t>();
                stat_threads_.push_back(tid < unknown_os_id && tid != 0
                                            ? static_cast<std::uint32_t>(tid)
                                            : unknown_os_id);
                fields.skip(16); // comm.
            }
            save("perf.stat.thread_map_size", count);
            break;
        }
        case Record::stat_config: {
            flush_stat_round(std::nullopt, stop);
            start = input_.properties.values.size();
            const auto count = fields.get<std::uint64_t>();
            require(count <= fields.remaining() / 16 &&
                        count * 16 == fields.remaining(),
                    "PERF_INVALID: invalid stat config size");
            constexpr std::array names{
                "perf.stat.aggr_mode", "perf.stat.interval_ms",
                "perf.stat.scale", "perf.stat.aggr_level"};
            std::array<std::optional<std::uint64_t>, names.size()> values{};
            std::array<bool, names.size()> seen{};
            for (std::uint64_t i = 0; i < count; ++i) {
                const auto tag = fields.get<std::uint64_t>();
                const auto value = fields.get<std::uint64_t>();
                if (tag >= values.size()) {
                    complete = false;
                } else if (seen[tag]) {
                    values[tag].reset();
                    complete = false;
                } else {
                    seen[tag] = true;
                    values[tag] = value;
                }
            }
            for (std::size_t i = 0; i < names.size(); ++i) {
                if (const auto value = values[i]) {
                    save(names[i], *value);
                }
            }
            break;
        }
        case Record::stat: {
            const auto id = fields.get<std::uint64_t>();
            if (const auto found = ids_.find(id); found != ids_.end()) {
                event.source_event = found->second;
            }
            const auto cpu = fields.get<std::uint32_t>();
            const auto thread = fields.get<std::uint32_t>();
            event.cpu = cpu < missing_cpu ? static_cast<std::uint16_t>(cpu)
                                          : missing_cpu;
            if (thread < stat_threads_.size()) {
                event.header_tid = stat_threads_[thread];
            }
            const StatReading reading{id,
                                      fields.get<std::uint64_t>(),
                                      fields.get<std::uint64_t>(),
                                      fields.get<std::uint64_t>(),
                                      cpu,
                                      thread,
                                      input_.events.size()};
            const bool partial = fields.remaining() != 0;
            if (partial || stat_pending_.size() >=
                               budget_ / 16 / (6 * sizeof(StatReading))) {
                stat_incomplete_ = true;
                store_stat(event, reading, partial);
            } else {
                stat_pending_.push_back(reading);
            }
            return;
        }
        case Record::stat_round: {
            const auto type = fields.get<std::uint64_t>();
            const auto elapsed = fields.get<std::uint64_t>();
            stat_rounds_ = true;
            if (type <= 1 && elapsed != unknown_time &&
                fields.remaining() == 0) {
                event.time_ns = elapsed;
            } else {
                complete = false;
            }
            flush_stat_round(complete ? std::optional{elapsed} : std::nullopt,
                             stop);
            if (type == 1) {
                stat_previous_.clear();
            }
            start = input_.properties.values.size();
            save("perf.stat.round_type", type);
            save("perf.stat.elapsed_ns", elapsed);
            break;
        }
        }
        finish_properties(event, start, !complete || fields.remaining() != 0);
    }

    void assign_stat_times(const std::stop_token &stop) {
        // Stat rounds use elapsed time, independent of the kernel event clock.
        const bool elapsed_clock = first_ == unknown_time;
        auto events = input_.events.view();
        std::size_t first_record = 0;
        for (std::size_t i = 0; i < events.size(); ++i) {
            if (i % 4096 == 0 && stop.stop_requested()) {
                throw std::runtime_error(
                    "CANCELLED: perf stat normalization cancelled");
            }
            auto &round = events[i];
            if (round.event_id != Record::stat_round) {
                continue;
            }
            if (!elapsed_clock || round.time_ns == unknown_time ||
                round.time_ns < last_) {
                round.time_ns = unknown_time;
            } else {
                first_ = 0;
                last_ = round.time_ns;
                for (; first_record < i; ++first_record) {
                    if (first_record % 4096 == 0 && stop.stop_requested()) {
                        throw std::runtime_error(
                            "CANCELLED: perf stat normalization cancelled");
                    }
                    auto &counter = events[first_record];
                    if (counter.event_id == Record::stat) {
                        counter.time_ns = round.time_ns;
                    }
                }
            }
            first_record = i + 1;
        }
    }

    bool decode_tracepoint(Event &event, std::span<const char> raw) {
        const auto &metric =
            input_.metadata.perf_metrics[event.source_event - 1];
        if (metric.type != 2 || metric.config > UINT32_MAX) {
            return false;
        }
        const auto found =
            trace_formats_.find(static_cast<std::uint32_t>(metric.config));
        if (found == trace_formats_.end()) {
            return false;
        }
        const auto &format = found->second;
        const bool futex = format.name == "syscalls:sys_enter_futex" || format.name == "syscalls:sys_exit_futex";
        auto &properties = input_.properties;
        const auto initial = properties.values.size();
        const auto first = property_bytes_;
        const auto futex_first = futex_property_bytes_;
        bool complete = !format.partial;
        std::optional<std::uint64_t> prev, next, state, pid;
        for (const auto &field : format.fields) {
            if (field.offset > raw.size() ||
                field.size > raw.size() - field.offset) {
                complete = false;
                continue;
            }
            const auto value_bytes = raw.subspan(field.offset, field.size);
            PropertyValue value;
            if (field.encoding == PerfTraceEncoding::fixed_text) {
                const auto end = std::ranges::find(value_bytes, '\0');
                value = std::string(value_bytes.begin(), end);
            } else if (field.encoding != PerfTraceEncoding::integer) {
                Bytes locator(value_bytes, format.big);
                const auto encoded = locator.get<std::uint32_t>();
                const auto base = field.encoding == PerfTraceEncoding::rel_loc_text
                    ? static_cast<std::uint64_t>(field.offset) + field.size : 0;
                const auto offset = base + (encoded & 0xffffU);
                const auto length = encoded >> 16;
                if (length == 0 || length > 4096 || offset < format.fixed_end ||
                    offset > raw.size() || length > raw.size() - offset) {
                    complete = false;
                    continue;
                }
                const auto text = raw.subspan(static_cast<std::size_t>(offset), length);
                const auto end = std::ranges::find(text, '\0');
                if (end == text.end()) {
                    complete = false;
                    continue;
                }
                value = std::string(text.begin(), end);
            } else {
                Bytes bytes(value_bytes, format.big);
                std::uint64_t n = 0;
                switch (field.size) {
                case 1:
                    n = bytes.get<std::uint8_t>();
                    break;
                case 2:
                    n = bytes.get<std::uint16_t>();
                    break;
                case 4:
                    n = bytes.get<std::uint32_t>();
                    break;
                case 8:
                    n = bytes.get<std::uint64_t>();
                    break;
                default:
                    complete = false;
                    continue;
                }
                if ((field.name == "common_type" && n != metric.config)) {
                    properties.values.resize(initial);
                    property_bytes_ = first;
                    futex_property_bytes_ = futex_first;
                    return false;
                }
                if (field.name == "prev_pid")
                    prev = n;
                if (field.name == "next_pid")
                    next = n;
                if (field.name == "prev_state")
                    state = n;
                if (field.name == "pid")
                    pid = n;
                if (field.signed_value) {
                    const auto bits = field.size * 8;
                    if (bits < 64 && (n & (1ULL << (bits - 1)))) {
                        n |= UINT64_MAX << bits;
                    }
                    value = std::bit_cast<std::int64_t>(n);
                } else {
                    value = n;
                }
            }
            complete &= retain_property(event, field.name, std::move(value), futex);
        }
        correlate_tracepoint(event, format, prev, next, state, pid);
        return complete;
    }

    void correlate_tracepoint(const Event &event, const PerfTraceFormat &format,
                              std::optional<std::uint64_t> prev,
                              std::optional<std::uint64_t> next,
                              std::optional<std::uint64_t> state,
                              std::optional<std::uint64_t> pid) {
        auto &scheduler = input_.scheduler;
        const auto &name = format.name;
        const EventTime time{event.time_ns, event.sequence};
        if (name == "sched:sched_switch") {
            ++scheduler.seen;
            if (scheduler.switches.size() >=
                budget_ / 16 / scheduler_record_cost) {
                return;
            }
            SwitchThreads switched;
            if (prev && next && *prev <= INT32_MAX && *next <= INT32_MAX &&
                event.cpu != missing_cpu) {
                switched.incoming = static_cast<std::uint32_t>(*next);
                switched.outgoing = static_cast<std::uint32_t>(*prev);
                // Only infer states with unambiguous Linux meanings here.
                const bool runnable = state == 0 || (state && state == format.preempt_mask);
                switched.outgoing_state = runnable                  ? 1
                                          : state == 1 || state == 2 ? 5
                                                                     : 255;
            }
            scheduler.switches.push_back({time, switched, event.cpu});
        } else if (name == "sched:sched_wakeup" ||
                   name == "sched:sched_wakeup_new") {
            ++scheduler.ready_seen;
            if (scheduler.ready.size() < budget_ / 16 / ready_record_cost &&
                pid && *pid <= INT32_MAX) {
                scheduler.ready.push_back(
                    {time, static_cast<std::uint32_t>(*pid), 0});
            }
        }
    }

    void add_walk(const Event &event, Bytes frames, std::uint64_t frame_count, bool profile) {
        auto &used = profile ? stack_bytes_ : switch_stack_bytes_;
        const auto budget = profile ? budget_ / 8 : budget_ / 64;
        if (frame_count > 256 || sizeof(StackWalkRecord) + frame_count * 8 >
                                     budget - used) {
            input_.metadata.stack_budget_exceeded |= profile;
            return;
        }
        StackWalkRecord walk{};
        walk.key = {event.sequence, event.header_tid, event.cpu};
        walk.pid = event.header_pid;
        walk.evidence = event.sequence;
        walk.frames.reserve(static_cast<std::size_t>(frame_count));
        while (frames.remaining()) {
            const auto frame = frames.get<std::uint64_t>();
            if (frame < UINT64_MAX - 4094) { // PERF_CONTEXT_* markers.
                walk.frames.push_back(frame);
            }
        }
        input_.metadata.stack_walks += profile;
        used += sizeof(StackWalkRecord) + walk.frames.capacity() * 8;
        input_.walks.push_back(std::move(walk));
    }

    void lifetime(Event &event, EntityKind kind, Transition transition,
                  std::string image = {}) {
        const auto cost = sizeof(LifetimeRecord) + image.size();
        if (cost > budget_ / 16 - lifetime_bytes_) {
            input_.metadata.lifecycle_budget_exceeded = true;
            return;
        }
        lifetime_bytes_ += cost;
        input_.lifecycle.push_back({{event.time_ns, event.sequence},
                                    0,
                                    event.header_pid,
                                    event.header_tid,
                                    kind,
                                    transition,
                                    std::move(image)});
    }

    void decode_metadata(Event &event, std::uint32_t type, std::uint16_t misc,
                         std::span<const char> payload) {
        if (type == Record::finished_init) {
            initialization_end_ = event.sequence;
            event.payload_state = PayloadState::no_payload;
            return;
        }
        const auto minimum = [&]() -> std::optional<std::size_t> {
            switch (type) {
            case Record::fork:
            case Record::exit:
                return 24;
            case Record::comm:
                return 9;
            case Record::mmap:
                return 33;
            case Record::mmap2:
                return 65;
            case Record::lost:
                return 16;
            case Record::lost_samples:
            case Record::cpu_switch:
                return 8;
            case Record::thread_switch:
                return 0;
            default:
                return {};
            }
        }();
        if (!minimum) {
            ++input_.metadata.source_unsupported_records;
            return;
        }
        require(payload.size() >= *minimum,
                "PERF_INVALID: truncated metadata record");
        const auto [id, length] = select_trailer(payload, *minimum);
        event.time_ns = id.time;
        event.cpu = id.cpu;
        event.header_pid = id.pid;
        event.header_tid = id.tid;
        if (const auto found = ids_.find(id.value); found != ids_.end()) {
            event.source_event = found->second;
        }
        Bytes fields(payload.first(payload.size() - length), big_);
        switch (type) {
        case Record::fork:
        case Record::exit: {
            event.header_pid = fields.get<std::uint32_t>();
            fields.skip(4);
            event.header_tid = fields.get<std::uint32_t>();
            fields.skip(4);
            event.time_ns = fields.get<std::uint64_t>();
            if (event.time_ns == unknown_time) {
                break;
            }
            const auto state =
                type == Record::fork ? Transition::start : Transition::end;
            if (event.header_pid == event.header_tid) {
                lifetime(event, EntityKind::process, state);
            }
            lifetime(event, EntityKind::thread, state);
            break;
        }
        case Record::comm: {
            event.header_pid = fields.get<std::uint32_t>();
            event.header_tid = fields.get<std::uint32_t>();
            auto name = string_field(fields.take(fields.remaining()));
            if (event.time_ns != unknown_time || !initialization_end_) {
                const auto state = (misc & comm_exec)
                                       ? Transition::start
                                       : Transition::rundown_start;
                if (event.header_pid == event.header_tid) {
                    lifetime(event, EntityKind::process, state, name);
                }
                lifetime(event, EntityKind::thread, state, std::move(name));
            }
            break;
        }
        case Record::mmap:
        case Record::mmap2: {
            event.header_pid = fields.get<std::uint32_t>();
            event.header_tid = fields.get<std::uint32_t>();
            const auto base = fields.get<std::uint64_t>();
            const auto size = fields.get<std::uint64_t>();
            const auto offset = fields.get<std::uint64_t>();
            std::string identity;
            if (type == Record::mmap2) {
                if (misc & mmap_build_id) {
                    const auto id_size = fields.get<std::uint8_t>();
                    fields.skip(3);
                    const auto id = fields.take(20);
                    require(id_size <= id.size(),
                            "PERF_INVALID: oversized MMAP2 build ID");
                    identity = build_id_hex(id.first(id_size));
                    fields.skip(8);
                } else {
                    fields.skip(32);
                }
            }
            auto path = string_field(fields.take(fields.remaining()));
            if (!(misc & mmap_build_id) && (misc & 7U) == 2) {
                auto found = build_ids_.find({event.header_pid, path});
                if (found == build_ids_.end()) {
                    found = build_ids_.find({unknown_os_id, path});
                }
                if (found != build_ids_.end()) {
                    identity = found->second;
                }
            }
            const auto cost =
                sizeof(ImageRecord) + path.size() + identity.size();
            if ((event.time_ns != unknown_time || !initialization_end_) &&
                !path.empty() && size != 0 && size <= UINT64_MAX - base &&
                cost <= budget_ / 16 - image_bytes_) {
                image_bytes_ += cost;
                input_.images.push_back({{event.time_ns, event.sequence},
                                         base,
                                         size,
                                         event.header_pid,
                                         0,
                                         0,
                                         Transition::start,
                                         std::move(path),
                                         offset,
                                         std::move(identity)});
                ++input_.metadata.image_records;
            } else {
                ++input_.metadata.unsupported_images;
            }
            break;
        }
        case Record::lost:
        case Record::lost_samples: {
            if (type == Record::lost) {
                fields.skip(8);
            }
            const auto lost = fields.get<std::uint64_t>();
            auto &total = input_.metadata.source_lost_samples;
            require(lost <= UINT64_MAX - total,
                    "PERF_INVALID: lost sample count overflow");
            total += lost;
            break;
        }
        case Record::cpu_switch:
            fields.skip(8);
            [[fallthrough]];
        case Record::thread_switch:
            event.opcode =
                (misc & comm_exec) != 0; // SWITCH_OUT on these records.
            break;
        default:
            return;
        }
        event.payload_state = PayloadState::specialized;
    }

    void read_records(Section data, const std::stop_token &stop) {
        file_.seek(data.offset);
        std::array<char, record_header_bytes> header{};
        std::vector<char> payload;
        while (data.size != 0) {
            if (stop.stop_requested()) {
                throw std::runtime_error("CANCELLED: perf ingestion cancelled");
            }
            require(data.size >= header.size(),
                    "PERF_INVALID: truncated record header");
            require(input_.events.size() < event_limit_,
                    "BUDGET_EXCEEDED: perf headers exceed the capture budget");
            file_.read_bytes(header);
            Bytes fields(header, big_);
            const auto type = fields.get<std::uint32_t>();
            const auto misc = fields.get<std::uint16_t>();
            const auto size = fields.get<std::uint16_t>();
            require(size >= header.size() && size <= data.size,
                    "PERF_INVALID: record crosses data section boundary");
            require(type != Record::auxtrace && type != Record::auxtrace_info &&
                        type != Record::tracing_data &&
                        type != Record::compressed &&
                        type != Record::compressed2,
                    "PERF_UNSUPPORTED: external or compressed record in data "
                    "section");
            data.size -= size;
            payload.resize(size - header.size());
            file_.read_bytes(payload);
            Event event{};
            event.sequence = input_.events.size() + 1;
            event.event_id = type <= UINT16_MAX
                                 ? static_cast<std::uint16_t>(type)
                                 : UINT16_MAX;
            event.payload_bytes = static_cast<std::uint16_t>(payload.size());
            event.header_pid = event.header_tid = unknown_os_id;
            event.cpu = missing_cpu;
            if (type == Record::sample) {
                decode_sample(event, payload);
            } else if (type == Record::read) {
                decode_read_record(event, payload);
            } else if (type == Record::thread_map || type == Record::stat_config ||
                       type == Record::stat || type == Record::stat_round) {
                decode_stat_record(event, payload, stop);
            } else {
                decode_metadata(event, type, misc, payload);
            }
            if (event.cpu != missing_cpu) {
                input_.metadata.cpu_count =
                    std::max(input_.metadata.cpu_count, 1U + event.cpu);
            }
            if (!initialization_end_ && type != Record::sample && type != Record::stat_round &&
                event.time_ns == 0) {
                event.time_ns = unknown_time;
                // The file records synthesized identity and maps with time
                // zero. Resolve these as initial state after the first observed
                // clock.
                for (auto pos = input_.lifecycle.rbegin();
                     pos != input_.lifecycle.rend() &&
                     pos->time.sequence == event.sequence;
                     ++pos) {
                    pos->time.ns = unknown_time;
                }
                if (!input_.images.empty() &&
                    input_.images.back().time.sequence == event.sequence) {
                    input_.images.back().time.ns = unknown_time;
                }
            }
            if (event.time_ns != unknown_time && type != Record::stat_round) {
                first_ = std::min(first_, event.time_ns);
                last_ = std::max(last_, event.time_ns);
            }
            input_.events.push_back(event);
        }
    }

    void normalize_times(const std::stop_token &stop) {
        if (first_ == unknown_time) {
            return;
        }
        input_.metadata.clock_origin_ns = first_;
        input_.metadata.duration_ns = last_ - first_;
        const auto normalize = [&](std::uint64_t &time,
                                   std::uint64_t sequence) {
            if (time != unknown_time) {
                time -= first_;
            } else if (initialization_end_ && sequence < initialization_end_) {
                time = 0;
            }
        };
        for (auto &event : input_.events.view()) {
            if (event.sequence % 4096 == 0 && stop.stop_requested()) {
                throw std::runtime_error(
                    "CANCELLED: perf normalization cancelled");
            }
            if (event.event_id == Record::comm ||
                event.event_id == Record::mmap ||
                event.event_id == Record::mmap2 ||
                event.time_ns != unknown_time) {
                normalize(event.time_ns, event.sequence);
            }
        }
        for (auto &record : input_.lifecycle) {
            normalize(record.time.ns, record.time.sequence);
        }
        for (auto &image : input_.images) {
            normalize(image.time.ns, image.time.sequence);
        }
        auto &scheduler = input_.scheduler;
        if (input_.metadata.source_lost_samples != 0) {
            // The loss records need not identify a scheduler CPU or epoch.
            // Preserve tracepoint properties but withhold unreliable intervals.
            scheduler = {};
            return;
        }
        for (auto &entry : scheduler.switches) {
            if (entry.time.ns != unknown_time) {
                normalize(entry.time.ns, entry.time.sequence);
            }
        }
        for (auto &entry : scheduler.ready) {
            if (entry.time.ns != unknown_time) {
                normalize(entry.time.ns, entry.time.sequence);
            }
        }
        std::ranges::sort(scheduler.switches, {}, &ScheduleSwitch::time);
        std::ranges::sort(scheduler.ready, {}, &ReadyNotice::time);
        scheduler.order_by_time = true;
        scheduler.ready_budget = budget_ / 16;
    }

    static constexpr std::size_t max_ids = 262'144;
    File &file_;
    bool big_;
    std::size_t budget_;
    std::size_t event_limit_;
    std::vector<Attribute> attributes_;
    std::map<std::uint64_t, std::uint32_t> ids_;
    std::set<std::size_t> sample_id_offsets_;
    std::set<std::uint64_t> trailer_layouts_;
    std::map<std::uint32_t, PerfTraceFormat> trace_formats_;
    std::map<std::pair<std::uint32_t, std::string>, std::string> build_ids_;
    std::map<std::string, std::uint32_t, std::less<>> property_names_;
    std::vector<std::uint32_t> stat_threads_;
    std::vector<StatReading> stat_pending_;
    StatRound stat_previous_;
    std::optional<std::uint64_t> stat_last_elapsed_;
    CaptureInput input_{};
    std::size_t stack_bytes_{};
    std::size_t switch_stack_bytes_{};
    std::size_t lifetime_bytes_{};
    std::size_t image_bytes_{};
    std::size_t property_bytes_{};
    std::size_t futex_reserve_{};
    std::size_t futex_property_bytes_{};
    std::uint32_t pointer_size_{};
    std::uint32_t reported_cpus_{};
    std::uint64_t first_{unknown_time};
    std::uint64_t last_{};
    std::uint64_t initialization_end_{};
    bool stat_rounds_{};
    bool stat_incomplete_{};
};

} // namespace

bool has_perf_magic(const std::filesystem::path &path) {
    std::ifstream file(path, std::ios::binary);
    std::array<char, 8> magic{};
    if (!file.read(magic.data(), magic.size())) {
        return false;
    }
    const std::string_view value(magic.data(), magic.size());
    return value == little_magic || value == big_magic;
}

Result<CaptureInput> read_perf(const std::filesystem::path &path,
                               std::size_t budget, std::stop_token stop,
                               EventBacking backing) {
    try {
        File file(path);
        std::array<char, file_header_bytes> header{};
        require(file.contains({0, record_header_bytes}),
                "PERF_INVALID: missing magic");
        file.read_bytes(std::span(header).first(8));
        const std::string_view magic(header.data(), 8);
        require(magic == little_magic || magic == big_magic,
                "PERF_INVALID: expected PERFILE2 magic");
        require(file.contains({0, header.size()}),
                "PERF_UNSUPPORTED: expected a finalized PERFILE2 file");
        file.read_bytes(std::span(header).subspan(8));
        return Decoder(file, magic == big_magic, budget, backing)
            .run(header, stop);
    } catch (const std::exception &error) {
        return std::unexpected(error.what());
    }
}

} // namespace etl2md
