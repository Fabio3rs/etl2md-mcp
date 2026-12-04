#include "decoder.hpp"
#include "elf.hpp"

#include <bit>

namespace etl2md::perf {

using perf_wire::require;

namespace {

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

} // namespace

void Decoder::load_attributes(Section attrs, std::uint64_t stride) {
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

void Decoder::load_features(Bytes &header, Section data) {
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

void Decoder::build_ids(Bytes &fields) {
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

void Decoder::event_names(Bytes &fields) {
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

} // namespace etl2md::perf
