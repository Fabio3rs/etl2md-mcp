#pragma once

#include "file.hpp"
#include "read.hpp"
#include "trace_format.hpp"

#include <map>
#include <set>
#include <tuple>

namespace etl2md::perf {

using perf_wire::Bytes;

inline constexpr std::uint64_t ip_bit = 1, tid_bit = 1 << 1, time_bit = 1 << 2,
                        addr_bit = 1 << 3, read_bit = 1 << 4,
                        chain_bit = 1 << 5, id_bit = 1 << 6, cpu_bit = 1 << 7,
                        period_bit = 1 << 8, stream_bit = 1 << 9,
                        raw_bit = 1 << 10, identifier_bit = 1 << 16;
inline constexpr auto trailer_bits =
    tid_bit | time_bit | id_bit | stream_bit | cpu_bit | identifier_bit;
inline constexpr std::uint16_t missing_cpu = UINT16_MAX;
inline constexpr std::uint16_t comm_exec = 1 << 13;
inline constexpr std::uint16_t mmap_build_id = 1 << 14, header_build_id_size = 1 << 15;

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

class Decoder {
  public:
    Decoder(File &file, bool big, std::size_t budget, EventBacking backing);
    CaptureInput run(std::span<const char> header,
                     const std::stop_token &stop);

  private:
    struct StatReading {
        std::uint64_t id, value, enabled, running;
        std::uint32_t cpu, thread;
        std::size_t event_index;

        [[nodiscard]] auto key() const { return std::tuple(id, cpu, thread); }
    };

    using StatKey = std::tuple<std::uint64_t, std::uint32_t, std::uint32_t>;
    using StatRound = std::map<StatKey, std::optional<StatReading>>;

    void load_attributes(Section attrs, std::uint64_t stride);
    void load_features(Bytes &header, Section data);
    void build_ids(Bytes &fields);
    void event_names(Bytes &fields);
    std::uint32_t select_sample(std::span<const char> payload) const;
    std::pair<Id, std::size_t> select_trailer(std::span<const char> payload,
                                              std::size_t minimum) const;
    void decode_sample(Event &event, std::span<const char> payload);
    void add_walk(const Event &event, Bytes frames, std::uint64_t frame_count, bool profile);
    void finish_properties(Event &event, std::size_t property_start,
                           bool partial);
    std::size_t property_room(bool futex = false) const;
    bool retain_property(Event &event, std::string_view field,
                         PropertyValue value, bool futex = false);
    bool decode_read(Event &event, Bytes &bytes, std::uint64_t format);
    void decode_read_record(Event &event, std::span<const char> payload);
    void store_stat(Event &event, const StatReading &reading, bool partial,
                    const StatReading *previous = nullptr,
                    std::uint64_t interval = 0);
    void flush_stat_round(std::optional<std::uint64_t> elapsed,
                          std::stop_token stop);
    void decode_stat_record(Event &event, std::span<const char> payload,
                            std::stop_token stop);
    void assign_stat_times(const std::stop_token &stop);
    bool decode_tracepoint(Event &event, std::span<const char> raw);
    void correlate_tracepoint(const Event &event, const PerfTraceFormat &format,
                              std::optional<std::uint64_t> prev,
                              std::optional<std::uint64_t> next,
                              std::optional<std::uint64_t> state,
                              std::optional<std::uint64_t> pid);
    void lifetime(Event &event, EntityKind kind, Transition transition,
                  std::string image = {});
    void decode_metadata(Event &event, std::uint32_t type, std::uint16_t misc,
                         std::span<const char> payload);
    void read_records(Section data, const std::stop_token &stop);
    void normalize_times(const std::stop_token &stop);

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

} // namespace etl2md::perf
