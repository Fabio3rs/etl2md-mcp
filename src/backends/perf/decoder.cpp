#include "decoder.hpp"

namespace etl2md::perf {

using perf_wire::require;

Decoder::Decoder(File &file, bool big, std::size_t budget, EventBacking backing)
    : file_(file), big_(big), budget_(budget),
      event_limit_((backing == EventBacking::disk ? disk_event_bytes
                                                  : budget - budget / 4) /
                   sizeof(Event)) {
    input_.metadata.source = CaptureSource::perf;
    input_.metadata.raw_clock_hz = 1'000'000'000;
    input_.events = RecordStore<Event>(backing);
}

CaptureInput Decoder::run(std::span<const char> header,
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

} // namespace etl2md::perf
