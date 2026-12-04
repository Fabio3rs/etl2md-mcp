#include "decoder.hpp"

#include <array>
#include <cstring>

namespace etl2md::perf {

using perf_wire::require;

namespace {

class RecordReader {
  public:
    RecordReader(File &file, Section data) : file_(file), unread_(data.size) {
        file_.seek(data.offset);
    }

    std::span<const char> take(std::size_t size) {
        if (size > available_.size()) {
            refill();
        }
        require(size <= available_.size(), "PERF_INVALID: truncated file");
        const auto result = available_.first(size);
        available_ = available_.subspan(size);
        return result;
    }

  private:
    void refill() {
        const auto retained = available_.size();
        std::memmove(buffer_.data(), available_.data(), retained);
        const auto bytes = static_cast<std::size_t>(
            std::min<std::uint64_t>(unread_, buffer_.size() - retained));
        file_.read_bytes(std::span(buffer_).subspan(retained, bytes));
        unread_ -= bytes;
        available_ = std::span(buffer_).first(retained + bytes);
    }

    File &file_;
    std::uint64_t unread_;
    // Every record size, including its header, fits in a uint16_t.
    std::array<char, std::size_t{UINT16_MAX} + 1> buffer_{};
    std::span<const char> available_{buffer_.data(), std::size_t{0}};
};

} // namespace

void Decoder::read_records(Section data, const std::stop_token &stop) {
    RecordReader reader(file_, data);
    while (data.size != 0) {
        if (stop.stop_requested()) {
            throw std::runtime_error("CANCELLED: perf ingestion cancelled");
        }
        require(data.size >= record_header_bytes,
                "PERF_INVALID: truncated record header");
        require(input_.events.size() < event_limit_,
                "BUDGET_EXCEEDED: perf headers exceed the capture budget");
        Bytes fields(reader.take(record_header_bytes), big_);
        const auto type = fields.get<std::uint32_t>();
        const auto misc = fields.get<std::uint16_t>();
        const auto size = fields.get<std::uint16_t>();
        require(size >= record_header_bytes && size <= data.size,
                "PERF_INVALID: record crosses data section boundary");
        require(type != Record::auxtrace && type != Record::auxtrace_info &&
                    type != Record::tracing_data &&
                    type != Record::compressed &&
                    type != Record::compressed2,
                "PERF_UNSUPPORTED: external or compressed record in data "
                "section");
        data.size -= size;
        const auto payload = reader.take(size - record_header_bytes);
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

void Decoder::normalize_times(const std::stop_token &stop) {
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

} // namespace etl2md::perf
