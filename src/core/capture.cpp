#include "etl2md/capture.hpp"

#include "digest.hpp"
#include "perf_futex.hpp"
#include "process_memory.hpp"

#include <algorithm>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace etl2md {
namespace {

bool is_kernel_address(std::uint32_t pointer_bytes, std::uint64_t address) {
    constexpr std::uint64_t kernel_base = 0xffff800000000000ULL;
    return pointer_bytes == 8 && address >= kernel_base;
}

SymbolAddress module_offset(const ModuleIndex &modules, std::uint32_t id,
                            std::uint64_t address) {
    if (const auto *module = modules.by_id(id)) {
        const auto rva = address - module->image.base;
        if (rva <= std::numeric_limits<std::uint32_t>::max()) {
            return {id, static_cast<std::uint32_t>(rva)};
        }
    }
    return {};
}

} // namespace

const ResolvedSymbol *SymbolIndex::at(SymbolAddress address) const {
    const auto found = std::ranges::lower_bound(resolved, address, {},
                                                &ResolvedSymbol::lookup);
    return found != resolved.end() && found->lookup == address ? &*found
                                                               : nullptr;
}

std::string_view SymbolIndex::reason(std::uint32_t module) const {
    const auto found = std::ranges::lower_bound(modules, module, {},
                                                &ModuleSymbolStatus::module);
    return found != modules.end() && found->module == module
               ? std::string_view(found->reason)
               : std::string_view{};
}

Result<CaptureSnapshot> open_etl(const std::filesystem::path &path,
                                 std::size_t max_store_bytes,
                                 std::stop_token stop, SchemaCache schema_cache,
                                 EventBacking backing) {
    try {
        auto input =
            read_etl(path, max_store_bytes, stop, schema_cache, backing);
        if (!input) {
            return std::unexpected(std::move(input.error()));
        }
        return CaptureSnapshot(std::move(*input), stop);
    } catch (const std::exception &error) {
        return std::unexpected(error.what());
    }
}

CaptureSnapshot::CaptureSnapshot(CaptureMetadata metadata,
                                 std::vector<Event> events,
                                 PropertyStore properties,
                                 std::vector<LifetimeRecord> lifecycle,
                                 std::vector<StackWalkRecord> walks,
                                 std::vector<StackDefinition> definitions,
                                 std::size_t stack_remaining,
                                 std::vector<ImageRecord> images)
    : CaptureSnapshot(CaptureInput{metadata,
                                   RecordStore<Event>{std::move(events)},
                                   std::move(properties),
                                   std::move(lifecycle),
                                   std::move(walks),
                                   std::move(definitions),
                                   stack_remaining,
                                   std::move(images),
                                   {},
                                   {},
                                   {}}) {}

CaptureSnapshot::CaptureSnapshot(CaptureInput input, std::stop_token stop)
    : CaptureSnapshot(std::move(input), stop, nullptr) {}

CaptureSnapshot::CaptureSnapshot(CaptureInput input, std::stop_token stop,
                                 std::optional<std::uint64_t> *event_digest)
    : metadata_(std::move(input.metadata)), events_(std::move(input.events)),
      profile_event_indices_(events_.backing()),
      process_memory_event_indices_(events_.backing()),
      futex_event_indices_(events_.backing()),
      properties_(std::move(input.properties)) {
    auto &lifecycle = input.lifecycle;
    auto &images = input.images;
    auto &walks = input.walks;
    auto &definitions = input.definitions;
    auto events = events_.view();
    const auto cancel = [&] {
        if (stop.stop_requested()) {
            throw std::runtime_error(
                "CANCELLED: capture preparation cancelled");
        }
    };
    std::size_t visited = 0;
    const auto checkpoint = [&] {
        if (visited++ % 4096 == 0) {
            cancel();
        }
    };
    cancel();
    Digest digest;
    digest.add("etl2md-model-v8");
    const bool perf = metadata_.source == CaptureSource::perf;
    if (perf) {
        digest.add("perf-v1");
        digest.add(metadata_.clock_origin_ns);
        digest.add(metadata_.source_lost_samples);
        digest.add(metadata_.source_unsupported_records);
        for (auto &metric : metadata_.perf_metrics) {
            metric.timed_stat_deltas = 0;
            metric.rss_members = 0;
            digest.add(metric.type);
            digest.add(metric.config);
            digest.add(metric.sample_type);
            digest.add(metric.name);
        }
    }
    for (const auto value :
         {metadata_.start_filetime, metadata_.duration_ns,
          std::uint64_t{metadata_.cpu_count},
          std::uint64_t{metadata_.pointer_size},
          std::uint64_t{metadata_.buffers_read},
          std::uint64_t{metadata_.buffers_lost},
          std::uint64_t{metadata_.events_lost},
          std::uint64_t{metadata_.metadata_records},
          std::uint64_t{metadata_.lifecycle_budget_exceeded}}) {
        digest.add(value);
    }
    digest.add(metadata_.raw_clock_hz);
    digest.add(metadata_.stack_walks);
    digest.add(metadata_.malformed_walks);
    digest.add(metadata_.stack_references);
    digest.add(metadata_.stack_definitions);
    digest.add(metadata_.malformed_cache_records);

    std::uint64_t previous_time = 0;
    std::uint64_t previous_timed_sequence = 0, previous_unknown_sequence = 0;
    std::size_t first_unknown = events.size();
    bool timed_ties_out_of_order = false, unknown_out_of_order = false;
    bool timed_after_unknown = false;
    std::size_t decoded_samples = 0;
    std::size_t process_memory_records = 0;
    std::size_t futex_records = 0;
    std::size_t disk_candidates = 0;
    bool has_usb_candidates = false;
    bool has_present_starts = false;
    bool has_gpu_records = false;
    const bool has_rss = std::ranges::any_of(metadata_.perf_metrics, &PerfMetric::is_rss);
    std::vector<FutexTracepoint> futex_roles{FutexTracepoint::other};
    if (perf) {
        std::ranges::transform(metadata_.perf_metrics, std::back_inserter(futex_roles), futex_tracepoint);
    }
    const bool has_futex = std::ranges::find(futex_roles, FutexTracepoint::entry) != futex_roles.end() &&
                           std::ranges::find(futex_roles, FutexTracepoint::exit) != futex_roles.end();
    const auto futex_event = [&](const Event &event) {
        // A reused process or thread ID must never complete an earlier wait.
        return futex_lifetime_boundary(event) ||
               (event.event_id == 9 && event.source_event < futex_roles.size() &&
                futex_roles[event.source_event] != FutexTracepoint::other);
    };
    const bool hash_events = !event_digest || !event_digest->has_value();
    for (const auto &event : events) {
        checkpoint();
        process_memory_records += !perf && process_memory_snapshot(event);
        futex_records += has_futex && futex_event(event);
        disk_candidates += DiskIndex::is_candidate(event);
        has_usb_candidates =
            has_usb_candidates || UsbIndex::is_candidate(event);
        has_present_starts = has_present_starts || (!perf && PresentIndex::is_candidate(event));
        has_gpu_records = has_gpu_records || (!perf && GpuRenderIndex::is_candidate(event));
        if (event.time_ns == unknown_time) {
            if (unknown_ == 0) {
                first_unknown = static_cast<std::size_t>(&event - events.data());
            }
            unknown_out_of_order |= event.sequence < previous_unknown_sequence;
            previous_unknown_sequence = event.sequence;
            ++unknown_;
        } else {
            timed_after_unknown |= unknown_ != 0;
            timed_ties_out_of_order |= event.time_ns == previous_time &&
                event.sequence < previous_timed_sequence;
            inversions_ += event.time_ns < previous_time;
            previous_time = event.time_ns;
            previous_timed_sequence = event.sequence;
        }
        if (event.profile_state != ProfileState::other) {
            ++profile_candidates_;
        }
        if (event.profile_state == ProfileState::decoded) {
            ++decoded_samples;
            if (perf_metric(event.source_event)) {
                ++metadata_.perf_metrics[event.source_event - 1].samples;
            }
        }
        const auto payload_index =
            static_cast<std::size_t>(event.payload_state);
        ++payload_counts_.at(payload_index);
        if (hash_events) {
            digest.add(event.sequence);
            digest.add(event.time_ns);
            if (perf && event.provider == ProviderId{}) {
                // A perf record's provider consists of sixteen zero bytes.
                digest.add_zero_bytes<ProviderId{}.size()>();
            } else {
                digest.add({reinterpret_cast<const char *>(event.provider.data()),
                            event.provider.size()});
            }
            digest.add(event.header_pid);
            digest.add(event.header_tid);
            digest.add(event.cpu);
            digest.add(event.event_id);
            digest.add(event.payload_bytes);
            digest.add(event.version);
            digest.add(event.opcode);
            digest.add(event.level);
            digest.add(event.lifecycle);
            digest.add(static_cast<std::uint64_t>(event.profile_state));
            if (perf) {
                digest.add(event.source_event);
                digest.add(event.sample_ticks);
            }
            if (event.profile_state == ProfileState::decoded) {
                digest.add(event.sample.instruction_pointer);
                digest.add(event.sample.thread_id);
                if (!perf) {
                    digest.add(event.sample_ticks);
                }
            }
            digest.add(payload_index);
        }
        const bool timed_stat = perf && event.event_id == perf_stat_record_type &&
            event.time_ns != unknown_time && perf_metric(event.source_event);
        if (hash_events || timed_stat) {
            for (const auto &property : this->properties(event)) {
                const auto name = property_name(property);
                if (timed_stat && name == "perf.stat.delta" &&
                    std::holds_alternative<std::uint64_t>(property.value)) {
                    ++metadata_.perf_metrics[event.source_event - 1].timed_stat_deltas;
                }
                if (hash_events) {
                    digest.add(name);
                    digest.add_property(property.value);
                }
            }
        }
        if (has_rss) {
            if (const auto rss = perf_rss(event)) {
                auto &members = metadata_.perf_metrics[event.source_event - 1].rss_members;
                members |= static_cast<std::uint8_t>(1U << static_cast<unsigned>(rss->member));
            }
        }
    }
    if (event_digest) {
        if (hash_events) {
            *event_digest = digest.value();
        } else {
            digest = Digest{**event_digest};
        }
    }
    if (has_usb_candidates) {
        usb_ = UsbIndex(*this, stop);
    }
    for (const auto &record : lifecycle) {
        checkpoint();
        digest.add(record.time.ns);
        digest.add(record.time.sequence);
        digest.add(record.process_key);
        digest.add(record.pid);
        digest.add(record.tid);
        digest.add(static_cast<std::uint64_t>(record.kind));
        digest.add(static_cast<std::uint64_t>(record.transition));
        digest.add(record.image);
    }
    cancel();
    identities_ = LifetimeIndex(std::move(lifecycle));
    digest.add(metadata_.image_records);
    digest.add(metadata_.unsupported_images);
    digest.add(metadata_.image_budget_exceeded);
    for (const auto &image : images) {
        checkpoint();
        digest.add(image.time.ns);
        digest.add(image.time.sequence);
        digest.add(image.base);
        digest.add(image.size);
        digest.add(image.pid);
        digest.add(image.checksum);
        digest.add(image.timestamp);
        digest.add(static_cast<std::uint64_t>(image.transition));
        digest.add(image.path);
        if (perf && (image.file_offset != 0 || !image.build_id.empty())) {
            digest.add("elf-mapping");
            digest.add(image.file_offset);
            digest.add(image.build_id);
        }
    }
    cancel();
    modules_ = ModuleIndex(identities_, std::move(images));
    for (const auto &walk : walks) {
        checkpoint();
        digest.add(walk.key.ticks);
        digest.add(walk.key.tid);
        digest.add(walk.key.cpu);
        digest.add(walk.pid);
        digest.add(walk.evidence);
        digest.add(walk.cache_key);
        digest.add(walk.arrival_ticks);
        digest.add(walk.kernel);
        digest.add(walk.frames.size());
        for (const auto frame : walk.frames) {
            digest.add(frame);
        }
    }
    for (const auto &definition : definitions) {
        checkpoint();
        digest.add(definition.cache_key);
        digest.add(definition.arrival_ticks);
        digest.add(definition.evidence);
        digest.add(definition.frames.size());
        for (const auto frame : definition.frames) {
            digest.add(frame);
        }
    }

    if (disk_candidates != 0 || input.disk.seen != 0) {
        disk_ = DiskIndex(*this, input.disk, disk_candidates, stop);
    }
    if (input.disk.seen != 0) {
        digest.add("disk-v1");
        digest.add(input.disk.seen);
        for (const auto &record : input.disk.records) {
            checkpoint();
            digest.add(record.time.sequence);
            digest.add(record.irp);
            digest.add(record.disk);
            digest.add(record.bytes);
            digest.add(record.tid);
        }
    }
    if (input.files.requests != 0) {
        digest.add("files-v1");
        digest.add(input.files.seen);
        digest.add(input.files.requests);
        digest.add(input.files.paths_omitted);
        for (const auto &record : input.files.records) {
            checkpoint();
            digest.add(record.time.sequence);
            digest.add(record.key);
            digest.add(record.object);
            digest.add(record.extra);
            digest.add(record.value);
            digest.add(record.tid);
            digest.add(record.path);
        }
        for (const auto &path : input.files.paths) {
            checkpoint();
            digest.add(path);
        }
        files_ = FileIndex(std::move(input.files), identities_, stop);
    }
    if (perf) {
        const auto switch_walks = std::ranges::partition(walks, [&](const auto &walk) {
            checkpoint();
            if (walk.evidence == 0 || walk.evidence > events.size() || walk.frames.empty()) {
                return true;
            }
            // Perf offsets in the unsorted record store use the original sequence.
            const auto &event = events[static_cast<std::size_t>(walk.evidence - 1)];
            const auto *metric = perf_metric(event.source_event);
            return event.sequence != walk.evidence || !metric || metric->type != 2 ||
                metric->name != "sched:sched_switch";
        });
        switch_out_paths_.reserve(static_cast<std::size_t>(switch_walks.size()));
        for (auto &walk : switch_walks) {
            checkpoint();
            const auto &event = events[static_cast<std::size_t>(walk.evidence - 1)];
            const auto process = event.time_ns == unknown_time ? 0 : identities_.at(
                EntityKind::process, walk.pid, {event.time_ns, event.sequence});
            switch_out_paths_.push_back({.scope = {process, 0, process == 0 ? event.sequence : 0},
                                         .raw_pid = walk.pid, .frames = std::move(walk.frames),
                                         .first_sample = event.sequence, .first_walk = walk.evidence,
                                         .first_sample_ns = event.time_ns});
        }
        walks.erase(switch_walks.begin(), switch_walks.end());
        std::ranges::sort(switch_out_paths_, {}, &StackPath::first_sample);
    }
    const auto time_key = [&](const Event &event) {
        checkpoint();
        return std::tuple{event.time_ns, event.sequence};
    };
    constexpr std::size_t max_unknown_scratch = 256;
    if (inversions_ != 0 || timed_ties_out_of_order ||
        (timed_after_unknown && unknown_ > max_unknown_scratch)) {
        std::ranges::sort(events, {}, time_key);
    } else if (timed_after_unknown) {
        // Keep the existing chronology while moving the few untimed records to
        // the end. The scratch space stays bounded even for disk-backed traces.
        std::vector<Event> untimed;
        untimed.reserve(unknown_);
        auto tail = events.subspan(first_unknown);
        auto next = tail.begin();
        for (const auto &event : tail) {
            checkpoint();
            if (event.time_ns == unknown_time) {
                untimed.push_back(event);
            } else {
                *next++ = event;
            }
        }
        if (unknown_out_of_order) {
            std::ranges::sort(untimed, {}, &Event::sequence);
        }
        std::ranges::copy(untimed, next);
    } else if (unknown_out_of_order) {
        std::ranges::sort(events.subspan(first_unknown), {}, time_key);
    }
    if (has_present_starts) {
        presents_ = PresentIndex(*this, stop);
    }
    if (has_gpu_records) {
        gpu_render_ = GpuRenderIndex(*this, stop);
    }
    if (perf) {
        files_ = FileIndex(*this, stop);
        disk_ = DiskIndex(*this, stop);
    }
    if (decoded_samples != 0 || process_memory_records != 0 || futex_records != 0) {
        profile_event_indices_.reserve(decoded_samples);
        process_memory_event_indices_.reserve(process_memory_records);
        futex_event_indices_.reserve(futex_records);
        for (std::size_t index = 0; index < events.size(); ++index) {
            checkpoint();
            if (events[index].profile_state == ProfileState::decoded) {
                profile_event_indices_.push_back(index);
            }
            if (process_memory_records != 0 && process_memory_snapshot(events[index])) {
                process_memory_event_indices_.push_back(index);
            }
            if (futex_records != 0 && futex_event(events[index])) {
                futex_event_indices_.push_back(index);
            }
        }
    }
    cancel();
    stacks_ = StackIndex(*this, std::move(walks), std::move(definitions),
                         input.stack_remaining);
    cancel();
    metadata_.stack_budget_exceeded |= stacks_.over_budget();
    digest.add(metadata_.stack_budget_exceeded);
    if (input.scheduler.seen != 0 || input.scheduler.ready_seen != 0) {
        digest.add("scheduler-v1");
        digest.add(input.scheduler.seen);
        for (const auto &entry : input.scheduler.switches) {
            checkpoint();
            digest.add(entry.time.ns);
            digest.add(entry.time.sequence);
            digest.add(entry.threads.incoming);
            digest.add(entry.threads.outgoing);
            digest.add(entry.cpu);
        }
        if (input.scheduler.has_ready_evidence()) {
            digest.add("ready-v2");
            digest.add(input.scheduler.ready_budget);
            digest.add(input.scheduler.ready_seen);
            for (const auto &entry : input.scheduler.switches) {
                checkpoint();
                digest.add(entry.threads.outgoing_state);
                digest.add(entry.threads.wait_reason);
            }
            for (const auto &entry : input.scheduler.ready) {
                checkpoint();
                digest.add(entry.time.ns);
                digest.add(entry.time.sequence);
                digest.add(entry.tid);
                digest.add(entry.flags);
            }
        }
        scheduler_ = SchedulerIndex(input.scheduler, identities_, stop, events_.backing());
    }
    revision_ = digest.hex();
}

std::optional<PerfRss> CaptureSnapshot::perf_rss(const Event &event) const {
    constexpr std::uint16_t sample_type = 9;
    if (event.event_id != sample_type || event.time_ns == unknown_time ||
        event.header_pid == unknown_os_id || event.header_pid == 0) {
        return std::nullopt;
    }
    const auto *metric = perf_metric(event.source_event);
    if (!metric || !metric->is_rss()) {
        return std::nullopt;
    }
    std::optional<std::uint64_t> member, bytes;
    bool current = false;
    std::uint32_t address_space{};
    for (const auto &property : properties(event)) {
        const auto name = property_name(property);
        if (name == "curr" || name == "mm_id") {
            if (const auto *value = std::get_if<std::uint64_t>(&property.value)) {
                if (name == "curr") {
                    current = *value == 1;
                } else {
                    address_space = *value <= UINT32_MAX ? static_cast<std::uint32_t>(*value) : 0;
                }
            }
        } else if (name == "member" || name == "size") {
            if (const auto *value = std::get_if<std::int64_t>(&property.value);
                value && *value >= 0) {
                (name == "member" ? member : bytes) = static_cast<std::uint64_t>(*value);
            }
        }
    }
    if (!current || !address_space || !member || !bytes) {
        return std::nullopt;
    }
    using enum PerfRssMember;
    switch (*member) {
    case static_cast<unsigned>(file): return PerfRss{file, *bytes, address_space};
    case static_cast<unsigned>(anonymous): return PerfRss{anonymous, *bytes, address_space};
    case static_cast<unsigned>(shared): return PerfRss{shared, *bytes, address_space};
    default: return std::nullopt;
    }
}

EventContext CaptureSnapshot::context(const Event &event, LifetimeIndex::LookupCache *cache) const {
    if (event.lifecycle) {
        return identities_.evidence(event.sequence).value_or(EventContext{});
    }
    const EventTime time{event.time_ns, event.sequence};
    const auto lookup = [&](EntityKind kind, std::uint32_t id) {
        return cache ? identities_.at(kind, id, time, *cache) : identities_.at(kind, id, time);
    };
    const bool sample = event.profile_state == ProfileState::decoded;
    const bool use_header_pid = !sample || metadata_.source == CaptureSource::perf;
    auto process_id = use_header_pid
        ? lookup(EntityKind::process, event.header_pid) : 0;
    auto thread_id = lookup(EntityKind::thread, sample ? event.sample.thread_id : event.header_tid);
    if (const auto *thread = identities_.by_id(EntityKind::thread, thread_id)) {
        if (!sample && event.header_pid != unknown_os_id &&
            event.header_pid != thread->owner_pid) {
            thread_id = 0;
        } else if (thread->owner_instance != 0) {
            const auto owner = use_header_pid && thread->owner_pid == event.header_pid
                ? process_id
                : lookup(EntityKind::process, thread->owner_pid);
            if (thread->owner_instance == owner) {
                process_id = owner;
            } else {
                thread_id = 0;
            }
        }
    }
    return {process_id, thread_id};
}

std::uint32_t CaptureSnapshot::module_for(const Event &event,
                                          std::uint64_t address) const {
    if (modules_.modules().empty()) {
        return 0;
    }
    const EventTime time{event.time_ns, event.sequence};
    if (is_kernel_address(metadata_.pointer_size, address)) {
        return modules_.at(0, time, address);
    }
    const auto process = context(event).process;
    return process != 0 ? modules_.at(process, time, address) : 0;
}

SymbolAddress CaptureSnapshot::symbol_address(const Event &event,
                                              std::uint64_t address) const {
    return module_offset(modules_, module_for(event, address), address);
}

SymbolAddress CaptureSnapshot::symbol_address(const StackPath &stack,
                                              std::uint64_t address) const {
    const bool kernel = is_kernel_address(metadata_.pointer_size, address);
    if (!kernel && stack.scope.process == 0) {
        return {};
    }
    const auto time = EventTime{stack.first_sample_ns, stack.first_sample};
    const auto id =
        modules_.at(kernel ? 0 : stack.scope.process, time, address);
    return module_offset(modules_, id, address);
}

const StackPath *CaptureSnapshot::switch_out_path(std::uint64_t sequence) const {
    const auto path = std::ranges::lower_bound(switch_out_paths_, sequence, {}, &StackPath::first_sample);
    return path != switch_out_paths_.end() && path->first_sample == sequence ? &*path : nullptr;
}

std::span<const std::uint64_t> CaptureSnapshot::switch_out_callchain(std::uint64_t sequence) const {
    const auto *path = switch_out_path(sequence);
    return path ? std::span(path->frames) : std::span<const std::uint64_t>{};
}

std::span<const Property>
CaptureSnapshot::properties(const Event &event) const {
    if (event.first_property > properties_.values.size() ||
        event.property_count >
            properties_.values.size() - event.first_property) {
        throw std::out_of_range("event property range is outside the snapshot");
    }
    return std::span{properties_.values}.subspan(event.first_property,
                                                 event.property_count);
}

std::string_view
CaptureSnapshot::property_name(const Property &property) const {
    return properties_.names.at(property.name);
}


std::string provider_text(const ProviderId &provider) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string text;
    text.reserve(36);
    for (std::size_t index = 0; index < provider.size(); ++index) {
        if (index == 4 || index == 6 || index == 8 || index == 10) {
            text += '-';
        }
        const auto byte = provider[index];
        text += digits[byte >> 4];
        text += digits[byte & 15];
    }
    return text;
}

Result<ProviderId> parse_provider(std::string_view value) {
    constexpr std::size_t guid_text_size = 36;
    constexpr std::size_t hex_digits_per_byte = 2;
    if (value.size() == guid_text_size + 2 && value.front() == '{' &&
        value.back() == '}') {
        value = value.substr(1, guid_text_size);
    }
    if (value.size() != guid_text_size) {
        return std::unexpected("INVALID_FILTER: expected a provider GUID");
    }
    ProviderId provider{};
    for (std::size_t index = 0; index < provider.size(); ++index) {
        if (index == 4 || index == 6 || index == 8 || index == 10) {
            if (value.front() != '-') {
                return std::unexpected(
                    "INVALID_FILTER: expected a provider GUID");
            }
            value.remove_prefix(1);
        }
        unsigned byte = 0;
        const auto *first = value.data();
        const auto *end = first + hex_digits_per_byte;
        const auto parsed = std::from_chars(first, end, byte, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != end) {
            return std::unexpected("INVALID_FILTER: expected a provider GUID");
        }
        provider[index] = static_cast<std::uint8_t>(byte);
        value.remove_prefix(hex_digits_per_byte);
    }
    return provider;
}

std::uint64_t relative_ns(std::int64_t time_filetime,
                          std::int64_t origin_filetime) {
    constexpr std::uint64_t ns_per_tick = 100;
    if (origin_filetime <= 0 || time_filetime < origin_filetime) {
        return unknown_time;
    }
    const auto ticks =
        static_cast<std::uint64_t>(time_filetime - origin_filetime);
    if (ticks > unknown_time / ns_per_tick) {
        return unknown_time;
    }
    return ticks * ns_per_tick;
}

} // namespace etl2md
