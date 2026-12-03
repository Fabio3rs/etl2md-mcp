#include "etl2md/capture.hpp"

#include "digest.hpp"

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
    : metadata_(input.metadata), events_(std::move(input.events)),
      profile_event_indices_(events_.backing()),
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
    std::size_t decoded_samples = 0;
    std::size_t disk_candidates = 0;
    bool has_usb_candidates = false;
    for (const auto &event : events) {
        checkpoint();
        disk_candidates += DiskIndex::is_candidate(event);
        has_usb_candidates =
            has_usb_candidates || UsbIndex::is_candidate(event);
        if (event.time_ns == unknown_time) {
            ++unknown_;
        } else {
            inversions_ += event.time_ns < previous_time;
            previous_time = event.time_ns;
        }
        digest.add(event.sequence);
        digest.add(event.time_ns);
        digest.add({reinterpret_cast<const char *>(event.provider.data()),
                    event.provider.size()});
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
        if (event.profile_state != ProfileState::other) {
            ++profile_candidates_;
        }
        if (event.profile_state == ProfileState::decoded) {
            ++decoded_samples;
            digest.add(event.sample.instruction_pointer);
            digest.add(event.sample.thread_id);
            digest.add(event.sample_ticks);
        }
        const auto payload_index =
            static_cast<std::size_t>(event.payload_state);
        ++payload_counts_.at(payload_index);
        digest.add(payload_index);
        for (const auto &property : this->properties(event)) {
            digest.add(property_name(property));
            digest.add_property(property.value);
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
    const auto time_key = [&](const Event &event) {
        checkpoint();
        return std::tuple{event.time_ns, event.sequence};
    };
    if (!std::ranges::is_sorted(events, {}, time_key)) {
        std::ranges::sort(events, {}, time_key);
    }
    if (decoded_samples != 0) {
        profile_event_indices_.reserve(decoded_samples);
        for (std::size_t index = 0; index < events.size(); ++index) {
            checkpoint();
            if (events[index].profile_state == ProfileState::decoded) {
                profile_event_indices_.push_back(index);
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
        scheduler_ = SchedulerIndex(input.scheduler, identities_, stop);
    }
    revision_ = digest.hex();
}

EventContext CaptureSnapshot::context(const Event &event) const {
    if (event.lifecycle) {
        return identities_.evidence(event.sequence).value_or(EventContext{});
    }
    const EventTime time{event.time_ns, event.sequence};
    const bool sample = event.profile_state == ProfileState::decoded;
    auto process_id =
        sample ? 0
               : identities_.at(EntityKind::process, event.header_pid, time);
    auto thread_id = identities_.at(
        EntityKind::thread, sample ? event.sample.thread_id : event.header_tid,
        time);
    if (const auto *thread = identities_.by_id(EntityKind::thread, thread_id)) {
        const auto owner =
            identities_.at(EntityKind::process, thread->owner_pid, time);
        if ((!sample && event.header_pid != unknown_os_id &&
             event.header_pid != thread->owner_pid) ||
            (thread->owner_instance != 0 && thread->owner_instance != owner)) {
            thread_id = 0;
        } else if (thread->owner_instance != 0) {
            process_id = owner;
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
