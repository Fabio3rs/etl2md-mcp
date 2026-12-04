#include "test_support.hpp"
#include "etl2md/query.hpp"
#include "../../src/core/process_memory.hpp"

#include <algorithm>

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <evntcons.h>
#include <evntrace.h>

#include "../../src/backends/etw/tdh_decode.hpp"

namespace etl2md::test {

void test_process_memory_payload() {
    using namespace etl2md;
    constexpr GUID provider{0xd1d93ef7,
                            0xe1f2,
                            0x4f45,
                            {0x99, 0x43, 0x03, 0xd2, 0x45, 0xfe, 0x6c, 0x00}};
    for (const bool x86 : {false, true}) {
        const auto wide_count = x86 ? 0 : (1ULL << 32) + 7;
        std::vector<std::byte> bytes;
        const auto append = [&](auto value) {
            const auto data = std::as_bytes(std::span{&value, 1});
            bytes.insert(bytes.end(), data.begin(), data.end());
        };
        append(std::uint32_t{2});
        for (std::uint32_t pid : {42u, 43u}) {
            append(pid);
            for (unsigned field = 0; field < (x86 ? 4u : 8u); ++field) {
                if (x86) {
                    append(static_cast<std::uint32_t>(field));
                } else {
                    append(static_cast<std::uint64_t>(wide_count + field));
                }
            }
        }
        EVENT_RECORD record{};
        record.EventHeader.ProviderId = provider;
        record.EventHeader.EventDescriptor.Id = 2;
        record.EventHeader.EventDescriptor.Version = x86 ? 1 : 2;
        record.EventHeader.Flags = x86 ? EVENT_HEADER_FLAG_32_BIT_HEADER
                                       : EVENT_HEADER_FLAG_64_BIT_HEADER;
        record.UserData = bytes.data();
        record.UserDataLength = static_cast<USHORT>(bytes.size());
        Event event{.provider = normalize_guid(provider),
                    .event_id = 2,
                    .version = record.EventHeader.EventDescriptor.Version};
        auto limited_event = event;
        TdhDecoder decoder(default_store_bytes / 4, SchemaCache::reuse);
        decoder.decode(record, event);
        check(event.payload_state == PayloadState::decoded &&
                  event.property_count == (x86 ? 11 : 19),
              "working-set snapshot lost rows or fields");
        auto properties = decoder.take_properties();
        const auto value = [&](std::string_view name) {
            const auto field = std::ranges::find_if(
                properties.values, [&](const Property &item) {
                    return properties.names[item.name] == name;
                });
            check(field != properties.values.end(),
                  "missing working-set property");
            return std::get<std::uint64_t>(field->value);
        };
        check(value("Count") == 2 &&
                  value("WSCommitInfo[pid=42].ProcessID") == 42 &&
                  value("WSCommitInfo[pid=43].ProcessID") == 43 &&
                  value("WSCommitInfo[pid=43].WorkingSetPageCount") ==
                      wide_count,
              "working-set decoder lost PID or pointer-sized value");
        TdhDecoder limited(256, SchemaCache::reuse);
        limited.decode(record, limited_event);
        check(limited_event.payload_state == PayloadState::budget_exceeded &&
                  limited_event.property_count == 0 &&
                  limited.take_properties().values.empty(),
              "working-set array exceeded the decode budget");
        Event truncated{.provider = event.provider, .event_id = 2, .version = event.version};
        --record.UserDataLength;
        TdhDecoder malformed(default_store_bytes / 4, SchemaCache::reuse);
        malformed.decode(record, truncated);
        check(truncated.property_count <= 1,
              "truncated working-set array exposed process measurements");
    }
}

void test_usbport() {
    using namespace etl2md;
    // Packed bulk/interrupt payload fields in the installed USBPORT manifest.
    // The controller, device and endpoint prefixes include the fixed PortPath.
    constexpr GUID provider{0xc88a4ef5,
                            0xd048,
                            0x4013,
                            {0x94, 0x08, 0xe0, 0x4b, 0x7d, 0xb2, 0x81, 0x4a}};
    TdhDecoder decoder(default_store_bytes / 4, SchemaCache::reuse);
    std::vector<Event> events;
    const auto emit = [&](std::uint16_t id, std::uint64_t request,
                          std::uint32_t bytes, std::uint32_t status,
                          bool truncated = false) {
        const bool iso = id == 27 || id == 72;
        std::vector<std::byte> payload;
        const auto append = [&](const auto &value) {
            const auto range = std::as_bytes(std::span{&value, 1});
            payload.insert(payload.end(), range.begin(), range.end());
        };
        append(std::uint64_t{1});
        append(std::uint32_t{1});
        append(std::array<std::uint16_t, 4>{2, 0, 0x1234, 0x5678});
        append(std::uint64_t{2});
        append(std::array<std::uint16_t, 2>{0x1234, 0x0102});
        append(std::array<std::uint32_t, 9>{1, 2, 0, 0, 0, 0, 0, 2, 3});
        append(std::array<std::uint64_t, 3>{4, 3, 2});
        append(std::array<std::uint8_t, 4>{7, 5, 0x81, 2});
        append(std::uint16_t{64});
        append(std::uint8_t{1});
        append(std::array<std::uint64_t, 2>{request, request + 0x1000});
        if (iso) {
            append(std::uint16_t{2});
        }
        append(std::array<std::uint16_t, 2>{
            static_cast<std::uint16_t>(iso ? 188 : 128),
            static_cast<std::uint16_t>(iso ? 10 : 9)});
        append(status);
        append(std::array<std::uint64_t, 3>{2, 0, 3});
        if (!truncated) {
            append(std::array<std::uint32_t, 2>{1, bytes});
            append(std::array<std::uint64_t, 11>{});
            if (iso) {
                append(std::array<std::uint32_t, 3>{10, 4, id == 72 ? 1U : 0U});
                append(std::array<std::uint32_t, 6>{0, 64, 0, 128, 64, 0});
            }
            if (id == 71) {
                append(std::uint16_t{3});
                append(std::array<std::uint8_t, 3>{0x11, 0x22, 0x33});
            }
        }
        EVENT_RECORD record{};
        record.EventHeader.ProviderId = provider;
        record.EventHeader.Flags = EVENT_HEADER_FLAG_64_BIT_HEADER;
        const auto opcode = static_cast<UCHAR>(id == 26 || id == 27   ? 25
                                               : id == 70 || id == 72 ? 26
                                                                      : 27);
        record.EventHeader.EventDescriptor = {
            id,
            0,
            16,
            4,
            opcode,
            static_cast<USHORT>(iso ? 13 : 12),
            0x8000000000000001ULL};
        record.UserData = payload.data();
        record.UserDataLength = static_cast<USHORT>(payload.size());
        const auto sequence = events.size() + 1;
        Event event{.sequence = sequence,
                    .time_ns = sequence * 100,
                    .provider = normalize_guid(provider),
                    .event_id = id,
                    .payload_bytes = record.UserDataLength,
                    .opcode = opcode};
        decoder.decode(record, event);
        events.push_back(event);
    };
    emit(26, 0x100, 4096, 0);
    emit(71, 0x100, 1024, 0);
    emit(26, 0x100, 512, 0);
    emit(70, 0x100, 0, 0xc0000001U);
    emit(70, 0x200, 256, 0, true);
    emit(70, 0x300, 64, 0xc0000002U);
    emit(27, 0x400, 1024, 0);
    emit(72, 0x400, 256, 0);
    auto properties = decoder.take_properties();
    const CaptureSnapshot dispatch_only({}, {events.front()}, properties);
    const CaptureSnapshot capture({}, std::move(events),
                                  std::move(properties));
    const auto usb = capture.usb().operations();
    check(usb.size() == 4 && capture.usb().seen() == 8 &&
              capture.usb().undecoded() == 1,
          "USBPORT TDH templates did not retain usable completions");
    check(usb[0].provider == UsbProvider::usbport && !usb[0].nt_status &&
              usb[0].requested_bytes == 4096 &&
              usb[0].transferred_bytes == 1024 &&
              usb[0].started == EventTime{100, 1},
          "USBPORT length came from the wrong field or lost its dispatch");
    check(usb[1].requested_bytes == 512 && !usb[1].transferred_bytes &&
              usb[1].usbd_status == 0xc0000001U &&
              !usb[2].transferred_bytes && !usb[2].requested_bytes,
          "USBPORT failure or orphan altered correlation or byte coverage");
    check(usb[3].kind == UsbTransfer::isochronous &&
              usb[3].requested_bytes == 1024 &&
              usb[3].transferred_bytes == 256 && usb[3].packets &&
              usb[3].packets->total == 4 && usb[3].packets->errors == 1 &&
              usb[3].started == EventTime{700, 7},
          "USBPORT isochronous metadata did not survive the schema plan");
    const auto page = query_markdown(capture, {.view = View::usb_io});
    check(page && page->text.find("| USBPORT | Isochronous | 1024 | 256 | "
                                  "100 | 0 | 0x0 | N/A | 4 | 1 | E7 | E8 |") !=
                      std::string::npos,
          "USBPORT Markdown did not preserve the distinct status fields");
    const auto ranked = execute_query(
        capture, {.view = View::usb_io, .sort = QuerySort::duration_desc});
    check(
        ranked && ranked->items.size() == 4 &&
            std::get<UsbOperation>(ranked->items[0]).completed.sequence == 2 &&
            std::get<UsbOperation>(ranked->items[1]).completed.sequence == 4 &&
            std::get<UsbOperation>(ranked->items[2]).completed.sequence == 8 &&
            std::get<UsbOperation>(ranked->items[3]).completed.sequence == 6,
        "equal durations must preserve index order and unknown durations sort "
        "last");
    QuerySpec finding{.view = View::findings,
                      .rule = FindingRule::usb_latency,
                      .threshold = 100,
                      .min_samples = 3};
    const auto slow = execute_query(capture, finding);
    check(slow && slow->matched_items == 3 &&
              slow->findings->observations == 3 && slow->findings->candidates == 4 &&
              std::get<UsbOperation>(slow->items.front()).completed.sequence == 2,
          "USB latency detector lost exact-threshold pairs or counted an orphan");
    finding.min_samples = 4;
    const auto insufficient = execute_query(capture, finding);
    check(insufficient && insufficient->matched_items == 0,
          "USB latency detector ignored the observation minimum");

    const auto failed = execute_query(capture, {.view = View::findings, .rule = FindingRule::usb_failures,
                                                 .threshold = 2, .min_samples = 4});
    check(failed && failed->matched_items == 2 && failed->findings->observations == 4 &&
              failed->findings->usb_failed_completions == 2 &&
              std::get<UsbOperation>(failed->items.back()).completed.sequence == 6 &&
              std::get<UsbOperation>(failed->items.back()).started.sequence == 0,
          "USB failure detection lost an orphan or counted an isochronous packet error as a completion failure");

    const auto diagnosed = execute_query(dispatch_only, {.view = View::diagnose});
    check(diagnosed && std::ranges::any_of(diagnosed->items, [](const auto &item) {
              const auto &row = std::get<DiagnosisRow>(item);
              return row.rule == FindingRule::usb_failures && row.state == DiagnosisState::missing && !row.evidence;
          }), "USB dispatches without completions must report missing evidence for the failure rule");
}

} // namespace etl2md::test
