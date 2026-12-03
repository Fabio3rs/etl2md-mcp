#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <evntprov.h>
#include <evntrace.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <string_view>

namespace {

constexpr GUID provider{0x0a2ec020,
                        0x5ab3,
                        0x4317,
                        {0x95, 0x91, 0xfa, 0x03, 0xdc, 0xe6, 0x38, 0x44}};
constexpr GUID ucx{0x36da592d,
                   0xe43a,
                   0x4e28,
                   {0xaf, 0x6f, 0x4b, 0xc5, 0x7c, 0x5a, 0x11, 0xe8}};

struct Properties {
    EVENT_TRACE_PROPERTIES properties{};
    wchar_t logger_name[128]{};
    wchar_t log_file[2048]{};
};

int fail(const char *call, ULONG status) {
    std::cerr << call << " failed: " << status << '\n';
    return 1;
}

ULONG write_usb_events(REGHANDLE registration, bool iso) {
    // UCX templates from the Windows publisher, using synthetic identifiers
    // and a fixed toy sample for the with-data variants.
    const auto write = [&](USHORT id, std::uintptr_t request,
                           std::uint32_t bytes, std::uint32_t status,
                           bool truncated, std::uint16_t logged_packets,
                           std::uint32_t packet_errors) {
        const bool completion = id != (iso ? 30 : 26);
        const bool with_data = id == 28 || id == 32;
        const auto keyword = with_data            ? 0x8000000000000080ULL
                             : completion && !iso ? 0x8000000000000040ULL
                                                  : 0x80000000000001c0ULL;
        const EVENT_DESCRIPTOR event{id,
                                     0,
                                     16,
                                     4,
                                     static_cast<UCHAR>(completion ? 2 : 1),
                                     static_cast<USHORT>(iso ? 22 : 21),
                                     keyword};
        const std::array<std::uintptr_t, 5> context{1, 2, 3, request,
                                                    request + 0x1000};
        constexpr std::uint16_t bulk_urb_length =
            sizeof(void *) == 8 ? 128 : 72;
        const std::array<std::uint16_t, 2> header{
            static_cast<std::uint16_t>(bulk_urb_length + (iso ? 60 : 0)),
            static_cast<std::uint16_t>(iso ? 10 : 9)};
        const std::array<std::uintptr_t, 3> handles{2, 0, 3};
        const std::array<std::uint32_t, 2> transfer{1, bytes};
        const std::array<std::uintptr_t, 11> reserved{};
        const std::array<std::uintptr_t, 6> short_reserved{};
        const std::array<std::uint8_t, 3> bus_sample{0x11, 0x22, 0x33};
        const std::uint16_t data_length = bus_sample.size();
        const std::array<std::uint32_t, 3> iso_info{11, 4, packet_errors};
        const std::array<std::uint32_t, 6> iso_descriptors{0,   256, 0,
                                                           256, 256, 0};
        std::array<EVENT_DATA_DESCRIPTOR, 12> payload{};
        ULONG count{};
        const auto add = [&](const auto &value) {
            EventDataDescCreate(&payload[count++], &value, sizeof(value));
        };
        add(context);
        if (iso) {
            add(logged_packets);
        }
        add(header);
        add(status);
        add(handles);
        if (!truncated || iso) {
            add(transfer);
            add(reserved);
            if (iso) {
                add(iso_info);
                if (truncated) {
                    EventDataDescCreate(&payload[count++],
                                        iso_descriptors.data(), 12);
                } else if (logged_packets != 0) {
                    add(iso_descriptors);
                }
            }
            if (completion) {
                add(status);
            }
            if (with_data) {
                add(data_length);
                add(bus_sample);
            }
        } else {
            add(transfer);
            add(short_reserved);
        }
        return EventWrite(registration, &event, count, payload.data());
    };
    struct Transfer {
        USHORT id;
        std::uintptr_t request;
        std::uint32_t bytes;
        std::uint32_t status{};
        bool truncated{};
        std::uint16_t logged_packets{};
        std::uint32_t packet_errors{};
    };
    constexpr std::array transfers{
        Transfer{26, 0x100, 4096},
        Transfer{28, 0x100, 1024},
        Transfer{26, 0x100, 512}, // Sequential address reuse.
        Transfer{27, 0x100, 0, 0xc0000001},
        Transfer{27, 0x200, 256, 0, true},
        Transfer{26, 0x300, 256},
        Transfer{26, 0x300, 256}, // Two starts with the same identifiers.
        Transfer{27, 0x300, 128},
        Transfer{27, 0x400, 64},  // Dispatch outside the observed trace.
        Transfer{26, 0x500, 128}, // No completion observed.
    };
    constexpr std::array iso_transfers{
        Transfer{30, 0x100, 4096, 0, false, 2},
        Transfer{32, 0x100, 1024, 0, false, 2, 1},
        Transfer{30, 0x200, 512, 0, false, 2},
        Transfer{31, 0x200, 128, 0, true, 5}, // Only one descriptor is present.
        Transfer{31, 0x300, 64},              // No captured descriptors.
        Transfer{31, 0x400, 0, 0xc0000001, false, 0, 4},
    };
    const auto rows = iso ? std::span<const Transfer>(iso_transfers)
                          : std::span<const Transfer>(transfers);
    for (const auto &transfer : rows) {
        const auto status =
            write(transfer.id, transfer.request, transfer.bytes,
                  transfer.status, transfer.truncated, transfer.logged_packets,
                  transfer.packet_errors);
        if (status != ERROR_SUCCESS) {
            return status;
        }
    }
    return ERROR_SUCCESS;
}

ULONG WINAPI scheduler_callback(WMIDPREQUESTCODE request, PVOID context,
                                ULONG *, PVOID buffer) {
    if (request == WMI_ENABLE_EVENTS) {
        static_cast<std::atomic<TRACEHANDLE> *>(context)->store(
            GetTraceLoggerHandle(buffer));
    }
    return ERROR_SUCCESS;
}

int make_scheduler_etl(const std::wstring &name, std::wstring_view path,
                       bool ready_switch) {
    constexpr GUID control{0x67920f1c,
                           0x3afd,
                           0x4827,
                           {0xa0, 0x7d, 0xe9, 0x36, 0xf0, 0x12, 0x8b, 0x65}};
    GUID thread{0x3d6fa8d1,
                0xfe05,
                0x11d0,
                {0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c}};
    TRACE_GUID_REGISTRATION task{&thread, nullptr};
    std::atomic<TRACEHANDLE> logger{};
    TRACEHANDLE registration{};
    auto status = RegisterTraceGuidsW(scheduler_callback, &logger, &control, 1,
                                      &task, nullptr, nullptr, &registration);
    if (status != ERROR_SUCCESS) {
        return fail("RegisterTraceGuidsW", status);
    }
    Properties block;
    auto &p = block.properties;
    p.Wnode.BufferSize = sizeof(block);
    p.Wnode.Guid = control;
    p.Wnode.ClientContext = 1;
    p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.BufferSize = 64;
    p.LogFileMode = EVENT_TRACE_PRIVATE_LOGGER_MODE |
                    EVENT_TRACE_PRIVATE_IN_PROC |
                    EVENT_TRACE_FILE_MODE_SEQUENTIAL;
    p.LoggerNameOffset = offsetof(Properties, logger_name);
    p.LogFileNameOffset = offsetof(Properties, log_file);
    std::ranges::copy(path, block.log_file);
    TRACEHANDLE session{};
    status = StartTraceW(&session, name.c_str(), &p);
    if (status != ERROR_SUCCESS) {
        UnregisterTraceGuids(registration);
        return fail("StartTraceW", status);
    }
    status = EnableTrace(TRUE, 0, 4, &control, session);
    if (status == ERROR_SUCCESS) {
        DWORD_PTR process_mask{}, system_mask{};
        if (!GetProcessAffinityMask(GetCurrentProcess(), &process_mask,
                                    &system_mask) ||
            process_mask == 0) {
            status = ERROR_INVALID_PARAMETER;
        } else {
            const auto cpu_mask = process_mask & (DWORD_PTR{0} - process_mask);
            if (!SetThreadAffinityMask(GetCurrentThread(), cpu_mask)) {
                status = GetLastError();
            }
        }
    }
    if (status == ERROR_SUCCESS) {
        struct Switch {
            EVENT_TRACE_HEADER header{};
            std::array<std::uint32_t, 6> payload{};
        };
        Switch event;
        event.header.Size = sizeof(event);
        event.header.Flags = WNODE_FLAG_TRACED_GUID;
        event.header.Guid = thread;
        event.header.Class.Type = 36;
        event.header.Class.Version = 2;
        event.header.Class.Level = 4;
        constexpr std::array<std::array<std::uint32_t, 2>, 5> transitions{
            {{900, 0}, {901, 900}, {900, 901}, {902, 777}, {0, 902}}};
        for (const auto &transition : transitions) {
            std::ranges::copy(transition, event.payload.begin());
            // OldThreadState is the third byte of the fourth payload word.
            event.payload[3] =
                ready_switch && transition[1] == 900 ? 1U << 16 : 0;
            status = TraceEvent(logger.load(), &event.header);
            if (status != ERROR_SUCCESS) {
                break;
            }
            Sleep(2);
        }
    }
    const auto stopped =
        ControlTraceW(session, name.c_str(), &p, EVENT_TRACE_CONTROL_STOP);
    UnregisterTraceGuids(registration);
    if (status != ERROR_SUCCESS) {
        return fail("EnableTrace/TraceEvent", status);
    }
    return stopped == ERROR_SUCCESS ? 0 : fail("ControlTraceW", stopped);
}

template <std::size_t N> auto metadata(const char (&body)[N]) {
    // TraceLogging metadata prefixes the body with its total 16-bit size.
    std::array<char, N + 1> bytes{};
    static_assert(bytes.size() < 256);
    bytes[0] = static_cast<char>(bytes.size());
    std::copy_n(body, N - 1, bytes.begin() + 2);
    return bytes;
}

ULONG write_typed_events(REGHANDLE registration) {
    // The MinGW SDK declaration omits EventProviderSetTraits (value 2).
    using SetInformation = ULONG(WINAPI *)(REGHANDLE, ULONG, void *, ULONG);
    const auto set_information =
        reinterpret_cast<SetInformation>(GetProcAddress(
            GetModuleHandleW(L"advapi32.dll"), "EventSetInformation"));
    if (!set_information) {
        return ERROR_NOT_SUPPORTED;
    }
    auto traits = metadata("etl2md.fixture\0");
    const auto result = set_information(registration, 2, traits.data(),
                                        static_cast<ULONG>(traits.size()));
    if (result != ERROR_SUCCESS) {
        return result;
    }
    // Both layouts share the same ETW provider and descriptor including ID=0.
    // Strings describe the schema, while EventWrite takes independent payloads.
    const auto io = metadata("\0Io\0Operation\0\1"
                             "Bytes\0\12"
                             "Success\0\15");
    const auto summary = metadata("\0Summary\0Details\0\230\2"
                                  "Note\0\202\43"
                                  "Delta\0\7");
    EVENT_DESCRIPTOR descriptor{};
    descriptor.Channel = 11; // WINEVENT_CHANNEL_TRACELOGGING
    descriptor.Level = 4;
    std::array<EVENT_DATA_DESCRIPTOR, 5> descriptors{};
    EventDataDescCreate(&descriptors[0], traits.data(),
                        static_cast<ULONG>(traits.size()));
    descriptors[0].Reserved = 2; // EVENT_DATA_DESCRIPTOR_TYPE_PROVIDER_METADATA

    const auto set_schema = [&](const auto &schema) {
        EventDataDescCreate(&descriptors[1], schema.data(),
                            static_cast<ULONG>(schema.size()));
        descriptors[1].Reserved =
            1; // EVENT_DATA_DESCRIPTOR_TYPE_EVENT_METADATA
    };
    const auto write_io = [&](std::uint64_t bytes, bool truncated) {
        set_schema(io);
        constexpr wchar_t operation[] = L"Read | <tag>\n\u00e7";
        const std::uint32_t success = 1;
        EventDataDescCreate(&descriptors[2], operation, sizeof(operation));
        EventDataDescCreate(&descriptors[3], &bytes,
                            truncated ? sizeof(std::uint32_t) : sizeof(bytes));
        EventDataDescCreate(&descriptors[4], &success, sizeof(success));
        return EventWrite(registration, &descriptor, truncated ? 4 : 5,
                          descriptors.data());
    };
    if (const auto written = write_io(9007199254740993ULL, false);
        written != ERROR_SUCCESS) {
        return written;
    }
    set_schema(summary);
    constexpr char text[] = "Nota UTF-8 \xc3\xa7";
    const std::int32_t delta = -12;
    EventDataDescCreate(&descriptors[2], text, sizeof(text));
    EventDataDescCreate(&descriptors[3], &delta, sizeof(delta));
    if (const auto written =
            EventWrite(registration, &descriptor, 4, descriptors.data());
        written != ERROR_SUCCESS) {
        return written;
    }
    if (const auto written = write_io(9007199254740992ULL, false);
        written != ERROR_SUCCESS) {
        return written;
    }
    if (const auto written = write_io(9007199254740995ULL, false);
        written != ERROR_SUCCESS) {
        return written;
    }
    return write_io(0, true);
}

} // namespace

int wmain(int argc, wchar_t **argv) {
    const bool typed = argc == 3 && std::wstring_view(argv[2]) == L"--typed";
    const bool stress = argc == 3 && std::wstring_view(argv[2]) == L"--large";
    const bool iso = argc == 3 && std::wstring_view(argv[2]) == L"--usb-iso";
    const bool usb =
        iso || (argc == 3 && std::wstring_view(argv[2]) == L"--usb");
    const bool ready_switch =
        argc == 3 && std::wstring_view(argv[2]) == L"--scheduler-ready";
    const bool scheduler =
        ready_switch ||
        (argc == 3 && std::wstring_view(argv[2]) == L"--scheduler");
    if ((argc != 2 && !typed && !stress && !scheduler && !usb) ||
        std::wstring_view(argv[1]).size() >= 2000) {
        return 2;
    }
    const auto name = L"etl2md-test-" + std::to_wstring(GetCurrentProcessId());
    if (scheduler) {
        return make_scheduler_etl(name, argv[1], ready_switch);
    }
    Properties block;
    const auto &event_provider = usb ? ucx : provider;
    auto &properties = block.properties;
    properties.Wnode.BufferSize = sizeof(block);
    properties.Wnode.Guid = event_provider;
    properties.Wnode.ClientContext = 1;
    properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    properties.LogFileMode = EVENT_TRACE_PRIVATE_LOGGER_MODE |
                             EVENT_TRACE_PRIVATE_IN_PROC |
                             EVENT_TRACE_FILE_MODE_SEQUENTIAL;
    properties.BufferSize = 64;
    properties.MinimumBuffers = stress ? 32 : 2;
    properties.MaximumBuffers = stress ? 64 : 4;
    properties.LoggerNameOffset = offsetof(Properties, logger_name);
    properties.LogFileNameOffset = offsetof(Properties, log_file);
    const std::wstring_view path(argv[1]);
    std::ranges::copy(path, block.log_file);

    REGHANDLE registration{};
    auto status =
        EventRegister(&event_provider, nullptr, nullptr, &registration);
    if (status != ERROR_SUCCESS) {
        return fail("EventRegister", status);
    }
    TRACEHANDLE session{};
    status = StartTraceW(&session, name.c_str(), &properties);
    if (status != ERROR_SUCCESS) {
        EventUnregister(registration);
        return fail("StartTraceW", status);
    }
    const char *operation = "EnableTraceEx2";
    status =
        EnableTraceEx2(session, &event_provider,
                       EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, 0, 0, 0, nullptr);
    if (status == ERROR_SUCCESS && typed) {
        operation = "EventWrite (typed fixture)";
        status = write_typed_events(registration);
    } else if (status == ERROR_SUCCESS && usb) {
        operation = "EventWrite (USB fixture)";
        status = write_usb_events(registration, iso);
    } else if (status == ERROR_SUCCESS) {
        const unsigned long count = stress ? 2'200'000 : 128;
        constexpr unsigned long events_per_batch = 16'384;
        for (unsigned long value = 0; value < count; ++value) {
            // Drain the private logger before the next burst can fill its pool.
            if (stress && value != 0 && value % events_per_batch == 0) {
                operation = "ControlTraceW (flush)";
                status = ControlTraceW(session, name.c_str(), &properties,
                                       EVENT_TRACE_CONTROL_FLUSH);
                if (status != ERROR_SUCCESS) {
                    break;
                }
            }
            EVENT_DESCRIPTOR event{};
            event.Id = static_cast<USHORT>(1 + value % 4);
            event.Version = 1;
            event.Level = 4;
            EVENT_DATA_DESCRIPTOR payload{};
            EventDataDescCreate(&payload, &value, sizeof(value));
            operation = "EventWrite";
            status = EventWrite(registration, &event, 1, &payload);
            if (status != ERROR_SUCCESS) {
                std::cerr << "Fixture event sequence: " << value << '\n';
                break;
            }
        }
    }
    const auto stop = ControlTraceW(session, name.c_str(), &properties,
                                    EVENT_TRACE_CONTROL_STOP);
    EventUnregister(registration);
    if (status != ERROR_SUCCESS) {
        return fail(operation, status);
    }
    return stop == ERROR_SUCCESS ? 0 : fail("ControlTraceW (stop)", stop);
}
