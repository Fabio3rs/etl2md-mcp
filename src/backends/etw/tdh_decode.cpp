#include "tdh_decode.hpp"
#include "../../core/process_memory.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <evntrace.h>

#include <evntcons.h>

#include <tdh.h>

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <map>
#include <tuple>
#include <utility>

namespace etl2md {
namespace {

constexpr std::size_t max_schema_metadata = 64uz * 1024;
constexpr std::size_t max_inline_metadata = 4096;
constexpr std::size_t max_schema_count = 4096;
constexpr std::size_t max_fields = 32;
constexpr std::size_t max_usb_fields = 48;
constexpr std::size_t max_field_name = 128;
constexpr std::size_t max_property_path = 512;
constexpr std::size_t max_struct_depth = 8;
constexpr std::size_t max_string_bytes = 1024;
constexpr unsigned schema_extension =
    0x000b; // EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL
constexpr unsigned fixed_length_flag = 0x10;
constexpr unsigned fixed_count_flag = 0x20;
constexpr unsigned field_tags_flag = 0x40;
constexpr unsigned utf8_output = 35; // TDH_OUTTYPE_UTF8

constexpr unsigned boolean_output = 13; // TDH_OUTTYPE_BOOLEAN
constexpr GUID kernel_memory{0xd1d93ef7,
                             0xe1f2,
                             0x4f45,
                             {0x99, 0x43, 0x03, 0xd2, 0x45, 0xfe, 0x6c, 0x00}};

// TDH_IN_TYPE values from the SDK. Older MinGW headers omit the enum.
enum class InputType : USHORT {
    null = 0,
    wide_string = 1,
    narrow_string,
    i8,
    u8,
    i16,
    u16,
    i32,
    u32,
    i64,
    u64,
    f32,
    f64,
    boolean,
    binary,
    guid,
    pointer,
    filetime,
    systemtime,
    sid,
    hex32,
    hex64,
    manifest_counted_wide,
    manifest_counted_narrow,
    counted_wide = 300,
    counted_narrow,
};

struct Field {
    std::uint32_t name{};
    InputType type{};
    USHORT out_type{};
    USHORT length{};
    bool fixed_length{};
    USHORT array_count{};
    USHORT array_stride{}; // For a structure array, name identifies its count
                           // field.

    bool skips_array() const { return array_count != 0 || array_stride != 0; }
};

struct Schema {
    std::vector<Field> fields;
    bool complete{};
};

using Key = std::tuple<ProviderId, USHORT, USHORT, UCHAR, UCHAR, UCHAR, UCHAR,
                       USHORT, ULONGLONG, std::string>;

std::optional<Key> schema_key(const EVENT_RECORD &record, const Event &event) {
    const auto &header = record.EventHeader;
    const auto &descriptor = header.EventDescriptor;
    constexpr auto format_mask = EVENT_HEADER_FLAG_32_BIT_HEADER |
                                 EVENT_HEADER_FLAG_64_BIT_HEADER |
                                 EVENT_HEADER_FLAG_CLASSIC_HEADER;
    if ((header.Flags & (EVENT_HEADER_FLAG_TRACE_MESSAGE |
                         EVENT_HEADER_FLAG_STRING_ONLY)) != 0) {
        return std::nullopt;
    }
    std::string extension;
    if (record.ExtendedData != nullptr) {
        for (USHORT index = 0; index < record.ExtendedDataCount; ++index) {
            const auto &data = record.ExtendedData[index];
            if (data.ExtType != schema_extension) {
                continue;
            }
            if (!extension.empty() || !data.DataPtr ||
                !std::in_range<std::uintptr_t>(data.DataPtr) ||
                data.DataSize == 0 || data.DataSize > max_inline_metadata) {
                return std::nullopt;
            }
            extension.assign(reinterpret_cast<const char *>(
                                 static_cast<std::uintptr_t>(data.DataPtr)),
                             data.DataSize);
        }
    }
    return Key{
        event.provider,     descriptor.Id,
        descriptor.Task,    descriptor.Version,
        descriptor.Opcode,  descriptor.Channel,
        descriptor.Level,   static_cast<USHORT>(header.Flags & format_mask),
        descriptor.Keyword, std::move(extension)};
}

std::optional<std::string> utf8(std::wstring_view text) {
    if (text.empty()) {
        return std::string{};
    }
    if (!std::in_range<int>(text.size())) {
        return std::nullopt;
    }
    const auto *wide = text.data();
    const auto size = static_cast<int>(text.size());
    const auto bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide,
                                           size, nullptr, 0, nullptr, nullptr);
    if (bytes <= 0 || static_cast<unsigned>(bytes) > max_string_bytes) {
        return std::nullopt;
    }
    std::string result(static_cast<std::size_t>(bytes), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, size,
                            result.data(), bytes, nullptr, nullptr) != bytes) {
        return std::nullopt;
    }
    return result;
}

std::optional<std::string> field_name(std::span<const std::byte> metadata,
                                      ULONG offset) {
    if (offset == 0 || offset % sizeof(wchar_t) != 0 ||
        offset >= metadata.size()) {
        return std::nullopt;
    }
    std::wstring name;
    while (metadata.size() - offset >= sizeof(wchar_t) &&
           name.size() < max_field_name) {
        wchar_t unit{};
        std::memcpy(&unit, metadata.data() + offset, sizeof(unit));
        if (unit == L'\0') {
            return name.empty() ? std::nullopt : utf8(name);
        }
        name += unit;
        offset += sizeof(unit);
    }
    return std::nullopt;
}

template <typename T> std::optional<T> take(std::span<const std::byte> &data) {
    if (data.size() < sizeof(T)) {
        return std::nullopt;
    }
    static_assert(std::endian::native == std::endian::little);
    T value{};
    std::memcpy(&value, data.data(), sizeof(T));
    data = data.subspan(sizeof(T));
    return value;
}

template <typename T>
std::optional<PropertyValue> number(std::span<const std::byte> &data) {
    const auto value = take<T>(data);
    if (!value) {
        return std::nullopt;
    }
    if constexpr (std::is_floating_point_v<T>) {
        return std::isfinite(*value)
                   ? std::optional<PropertyValue>{static_cast<double>(*value)}
                   : std::nullopt;
    } else if constexpr (std::is_signed_v<T>) {
        return static_cast<std::int64_t>(*value);
    } else {
        return static_cast<std::uint64_t>(*value);
    }
}

std::optional<std::span<const std::byte>>
string_bytes(std::span<const std::byte> &data, const Field &field, bool wide,
             bool counted) {
    const std::size_t unit = wide ? sizeof(wchar_t) : 1;
    std::size_t length = 0;
    if (counted) {
        const auto bytes = take<std::uint16_t>(data);
        if (!bytes) {
            return std::nullopt;
        }
        length = *bytes;
    } else if (field.fixed_length || field.length != 0) {
        length = static_cast<std::size_t>(field.length) * unit;
    } else {
        while (length + unit <= data.size() && length <= max_string_bytes) {
            if (data[length] == std::byte{0} &&
                (!wide || data[length + 1] == std::byte{0})) {
                const auto value = data.first(length);
                data = data.subspan(length + unit);
                return value;
            }
            length += unit;
        }
        return std::nullopt;
    }
    if (length > max_string_bytes || length > data.size() ||
        length % unit != 0) {
        return std::nullopt;
    }
    const auto value = data.first(length);
    data = data.subspan(length);
    return value;
}

std::optional<PropertyValue> text_value(std::span<const std::byte> &data,
                                        const Field &field) {
    const bool wide = field.type == InputType::wide_string ||
                      field.type == InputType::counted_wide ||
                      field.type == InputType::manifest_counted_wide;
    const bool counted = field.type != InputType::wide_string &&
                         field.type != InputType::narrow_string;
    const auto bytes = string_bytes(data, field, wide, counted);
    if (!bytes) {
        return std::nullopt;
    }
    if (wide) {
        std::wstring text(bytes->size() / sizeof(wchar_t), L'\0');
        if (!bytes->empty()) {
            std::memcpy(text.data(), bytes->data(), bytes->size());
        }
        while (!text.empty() && text.back() == L'\0') {
            text.pop_back();
        }
        auto converted = utf8(text);
        return converted ? std::optional<PropertyValue>{std::move(*converted)}
                         : std::nullopt;
    }
    std::string text(reinterpret_cast<const char *>(bytes->data()),
                     bytes->size());
    while (!text.empty() && text.back() == '\0') {
        text.pop_back();
    }
    if (field.out_type == utf8_output) {
        if (!text.empty() &&
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                static_cast<int>(text.size()), nullptr,
                                0) == 0) {
            return std::nullopt;
        }
    } else {
        for (const auto byte : text) {
            if (static_cast<unsigned char>(byte) > 0x7f) {
                return std::nullopt;
            }
        }
    }
    return text;
}

std::optional<PropertyValue> field_value(std::span<const std::byte> &data,
                                         const Field &field,
                                         unsigned pointer_bytes) {
    switch (field.type) {
    case InputType::i8:
        return number<std::int8_t>(data);
    case InputType::u8:
        if (field.out_type == boolean_output) {
            if (const auto value = take<std::uint8_t>(data)) {
                return *value != 0;
            }
            return std::nullopt;
        }
        return number<std::uint8_t>(data);
    case InputType::i16:
        return number<std::int16_t>(data);
    case InputType::u16:
        return number<std::uint16_t>(data);
    case InputType::i32:
        return number<std::int32_t>(data);
    case InputType::u32:
    case InputType::hex32:
        return number<std::uint32_t>(data);
    case InputType::i64:
        return number<std::int64_t>(data);
    case InputType::u64:
    case InputType::filetime:
    case InputType::hex64:
        return number<std::uint64_t>(data);
    case InputType::f32:
        return number<float>(data);
    case InputType::f64:
        return number<double>(data);
    case InputType::boolean:
        if (const auto value = take<std::uint32_t>(data)) {
            return *value != 0;
        }
        return std::nullopt;
    case InputType::pointer:
        if (pointer_bytes == 4) {
            return number<std::uint32_t>(data);
        }
        return pointer_bytes == 8 ? number<std::uint64_t>(data) : std::nullopt;
    case InputType::guid:
        if (const auto guid = take<GUID>(data)) {
            return provider_text(normalize_guid(*guid));
        }
        return std::nullopt;
    case InputType::wide_string:
    case InputType::narrow_string:
    case InputType::manifest_counted_wide:
    case InputType::manifest_counted_narrow:
    case InputType::counted_wide:
    case InputType::counted_narrow:
        return text_value(data, field);
    default:
        return std::nullopt;
    }
}

std::size_t scalar_width(InputType type, unsigned pointer_bytes) {
    switch (type) {
    case InputType::i8:
    case InputType::u8:
        return 1;
    case InputType::i16:
    case InputType::u16:
        return 2;
    case InputType::i32:
    case InputType::u32:
    case InputType::hex32:
    case InputType::f32:
    case InputType::boolean:
        return 4;
    case InputType::i64:
    case InputType::u64:
    case InputType::hex64:
    case InputType::f64:
    case InputType::filetime:
        return 8;
    case InputType::guid:
    case InputType::systemtime:
        return 16;
    case InputType::pointer:
        return pointer_bytes;
    default:
        return 0;
    }
}

bool skip_array(std::span<const std::byte> &data, const Field &field,
                unsigned pointer_bytes, std::span<const Property> decoded) {
    std::uint64_t count = field.array_count;
    auto width = scalar_width(field.type, pointer_bytes);
    if (field.array_stride != 0) {
        const auto it = std::ranges::find(decoded, field.name, &Property::name);
        const auto *value = it == decoded.end()
                                ? nullptr
                                : std::get_if<std::uint64_t>(&it->value);
        if (!value) {
            return false;
        }
        count = *value;
        width = field.array_stride;
    }
    if (width == 0 || count > data.size() / width) {
        return false;
    }
    data = data.subspan(static_cast<std::size_t>(count) * width);
    return true;
}

} // namespace

std::string utf16_payload_text(std::span<const std::byte> payload) {
    Field field{};
    field.type = InputType::wide_string;
    auto value = text_value(payload, field);
    return value ? std::get<std::string>(std::move(*value)) : std::string{};
}

std::string process_image_name(EVENT_RECORD &record) {
    // Lifecycle records are sparse. Ask TDH for the name after the variable
    // SID instead of assigning offsets past an unsupported generic property.
    PROPERTY_DATA_DESCRIPTOR property{};
    property.PropertyName = reinterpret_cast<std::uintptr_t>(L"ImageFileName");
    property.ArrayIndex = ULONG_MAX;
    ULONG bytes = 0;
    std::array<unsigned char, 512> data{};
    if (TdhGetPropertySize(&record, 0, nullptr, 1, &property, &bytes) !=
            ERROR_SUCCESS ||
        bytes == 0 || bytes > data.size() ||
        TdhGetProperty(&record, 0, nullptr, 1, &property, bytes, data.data()) !=
            ERROR_SUCCESS) {
        return {};
    }
    const auto end = std::find(data.begin(), data.begin() + bytes, 0);
    std::string name(data.begin(), end);
    if (!name.empty() &&
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(),
                            static_cast<int>(name.size()), nullptr, 0) == 0) {
        return {};
    }
    return name;
}

struct TdhDecoder::Impl {
    std::size_t budget{};
    std::size_t general_budget{};
    std::size_t cache_budget{};
    SchemaCache cache{};
    std::size_t used{};
    std::size_t general_used{};
    std::size_t cache_used{};
    bool analysis_budget_exceeded{};
    bool reduce_gpu_fields{};
    PropertyStore properties;
    std::map<std::string, std::uint32_t, std::less<>> names;
    std::map<Key, Schema> schemas;
    std::vector<ULONG64> metadata;
    std::vector<Property> scratch;
    std::vector<std::uint32_t> memory_pids;

    [[nodiscard]] std::size_t remaining(bool prioritized) const {
        const auto total = budget - used;
        return prioritized ? total : std::min(total, general_budget - general_used);
    }

    void account(std::size_t cost, bool prioritized) {
        used += cost;
        if (!prioritized) {
            general_used += cost;
        }
    }

    std::optional<std::uint32_t> intern(std::string name, bool prioritized) {
        if (const auto existing = names.find(name); existing != names.end()) {
            return existing->second;
        }
        const auto cost = 4 * sizeof(std::string) + 2 * name.size();
        if (cost > remaining(prioritized)) {
            analysis_budget_exceeded |= prioritized;
            return std::nullopt;
        }
        const auto index = static_cast<std::uint32_t>(properties.names.size());
        names.emplace(name, index);
        properties.names.push_back(std::move(name));
        account(cost, prioritized);
        return index;
    }

    bool decode_process_memory(const EVENT_RECORD &record, Event &event) {
        const auto &header = record.EventHeader;
        if (event.event_id != 2 || event.opcode != 0 || event.version > 2 ||
            !IsEqualGUID(header.ProviderId, kernel_memory) ||
            !record.UserData ||
            (header.Flags & (EVENT_HEADER_FLAG_CLASSIC_HEADER |
                             EVENT_HEADER_FLAG_TRACE_MESSAGE |
                             EVENT_HEADER_FLAG_STRING_ONLY)) != 0) {
            return false;
        }
        const bool x86 = (header.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
        const bool x64 = (header.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
        if (x86 == x64) {
            return false;
        }
        auto data = std::span(static_cast<const std::byte *>(record.UserData),
                              record.UserDataLength);
        const auto count = take<std::uint32_t>(data);
        constexpr std::array page_fields{
            "WorkingSetPageCount", "CommitPageCount",
            "VirtualSizeInPages",  "PrivateWorkingSetPageCount",
            "StoreSizePageCount",  "StoredPageCount",
            "CommitDebtInPages",   "SharedCommitInPages"};
        const auto members = event.version == 2 ? page_fields.size() : 4uz;
        const auto stride = sizeof(std::uint32_t) + members * (x86 ? 4u : 8u);
        if (!count || data.size() % stride != 0 ||
            *count != data.size() / stride) {
            return false;
        }
        const auto size = 1 + *count * (1 + members);
        const auto cost = size * 2 * sizeof(Property);
        if (size > std::numeric_limits<std::uint16_t>::max() ||
            properties.values.size() >
                std::numeric_limits<std::uint32_t>::max() - size) {
            return false;
        }
        scratch.clear();
        const auto store = [&](std::string name, std::uint64_t value) {
            const auto id = intern(std::move(name), false);
            if (!id || cost > remaining(false)) {
                event.payload_state = PayloadState::budget_exceeded;
                return false;
            }
            scratch.push_back({*id, value});
            return true;
        };
        if (!store("Count", *count)) {
            return true;
        }
        memory_pids.clear();
        memory_pids.reserve(*count);
        for (std::uint32_t index = 0; index < *count; ++index) {
            const auto pid = *take<std::uint32_t>(data);
            memory_pids.push_back(pid);
            const auto prefix = process_memory_property(pid, "");
            if (!store(prefix + "ProcessID", pid)) {
                return true;
            }
            for (const auto *field : std::span(page_fields).first(members)) {
                const std::uint64_t pages = x86 ? *take<std::uint32_t>(data)
                                                : *take<std::uint64_t>(data);
                if (!store(prefix + field, pages)) {
                    return true;
                }
            }
        }
        std::ranges::sort(memory_pids);
        if (std::ranges::adjacent_find(memory_pids) != memory_pids.end()) {
            return false;
        }
        event.first_property =
            static_cast<std::uint32_t>(properties.values.size());
        event.property_count = static_cast<std::uint16_t>(size);
        event.payload_state = PayloadState::decoded;
        properties.values.insert(properties.values.end(), scratch.begin(),
                                 scratch.end());
        account(cost, false);
        return true;
    }

    Schema make_schema(EVENT_RECORD &record, bool usb, bool prioritized) {
        ULONG size = static_cast<ULONG>(metadata.size() * sizeof(ULONG64));
        auto *info = reinterpret_cast<TRACE_EVENT_INFO *>(metadata.data());
        auto status = TdhGetEventInformation(&record, 0, nullptr, info, &size);
        if (status == ERROR_INSUFFICIENT_BUFFER &&
            size <= max_schema_metadata) {
            metadata.resize((size + sizeof(ULONG64) - 1) / sizeof(ULONG64));
            info = reinterpret_cast<TRACE_EVENT_INFO *>(metadata.data());
            size = static_cast<ULONG>(metadata.size() * sizeof(ULONG64));
            status = TdhGetEventInformation(&record, 0, nullptr, info, &size);
        }
        constexpr auto array_offset =
            offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray);
        if (status != ERROR_SUCCESS || size < array_offset ||
            size > metadata.size() * sizeof(ULONG64) ||
            info->PropertyCount >
                (size - array_offset) / sizeof(EVENT_PROPERTY_INFO) ||
            info->TopLevelPropertyCount > info->PropertyCount) {
            return {};
        }
        Schema schema;
        const auto bytes = std::as_bytes(std::span(metadata)).first(size);
        std::vector<bool> visited(info->PropertyCount);
        const auto property_at = [&](std::size_t index) {
            EVENT_PROPERTY_INFO property{};
            std::memcpy(&property,
                        bytes.data() + array_offset + index * sizeof(property),
                        sizeof(property));
            return property;
        };
        const auto field_limit = usb ? max_usb_fields : max_fields;
        const auto append = [&](auto &&self, std::size_t index,
                                std::string_view prefix,
                                std::size_t depth) -> bool {
            if (schema.fields.size() == field_limit || visited[index]) {
                return false;
            }
            visited[index] = true;
            const auto property = property_at(index);
            const auto flags = static_cast<unsigned>(property.Flags);
            if (usb && depth == 0 &&
                flags == (PropertyStruct | PropertyParamCount)) {
                const std::size_t first = property.structType.StructStartIndex;
                const std::size_t count =
                    property.structType.NumOfStructMembers;
                const std::size_t source = property.countPropertyIndex;
                if (source >= index || first < info->TopLevelPropertyCount ||
                    first >= info->PropertyCount || count == 0 ||
                    count > info->PropertyCount - first) {
                    return false;
                }
                const auto source_name =
                    field_name(bytes, property_at(source).NameOffset);
                if (!source_name) {
                    return false;
                }
                const auto source_id = names.find(*source_name);
                if (source_id == names.end() ||
                    std::ranges::none_of(
                        schema.fields, [&](const Field &field) {
                            return !field.skips_array() &&
                                   field.name == source_id->second &&
                                   (field.type == InputType::u16 ||
                                    field.type == InputType::u32);
                        })) {
                    return false;
                }
                std::size_t width = 0;
                for (std::size_t child = first; child < first + count;
                     ++child) {
                    const auto member = property_at(child);
                    if (visited[child] || member.Flags != 0 ||
                        member.count != 1 ||
                        member.nonStructType.InType !=
                            static_cast<USHORT>(InputType::u32)) {
                        return false;
                    }
                    visited[child] = true;
                    width += sizeof(std::uint32_t);
                }
                schema.fields.push_back(
                    {.name = source_id->second,
                     .array_stride = static_cast<USHORT>(width)});
                return true;
            }
            if ((flags & ~(PropertyStruct | fixed_length_flag |
                           fixed_count_flag | field_tags_flag)) != 0 ||
                property.count == 0) {
                return false;
            }
            const bool array =
                property.count != 1 || (flags & fixed_count_flag) != 0;
            if (array) {
                if ((flags & PropertyStruct) != 0) {
                    return false;
                }
                schema.fields.push_back({.type = static_cast<InputType>(
                                             property.nonStructType.InType),
                                         .array_count = property.count});
                return true;
            }
            auto name = field_name(bytes, property.NameOffset);
            if (!name || prefix.size() + name->size() > max_property_path) {
                return false;
            }
            name->insert(0, prefix);
            if ((flags & PropertyStruct) != 0) {
                const std::size_t first = property.structType.StructStartIndex;
                const std::size_t count =
                    property.structType.NumOfStructMembers;
                if (depth == max_struct_depth ||
                    first < info->TopLevelPropertyCount ||
                    first >= info->PropertyCount || count == 0 ||
                    count > info->PropertyCount - first) {
                    return false;
                }
                *name += '.';
                for (std::size_t child = first; child < first + count;
                     ++child) {
                    if (!self(self, child, *name, depth + 1)) {
                        return false;
                    }
                }
                return true;
            }
            auto id = intern(std::move(*name), prioritized);
            if (!id) {
                return false;
            }
            if (std::ranges::any_of(schema.fields, [id](const Field &field) {
                    return !field.skips_array() && field.name == *id;
                })) {
                schema.fields.clear(); // Ambiguous flattened path.
                return false;
            }
            schema.fields.push_back(
                {*id, static_cast<InputType>(property.nonStructType.InType),
                 property.nonStructType.OutType, property.length,
                 (flags & fixed_length_flag) != 0});
            return true;
        };
        std::size_t top = 0;
        // An unsupported field may have variable size. Stop at the verified
        // prefix instead of assuming where subsequent properties begin.
        while (top < info->TopLevelPropertyCount &&
               append(append, top, {}, 0)) {
            ++top;
        }
        schema.complete = top == info->TopLevelPropertyCount;
        return schema;
    }
};

TdhDecoder::TdhDecoder(std::size_t budget, SchemaCache cache, bool reserve_analysis)
    : impl_(std::make_unique<Impl>()) {
    impl_->cache_budget = std::min(budget / 16, std::size_t{4} * 1024 * 1024);
    impl_->budget = budget - impl_->cache_budget;
    // Busy providers can exhaust the store before USB or DXGI properties are retained.
    impl_->general_budget = impl_->budget;
    if (reserve_analysis) {
        impl_->general_budget -= std::min(impl_->budget / 2, std::size_t{32} * 1024 * 1024);
    }
    impl_->reduce_gpu_fields = reserve_analysis;
    impl_->cache = cache;
}

TdhDecoder::~TdhDecoder() = default;

void TdhDecoder::decode(EVENT_RECORD &record, Event &event) {
    if (record.UserDataLength == 0) {
        event.payload_state = PayloadState::no_payload;
        return;
    }
    auto &impl = *impl_;
    if (event.event_id == 2 && impl.decode_process_memory(record, event)) {
        return;
    }
    const bool usb = UsbIndex::is_candidate(event);
    const bool gpu = GpuRenderIndex::is_candidate(event);
    const bool reduced_gpu = gpu && impl.reduce_gpu_fields;
    const bool prioritized = usb || gpu || PresentIndex::is_candidate(event);
    if (impl.remaining(prioritized) < 2 * sizeof(Property) ||
        impl.properties.values.size() >
            std::numeric_limits<std::uint32_t>::max() - max_usb_fields) {
        impl.analysis_budget_exceeded |= prioritized;
        event.payload_state = PayloadState::budget_exceeded;
        return;
    }
    auto key = schema_key(record, event);
    if (!key || !record.UserData) {
        return;
    }

    auto schema = impl.schemas.find(*key);
    const Schema *plan = nullptr;
    Schema temporary;
    if (schema != impl.schemas.end()) {
        plan = &schema->second;
    } else {
        temporary = impl.make_schema(record, usb, prioritized);
        const auto cost = sizeof(Key) + sizeof(Schema) + 64 +
                          std::get<9>(*key).size() +
                          temporary.fields.capacity() * sizeof(Field);
        if (impl.cache == SchemaCache::reuse &&
            impl.schemas.size() < max_schema_count &&
            cost <= impl.cache_budget - impl.cache_used) {
            plan = &impl.schemas.emplace(std::move(*key), std::move(temporary))
                        .first->second;
            impl.cache_used += cost;
        } else {
            plan = &temporary;
        }
    }
    const auto flags = record.EventHeader.Flags;
    const bool x86 = (flags & EVENT_HEADER_FLAG_32_BIT_HEADER) != 0;
    const bool x64 = (flags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
    const auto pointer_bytes = x86 == x64 ? 0U : x86 ? 4U : 8U;
    auto data = std::span(static_cast<const std::byte *>(record.UserData),
                          record.UserDataLength);
    auto &fields = impl.scratch;
    fields.clear();
    std::size_t cost = 0;
    for (const auto &field : plan->fields) {
        if (field.skips_array()) {
            if (!skip_array(data, field, pointer_bytes, fields)) {
                break;
            }
            continue;
        }
        auto value = field_value(data, field, pointer_bytes);
        if (!value) {
            break;
        }
        const auto *text = std::get_if<std::string>(&*value);
        cost += 2 * sizeof(Property) + (text ? text->capacity() + 1 : 0);
        if (!reduced_gpu && cost > impl.remaining(prioritized)) {
            impl.analysis_budget_exceeded |= prioritized;
            event.payload_state = PayloadState::budget_exceeded;
            return;
        }
        fields.push_back({field.name, std::move(*value)});
    }
    if (reduced_gpu) {
        const auto kind = std::ranges::find_if(fields, [&](const Property &property) {
            return impl.properties.names[property.name] == "PacketType";
        });
        const auto *packet = kind != fields.end() ? std::get_if<std::uint64_t>(&kind->value) : nullptr;
        const bool render = packet && *packet == 0;
        std::erase_if(fields, [&](const Property &property) {
            const std::string_view name = impl.properties.names[property.name];
            return !std::holds_alternative<std::uint64_t>(property.value) ||
                (name != "PacketType" &&
                !(render && (name == "hContext" || name == "hQueuePacketContext" ||
                  name == "SubmitSequence" || name == "ulQueueSubmitSequence" ||
                  name == "uliSubmissionId" || name == "uliCompletionId" || name == "InterruptType")));
        });
        cost = fields.size() * 2 * sizeof(Property);
        if (cost > impl.remaining(prioritized)) {
            impl.analysis_budget_exceeded = true;
            event.payload_state = PayloadState::budget_exceeded;
            return;
        }
    }
    if (fields.empty()) {
        return;
    }
    event.payload_state =
        !reduced_gpu && plan->complete && fields.size() == plan->fields.size() && data.empty()
            ? PayloadState::decoded
            : PayloadState::partial;
    event.first_property =
        static_cast<std::uint32_t>(impl.properties.values.size());
    event.property_count = static_cast<std::uint16_t>(fields.size());
    impl.properties.values.insert(impl.properties.values.end(),
                                  std::make_move_iterator(fields.begin()),
                                  std::make_move_iterator(fields.end()));
    impl.account(cost, prioritized);
}

bool TdhDecoder::analysis_budget_exceeded() const {
    return impl_->analysis_budget_exceeded;
}

PropertyStore TdhDecoder::take_properties() {
    return std::move(impl_->properties);
}

} // namespace etl2md
