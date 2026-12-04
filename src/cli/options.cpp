#include "options.hpp"

#include <nlohmann/json.hpp>

#include <fstream>

namespace etl2md {

Result<std::uint64_t> duration_ns(std::string_view text) {
    const auto suffix = text.find_first_not_of("0123456789.");
    const auto unit = suffix == std::string_view::npos ? std::string_view{}
                                                       : text.substr(suffix);
    const std::uint64_t scale = unit == "s"                    ? 1'000'000'000
                                : unit == "ms"                 ? 1'000'000
                                : unit == "us"                 ? 1'000
                                : unit.empty() || unit == "ns" ? 1
                                                               : 0;
    const auto invalid = [] {
        return std::unexpected("INVALID_ARGUMENT: expected an exact nanosecond "
                               "time using ns, us, ms or s");
    };
    if (scale == 0) {
        return invalid();
    }
    const auto value = text.substr(0, suffix);
    const auto point = value.find('.');
    const auto whole = decimal<std::uint64_t>(value.substr(0, point));
    if (!whole) {
        return invalid();
    }
    std::uint64_t fraction = 0;
    auto denominator = scale;
    if (point != std::string_view::npos) {
        const auto digits = value.substr(point + 1);
        if (digits.empty()) {
            return invalid();
        }
        for (const auto digit : digits) {
            denominator /= 10;
            if (digit < '0' || digit > '9' ||
                (digit != '0' && denominator == 0)) {
                return invalid();
            }
            fraction += static_cast<unsigned>(digit - '0') * denominator;
        }
    }
    if (*whole > (unknown_time - 1 - fraction) / scale) {
        return invalid();
    }
    return *whole * scale + fraction;
}
namespace {

Result<std::uint32_t> instance_id(std::string_view text, char prefix) {
    if (text.starts_with(prefix)) {
        const auto number = decimal<std::uint32_t>(text.substr(1));
        if (number && *number != 0) {
            return number;
        }
    }
    return std::unexpected(
        "INVALID_FILTER: expected an instance ID starting with " +
        std::string(1, prefix));
}

} // namespace

Result<void> set_filter(EventFilter &filter, std::string_view name,
                        std::string_view value) {
    const auto set =
        [&]<typename T>(std::optional<T> &destination) -> Result<void> {
        const auto number = decimal<T>(value);
        if (!number) {
            return std::unexpected(number.error() + " for " +
                                   std::string(name));
        }
        destination = *number;
        return {};
    };
    if (name == "provider") {
        const auto provider = parse_provider(value);
        if (!provider) {
            return std::unexpected(provider.error());
        }
        filter.provider = *provider;
        return {};
    }
    if (name == "header_pid") {
        return set(filter.header_pid);
    }
    if (name == "header_tid") {
        return set(filter.header_tid);
    }
    if (name == "pid") {
        return set(filter.pid);
    }
    if (name == "tid") {
        return set(filter.tid);
    }
    if (name == "process" || name == "thread") {
        const auto process = name == "process";
        const auto id = instance_id(value, process ? 'P' : 'T');
        if (!id) {
            return std::unexpected(id.error());
        }
        (process ? filter.process : filter.thread) = *id;
        return {};
    }
    if (name == "stack" || name == "module") {
        const bool stack = name == "stack";
        const auto id = instance_id(value, stack ? 'S' : 'M');
        if (!id) {
            return std::unexpected(id.error());
        }
        (stack ? filter.stack : filter.module) = *id;
        return {};
    }
    if (name == "sample_tid") {
        return set(filter.sample_tid);
    }
    if (name == "from_ns") {
        return set(filter.from_ns);
    }
    if (name == "to_ns") {
        return set(filter.to_ns);
    }
    if (name == "cpu") {
        return set(filter.cpu);
    }
    if (name == "event_id") {
        return set(filter.event_id);
    }
    if (name == "perf_event") {
        return set(filter.perf_event);
    }
    if (name == "level") {
        return set(filter.level);
    }
    if (name == "opcode") {
        return set(filter.opcode);
    }
    if (name == "text") {
        filter.text = value;
        return {};
    }
    if (name == "path_exact") {
        filter.path_exact = value;
        return {};
    }
    if (name == "path") {
        filter.path = value;
        return {};
    }
    if (name == "fd") {
        return set(filter.fd);
    }
    if (name == "disk_device") {
        return set(filter.disk_device);
    }
    if (name == "disk_operation") {
        for (const auto kind : {DiskOperationKind::read, DiskOperationKind::write, DiskOperationKind::flush}) {
            if (value == disk_operation_name(kind)) {
                filter.disk_operation = kind;
                return {};
            }
        }
        return std::unexpected("INVALID_FILTER: disk_operation accepts read, write or flush");
    }
    if (name == "usb_device") {
        return set(filter.usb_device);
    }
    if (name == "usb_pipe") {
        return set(filter.usb_pipe);
    }
    if (name == "usb_provider") {
        for (const auto provider : {UsbProvider::ucx, UsbProvider::usbport}) {
            if (value == usb_provider_name(provider)) {
                filter.usb_provider = provider;
                return {};
            }
        }
        return std::unexpected("INVALID_FILTER: usb_provider accepts ucx or usbport");
    }
    if (name == "usb_transfer") {
        for (const auto kind :
             {UsbTransfer::control, UsbTransfer::control_ex,
              UsbTransfer::bulk_or_interrupt, UsbTransfer::isochronous}) {
            if (value == usb_transfer_name(kind)) {
                filter.usb_transfer = kind;
                return {};
            }
        }
        return std::unexpected("INVALID_FILTER: usb_transfer accepts control, "
                               "control_ex, bulk_or_interrupt or isochronous");
    }
    if (name == "usb_status") {
        if (value != "failed" && value != "success") {
            return std::unexpected(
                "INVALID_FILTER: usb_status accepts failed or success");
        }
        filter.usb_failed = value == "failed";
        return {};
    }
    if (name == "file_status" || name == "disk_status") {
        for (const auto status : {IoStatus::success, IoStatus::failed, IoStatus::unknown}) {
            if (value == io_status_name(status)) {
                (name == "file_status" ? filter.file_status : filter.disk_status) = status;
                return {};
            }
        }
        return std::unexpected("INVALID_FILTER: " + std::string(name) +
                               " accepts success, failed or unknown");
    }
    if (name == "operation") {
        for (const auto kind : {FileOperationKind::read, FileOperationKind::write,
                               FileOperationKind::sync}) {
            if (value == file_operation_name(kind)) {
                filter.file_operation = kind;
                return {};
            }
        }
        return std::unexpected(
            "INVALID_FILTER: operation accepts read, write or sync");
    }
    if (name == "symbol") {
        filter.symbol = value;
        return {};
    }
    if (name == "function_rva") {
        return set(filter.function_rva);
    }
    return std::unexpected("INVALID_FILTER: unsupported filter " +
                           std::string(name));
}

Result<PropertyPredicate>
property_predicate(std::string_view field, std::string_view op,
                   std::optional<std::string_view> json_value) {
    const auto parsed_op = parse_property_operator(op);
    if (!parsed_op) {
        return std::unexpected(parsed_op.error());
    }
    if (field.empty() ||
        ((*parsed_op == PropertyOperator::exists) == json_value.has_value())) {
        return std::unexpected(
            "INVALID_FILTER: use FIELD:exists or FIELD:OP:JSON");
    }
    auto predicate = PropertyPredicate{
        .field = std::string(field), .op = *parsed_op, .value = {}};
    if (!json_value) {
        return predicate;
    }
    if (json_value->size() > 4096) {
        return std::unexpected("INVALID_FILTER: property operand is too long");
    }
    using Json = nlohmann::json;
    const auto value = Json::parse(
        *json_value,
        [](int depth, Json::parse_event_t, Json &) {
            if (depth > 2) {
                throw std::invalid_argument(
                    "INVALID_FILTER: expected a scalar property operand");
            }
            return true;
        },
        false);
    if (value.is_number_unsigned()) {
        predicate.value = value.get<std::uint64_t>();
    } else if (value.is_number_integer()) {
        predicate.value = value.get<std::int64_t>();
    } else if (value.is_number_float()) {
        predicate.value = value.get<double>();
    } else if (value.is_boolean()) {
        predicate.value = value.get<bool>();
    } else if (value.is_string()) {
        predicate.value = value.get<std::string>();
    } else {
        return std::unexpected("INVALID_FILTER: property operand must be a "
                               "JSON string, number or boolean");
    }
    return predicate;
}

Result<PropertyPredicate> property_predicate(std::string_view expression) {
    const auto separator = expression.find(':');
    if (separator == std::string_view::npos) {
        return std::unexpected(
            "INVALID_FILTER: use FIELD:exists or FIELD:OP:JSON");
    }
    auto suffix = expression.substr(separator + 1);
    const auto value_start = suffix.find(':');
    const auto operand = value_start == std::string_view::npos
                             ? std::optional<std::string_view>{}
                             : suffix.substr(value_start + 1);
    return property_predicate(expression.substr(0, separator),
                              suffix.substr(0, value_start), operand);
}

Result<void> select_inspection(QuerySpec &spec, std::string_view id) {
    if (id.starts_with('E')) {
        const auto sequence = decimal<std::uint64_t>(id.substr(1));
        if (!sequence || *sequence == 0) {
            return std::unexpected(
                "INVALID_ARGUMENT: expected an event ID such as E42");
        }
        spec.view = View::events;
        spec.filter.sequence = *sequence;
        spec.all_properties = spec.fields.empty();
        return {};
    }
    if (id.starts_with('P') || id.starts_with('T')) {
        const auto process = id.starts_with('P');
        spec.view = process ? View::processes : View::threads;
        return set_filter(spec.filter, process ? "process" : "thread", id);
    }
    if (id.starts_with('S')) {
        spec.view = View::stack;
        return set_filter(spec.filter, "stack", id);
    }
    if (id.starts_with('M')) {
        spec.view = View::modules;
        return set_filter(spec.filter, "module", id);
    }
    return std::unexpected(
        "INVALID_ARGUMENT: expected an ID such as E42, P12, T9, M4 or S3");
}

Result<void> write_markdown(const std::filesystem::path &path,
                            std::string_view text) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(text.data(), static_cast<std::streamsize>(text.size()));
    stream.close();
    if (!stream) {
        return std::unexpected(
            "OUTPUT_WRITE_FAILED: could not write Markdown file");
    }
    return {};
}

} // namespace etl2md
