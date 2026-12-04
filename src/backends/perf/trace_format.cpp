#include "trace_format.hpp"

#include "wire.hpp"

#include <bit>
#include <charconv>

namespace etl2md {
namespace {

using perf_wire::Bytes;
using perf_wire::require;

std::string_view trim(std::string_view text) {
    const auto first = text.find_first_not_of(" \t\r");
    return first == text.npos
               ? std::string_view{}
               : text.substr(first, text.find_last_not_of(" \t\r") - first + 1);
}

bool number(std::string_view text, std::uint32_t &value) {
    text = trim(text);
    if (text.empty()) {
        return false;
    }
    const auto *begin = text.data();
    const auto *end = begin + text.size();
    const auto parsed = std::from_chars(begin, end, value);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

// Parse only the constant integer expression emitted for the '+' state suffix.
class MaskExpression {
  public:
    explicit MaskExpression(std::string_view input) : input_(input) {}

    std::optional<std::uint64_t> parse() {
        if (input_.size() > 256) {
            return std::nullopt;
        }
        const auto result = bit_or(0);
        return result && trim(input_).empty() ? result : std::nullopt;
    }

  private:
    bool consume(std::string_view token) {
        input_ = trim(input_);
        if (!input_.starts_with(token)) {
            return false;
        }
        input_.remove_prefix(token.size());
        return true;
    }

    std::optional<std::uint64_t> atom(unsigned depth) {
        if (depth == 12) {
            return std::nullopt;
        }
        if (consume("(")) {
            const auto value = bit_or(depth + 1);
            return value && consume(")") ? value : std::nullopt;
        }
        const bool hex = consume("0x") || consume("0X");
        if (input_.empty()) {
            return std::nullopt;
        }
        std::uint64_t value{};
        const auto parsed = std::from_chars(input_.data(), input_.data() + input_.size(), value, hex ? 16 : 10);
        if (parsed.ec != std::errc{} || (!hex && input_.front() == '0' && parsed.ptr - input_.data() > 1)) {
            return std::nullopt;
        }
        input_.remove_prefix(static_cast<std::size_t>(parsed.ptr - input_.data()));
        while (!input_.empty() && std::string_view("uUlL").contains(input_.front())) {
            input_.remove_prefix(1);
        }
        return value;
    }

    std::optional<std::uint64_t> sum(unsigned depth) {
        auto value = atom(depth);
        while (value && consume("+")) {
            const auto rhs = atom(depth);
            if (!rhs || *rhs > UINT64_MAX - *value) {
                return std::nullopt;
            }
            *value += *rhs;
        }
        return value;
    }

    std::optional<std::uint64_t> shift(unsigned depth) {
        auto value = sum(depth);
        while (value && consume("<<")) {
            const auto rhs = sum(depth);
            if (!rhs || *rhs >= 64 || *value > (UINT64_MAX >> *rhs)) {
                return std::nullopt;
            }
            *value <<= *rhs;
        }
        return value;
    }

    std::optional<std::uint64_t> bit_or(unsigned depth) {
        auto value = shift(depth);
        while (value && consume("|")) {
            const auto rhs = shift(depth);
            if (!rhs) {
                return std::nullopt;
            }
            *value |= *rhs;
        }
        return value;
    }

    std::string_view input_;
};

std::optional<std::uint64_t> sched_preempt_mask(std::string_view format) {
    const auto suffix = format.find("\"+\"");
    if (suffix == format.npos) {
        return std::nullopt;
    }
    auto condition = trim(format.substr(0, suffix));
    if (!condition.ends_with('?')) {
        return std::nullopt;
    }
    condition.remove_suffix(1);
    constexpr std::string_view field = "->prev_state";
    const auto begin = condition.rfind(field);
    if (begin == condition.npos) {
        return std::nullopt;
    }
    auto expression = trim(condition.substr(begin + field.size()));
    if (!expression.starts_with('&')) {
        return std::nullopt;
    }
    expression.remove_prefix(1);
    const auto mask = MaskExpression(expression).parse();
    return mask && *mask > 2 && std::has_single_bit(*mask) ? mask : std::nullopt;
}

std::string_view clause(std::string_view line, std::string_view name) {
    const auto start = line.find(name);
    if (start == line.npos) {
        return {};
    }
    line.remove_prefix(start + name.size());
    return trim(line.substr(0, line.find(';')));
}

bool field(std::string_view line, PerfTraceField &result) {
    auto declaration = clause(line, "field:");
    const bool address = declaration.contains('*');
    if (declaration.empty() || (address && declaration.find_first_of("[]()") != declaration.npos)) {
        return false;
    }
    std::string_view name;
    if (declaration.starts_with("__data_loc ") || declaration.starts_with("__rel_loc ")) {
        const bool relative = declaration.starts_with("__rel_loc ");
        declaration = trim(declaration.substr(relative ? sizeof("__rel_loc") : sizeof("__data_loc")));
        const auto bracket = declaration.find('[');
        const auto end = declaration.find(']');
        if (bracket == declaration.npos || end == declaration.npos || end <= bracket ||
            trim(declaration.substr(0, bracket)) != "char" || !trim(declaration.substr(bracket + 1, end - bracket - 1)).empty()) {
            return false;
        }
        name = trim(declaration.substr(end + 1));
        result.encoding = relative ? PerfTraceEncoding::rel_loc_text : PerfTraceEncoding::data_loc_text;
    } else {
        const auto array = declaration.find('[');
        if (array != declaration.npos) {
            if (!declaration.starts_with("char ")) {
                return false;
            }
            result.encoding = PerfTraceEncoding::fixed_text;
        }
        declaration = trim(declaration.substr(0, array));
        const auto space = declaration.find_last_of(address ? " \t*" : " \t");
        if (space == declaration.npos) {
            return false;
        }
        name = declaration.substr(space + 1);
    }
    if (name.empty() || name.size() > 128 ||
        name.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstu"
                               "vwxyz_0123456789") != name.npos) {
        return false;
    }
    std::uint32_t sign = 0;
    if (!number(clause(line, "offset:"), result.offset) ||
        !number(clause(line, "size:"), result.size) ||
        !number(clause(line, "signed:"), sign) || sign > 1) {
        return false;
    }
    const bool valid_size = address ? result.size == 4 || result.size == 8
        : result.encoding == PerfTraceEncoding::integer
        ? result.size == 1 || result.size == 2 || result.size == 4 || result.size == 8
        : result.encoding == PerfTraceEncoding::fixed_text ? result.size != 0 && result.size <= 1024
                                                         : result.size == 4;
    if (!valid_size) {
        return false;
    }
    result.name = name;
    result.signed_value = !address && sign != 0;
    return true;
}

void add_format(std::map<std::uint32_t, PerfTraceFormat> &formats,
                std::string_view system, std::string_view format, bool big) {
    std::uint32_t id = 0;
    std::string_view name;
    std::string_view printing;
    PerfTraceFormat result{};
    result.big = big;
    while (!format.empty()) {
        const auto end = format.find('\n');
        const auto line = trim(format.substr(0, end));
        format.remove_prefix(end == format.npos ? format.size() : end + 1);
        if (line.starts_with("name:")) {
            name = trim(line.substr(5));
        } else if (line.starts_with("ID:")) {
            require(number(line.substr(3), id),
                    "PERF_INVALID: invalid tracepoint ID");
        } else if (line.starts_with("field:")) {
            std::uint32_t offset{}, size{};
            if (number(clause(line, "offset:"), offset) && number(clause(line, "size:"), size)) {
                result.fixed_end = std::max(result.fixed_end, static_cast<std::uint64_t>(offset) + size);
            }
            PerfTraceField parsed;
            if (result.fields.size() < 32 && field(line, parsed)) {
                require(std::ranges::none_of(result.fields,
                                             [&](const auto &previous) {
                                                 return previous.name ==
                                                        parsed.name;
                                             }),
                        "PERF_INVALID: duplicate tracepoint field");
                result.fields.push_back(std::move(parsed));
            } else {
                result.partial = true;
            }
        } else if (line.starts_with("print fmt:")) {
            printing = line;
        }
    }
    if (id == 0 || name.empty() || name.size() > 128 || system.size() > 128) {
        return;
    }
    result.name = std::string(system) + ':' + std::string(name);
    if (result.name == "sched:sched_switch") {
        result.preempt_mask = sched_preempt_mask(printing);
    }
    require(formats.emplace(id, std::move(result)).second,
            "PERF_INVALID: duplicate tracepoint format ID");
}

std::span<const char> block(Bytes &bytes) {
    const auto size = bytes.get<std::uint64_t>();
    require(size <= bytes.remaining(),
            "PERF_INVALID: truncated tracing metadata block");
    return bytes.take(static_cast<std::size_t>(size));
}

} // namespace

std::map<std::uint32_t, PerfTraceFormat>
perf_trace_formats(std::span<const char> tracing_data) {
    constexpr auto signature = "\x17\x08\x44"
                               "tracing";
    Bytes header(tracing_data, false);
    require(std::ranges::equal(header.take(10), std::string_view(signature)),
            "PERF_INVALID: tracing metadata magic");
    const auto version = header.c_string();
    if (version != "0.5" && version != "0.6") {
        return {};
    }
    const auto big = header.get<std::uint8_t>();
    require(big <= 1, "PERF_INVALID: tracing metadata byte order");
    header.skip(1 + 4); // Trace long size and page size.
    Bytes bytes(header.take(header.remaining()), big != 0);
    require(bytes.c_string() == "header_page",
            "PERF_INVALID: missing trace header page");
    (void)block(bytes);
    require(bytes.c_string() == "header_event",
            "PERF_INVALID: missing trace event header");
    (void)block(bytes);
    std::map<std::uint32_t, PerfTraceFormat> formats;
    std::uint32_t blocks = 0;
    const auto read_formats = [&](std::string_view system) {
        const auto count = bytes.get<std::uint32_t>();
        require(count <= 1024 - blocks,
                "PERF_INVALID: too many tracepoint formats");
        blocks += count;
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto format = block(bytes);
            add_format(formats, system, {format.data(), format.size()},
                       big != 0);
        }
    };
    read_formats("ftrace");
    const auto systems = bytes.get<std::uint32_t>();
    require(systems <= 256, "PERF_INVALID: too many tracing subsystems");
    for (std::uint32_t i = 0; i < systems; ++i) {
        const auto system = bytes.c_string();
        read_formats(system);
    }
    return formats;
}

} // namespace etl2md
