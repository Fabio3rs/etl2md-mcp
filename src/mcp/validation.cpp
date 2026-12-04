#include "validation.hpp"

#include "../cli/options.hpp"

#include <algorithm>
#include <stdexcept>

namespace etl2md::mcp {

void validate(const Json &value, const Json &spec) {
    if (spec.contains("oneOf")) {
        std::size_t matches = 0;
        for (const auto &choice : spec.at("oneOf")) {
            try {
                validate(value, choice);
                ++matches;
            } catch (const std::invalid_argument &) {
                // Continue checking the other schema alternatives.
            }
        }
        if (matches != 1) {
            throw std::invalid_argument("argument does not match a declared form");
        }
        return;
    }
    const auto &type = spec.at("type");
    if (type == "object") {
        if (!value.is_object()) {
            throw std::invalid_argument("expected an object");
        }
        for (const auto &key : spec.at("required")) {
            if (!value.contains(key.get<std::string>())) {
                throw std::invalid_argument("missing required argument " +
                                            key.get<std::string>());
            }
        }
        const auto &properties = spec.at("properties");
        for (const auto &[key, item] : value.items()) {
            if (!properties.contains(key)) {
                throw std::invalid_argument("unexpected argument");
            }
            validate(item, properties.at(key));
        }
    } else if (type == "array") {
        if (!value.is_array() ||
            value.size() < spec.value("minItems", std::size_t{0}) ||
            value.size() > spec.at("maxItems").get<std::size_t>()) {
            throw std::invalid_argument(
                "expected an array within the declared size");
        }
        for (const auto &item : value) {
            validate(item, spec.at("items"));
        }
    } else if (type.is_array()) {
        if (!value.is_string() && !value.is_number() && !value.is_boolean()) {
            throw std::invalid_argument("expected a scalar property operand");
        }
    } else if (type == "boolean") {
        if (!value.is_boolean()) {
            throw std::invalid_argument("expected a boolean");
        }
    } else if (type == "string") {
        if (!value.is_string()) {
            throw std::invalid_argument("expected a string");
        }
        const auto &text = value.get_ref<const std::string &>();
        if (text.size() < spec.value("minLength", std::size_t{1}) ||
            text.size() > spec.value("maxLength", std::size_t{4096}) ||
            text.find('\0') != std::string::npos) {
            throw std::invalid_argument("invalid string size or embedded null");
        }
        if (spec.contains("enum") &&
            std::ranges::find(spec.at("enum"), value) ==
                spec.at("enum").end()) {
            throw std::invalid_argument(
                "value is outside the supported options");
        }
        // Decimal strings get syntax and range checked when converted to filter
        // integers.
    } else if (!value.is_number_unsigned() || value < spec.at("minimum") ||
               value > spec.at("maximum")) {
        throw std::invalid_argument(
            "expected an integer within the declared range");
    }
}

Result<void> parse_rpc_filter(EventFilter &filter, const Json &fields) {
    for (const auto &[name, value] : fields.items()) {
        if (name == "fields") {
            filter.search_fields = value.get<std::vector<std::string>>();
            continue;
        }
        if (name == "where") {
            for (const auto &clause : value) {
                std::optional<std::string> operand;
                if (clause.contains("value")) {
                    operand = clause.at("value").dump();
                }
                auto parsed = property_predicate(
                    clause.at("field").get_ref<const std::string &>(),
                    clause.at("op").get_ref<const std::string &>(), operand);
                if (!parsed) {
                    return std::unexpected(parsed.error());
                }
                filter.where.push_back(std::move(*parsed));
            }
            continue;
        }
        const auto text =
            value.is_string() ? value.get<std::string>() : value.dump();
        if (const auto parsed = set_filter(filter, name, text); !parsed) {
            return std::unexpected(parsed.error());
        }
    }
    return {};
}

Result<std::vector<std::uint64_t>> parse_histogram_bounds(const Json &bounds) {
    std::vector<std::uint64_t> result;
    result.reserve(bounds.size());
    for (const auto &value : bounds) {
        const auto bound = decimal<std::uint64_t>(value.get_ref<const std::string &>());
        if (!bound) {
            return std::unexpected(bound.error());
        }
        result.push_back(*bound);
    }
    return result;
}

} // namespace etl2md::mcp
