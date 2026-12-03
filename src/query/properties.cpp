#include "etl2md/query.hpp"

#include <algorithm>
#include <charconv>
#include <compare>
#include <utility>

namespace etl2md {
namespace {

constexpr std::array<std::string_view, 8> operator_names{
    "eq", "ne", "lt", "le", "gt", "ge", "contains", "exists"};

unsigned char fold_ascii(unsigned char ch) {
    return ch >= 'A' && ch <= 'Z' ? static_cast<unsigned char>(ch + ('a' - 'A'))
                                  : ch;
}

} // namespace

bool contains_text(std::string_view text, std::string_view needle) {
    if (needle.empty()) {
        return true;
    }
    return std::ranges::search(text, needle, {}, fold_ascii, fold_ascii)
               .begin() != text.end();
}

namespace {

template <typename T> std::optional<T> integer_literal(std::string_view text) {
    if (text.empty()) {
        return std::nullopt;
    }
    T value{};
    const auto *first = text.data();
    const auto *end = first + text.size();
    const auto parsed = std::from_chars(first, end, value);
    if (parsed.ec == std::errc{} && parsed.ptr == end) {
        return value;
    }
    return std::nullopt;
}

std::partial_ordering compare(const PropertyValue &value,
                              const PropertyValue &operand) {
    return std::visit(
        [](const auto &left, const auto &right) -> std::partial_ordering {
            using Left = std::decay_t<decltype(left)>;
            using Right = std::decay_t<decltype(right)>;
            constexpr bool left_integer = std::is_same_v<Left, std::int64_t> ||
                                          std::is_same_v<Left, std::uint64_t>;
            constexpr bool right_integer =
                std::is_same_v<Right, std::int64_t> ||
                std::is_same_v<Right, std::uint64_t>;
            if constexpr (std::is_same_v<Left, Right>) {
                return left <=> right;
            } else if constexpr (left_integer && right_integer) {
                return std::cmp_less(left, right) ? std::partial_ordering::less
                       : std::cmp_equal(left, right)
                           ? std::partial_ordering::equivalent
                           : std::partial_ordering::greater;
            } else if constexpr (left_integer &&
                                 std::is_same_v<Right, std::string>) {
                if (const auto parsed = integer_literal<Left>(right)) {
                    return left <=> *parsed;
                }
            }
            return std::partial_ordering::unordered;
        },
        value, operand);
}

bool satisfy(const PropertyValue &value, const PropertyPredicate &predicate) {
    if (predicate.op == PropertyOperator::exists) {
        return true;
    }
    if (!predicate.value) {
        return false;
    }
    if (predicate.op == PropertyOperator::contains) {
        const auto *left = std::get_if<std::string>(&value);
        const auto *right = std::get_if<std::string>(&*predicate.value);
        return left && right && contains_text(*left, *right);
    }
    const auto order = compare(value, *predicate.value);
    if (order == std::partial_ordering::unordered) {
        return false;
    }
    switch (predicate.op) {
    case PropertyOperator::eq:
        return order == 0;
    case PropertyOperator::ne:
        return order != 0;
    case PropertyOperator::lt:
        return order < 0;
    case PropertyOperator::le:
        return order <= 0;
    case PropertyOperator::gt:
        return order > 0;
    case PropertyOperator::ge:
        return order >= 0;
    default:
        return false;
    }
}

} // namespace

Result<PropertyOperator> parse_property_operator(std::string_view value) {
    const auto found = std::ranges::find(operator_names, value);
    if (found == operator_names.end()) {
        return std::unexpected("INVALID_FILTER: unsupported property operator");
    }
    return static_cast<PropertyOperator>(found - operator_names.begin());
}

std::string_view property_operator_name(PropertyOperator op) {
    const auto index = static_cast<std::size_t>(op);
    return index < operator_names.size() ? operator_names[index]
                                         : std::string_view{};
}

PropertyMatch match_properties(const CaptureSnapshot &capture,
                               const Event &event, const EventFilter &filter) {
    if (!filter.text && filter.where.empty()) {
        return PropertyMatch::yes;
    }
    auto status = PropertyMatch::yes;
    const auto properties = capture.properties(event);
    const auto absent = event.payload_state == PayloadState::decoded ||
                                event.payload_state == PayloadState::no_payload
                            ? PropertyMatch::no
                            : PropertyMatch::unknown;
    if (filter.text) {
        const auto found =
            std::ranges::find_if(properties, [&](const Property &property) {
                const auto *value = std::get_if<std::string>(&property.value);
                return value &&
                       (filter.search_fields.empty() ||
                        std::ranges::find(filter.search_fields,
                                          capture.property_name(property)) !=
                            filter.search_fields.end()) &&
                       contains_text(*value, *filter.text);
            });
        if (found == properties.end()) {
            status = absent;
        }
    }
    for (const auto &predicate : filter.where) {
        if (status == PropertyMatch::no) {
            break;
        }
        const auto found =
            std::ranges::find_if(properties, [&](const Property &property) {
                return capture.property_name(property) == predicate.field;
            });
        if (found == properties.end()) {
            status = absent;
        } else if (!satisfy(found->value, predicate)) {
            status = PropertyMatch::no;
        }
    }
    return status;
}

} // namespace etl2md
