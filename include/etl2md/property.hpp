#pragma once

#include <cstdint>
#include <string>
#include <variant>
#include <vector>

namespace etl2md {

using PropertyValue =
    std::variant<std::int64_t, std::uint64_t, double, bool, std::string>;

struct Property {
    std::uint32_t name{};
    PropertyValue value;
};

struct PropertyStore {
    std::vector<std::string> names;
    std::vector<Property> values;
};

enum class PayloadState : std::uint8_t {
    opaque,
    no_payload,
    partial,
    decoded,
    budget_exceeded,
    specialized
};

} // namespace etl2md
