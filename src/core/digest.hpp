#pragma once

#include "etl2md/property.hpp"

#include <bit>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace etl2md {

// A stable cache discriminator for the exposed representation, not
// authentication.
class Digest {
  public:
    Digest() = default;
    explicit Digest(std::uint64_t value) : value_(value) {}

    void add(std::uint64_t value) {
        for (unsigned shift = 0; shift < 64; shift += 8) {
            add_byte(static_cast<unsigned char>(value >> shift));
        }
    }

    void add(std::string_view value) {
        add(value.size());
        for (const char byte : value) {
            add_byte(static_cast<unsigned char>(byte));
        }
    }

    template <std::size_t length> void add_zero_bytes() {
        add(length);
        // A zero byte leaves the XOR unchanged.
        constexpr auto factor = [] {
            std::uint64_t value = 1;
            for (std::size_t index = 0; index < length; ++index) {
                value *= prime;
            }
            return value;
        }();
        value_ *= factor;
    }

    void add_property(const PropertyValue &value) {
        add(value.index());
        std::visit(
            [&](const auto &item) {
                using Value = std::decay_t<decltype(item)>;
                if constexpr (std::is_same_v<Value, double>) {
                    add(std::bit_cast<std::uint64_t>(item));
                } else if constexpr (std::is_same_v<Value, std::string>) {
                    add(item);
                } else {
                    add(static_cast<std::uint64_t>(item));
                }
            },
            value);
    }

    [[nodiscard]] std::string hex() const {
        char buffer[16];
        const auto result =
            std::to_chars(buffer, buffer + sizeof(buffer), value_, 16);
        return {buffer, result.ptr};
    }

    [[nodiscard]] std::uint64_t value() const { return value_; }

  private:
    static constexpr std::uint64_t prime = 1099511628211ULL;

    void add_byte(unsigned char byte) {
        value_ ^= byte;
        value_ *= prime;
    }

    std::uint64_t value_{14695981039346656037ULL};
};

} // namespace etl2md
