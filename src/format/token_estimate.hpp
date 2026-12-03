#pragma once

#include <array>
#include <cstddef>
#include <string_view>

namespace etl2md {

inline constexpr std::size_t token_units = 100;

// Return hundredths of a token so complete Markdown lines can be added before
// rounding. Weights are calibrated on report pages with o200k_base.
constexpr std::size_t estimate_token_units(std::string_view text) noexcept {
    enum class Kind { letters, digits, space, newline, non_ascii, punctuation };
    constexpr auto kinds = [] {
        std::array<Kind, 256> table;
        table.fill(Kind::punctuation);
        for (auto ch = 'A'; ch <= 'Z'; ++ch) {
            table[static_cast<unsigned char>(ch)] = Kind::letters;
        }
        for (auto ch = 'a'; ch <= 'z'; ++ch) {
            table[static_cast<unsigned char>(ch)] = Kind::letters;
        }
        for (auto ch = '0'; ch <= '9'; ++ch) {
            table[static_cast<unsigned char>(ch)] = Kind::digits;
        }
        table[' '] = table['\t'] = Kind::space;
        table['\r'] = table['\n'] = Kind::newline;
        for (auto i = 128U; i < table.size(); ++i) {
            table[i] = Kind::non_ascii;
        }
        return table;
    }();

    std::size_t cost = 0;
    for (std::size_t first = 0; first < text.size();) {
        const auto kind = kinds[static_cast<unsigned char>(text[first])];
        auto last = first + 1;
        while (last < text.size() &&
               kinds[static_cast<unsigned char>(text[last])] == kind) {
            ++last;
        }
        const auto length = last - first;
        switch (kind) {
        case Kind::letters:
            cost += 38 + 23 * length;
            // Long unbroken identifiers can carry more information per byte.
            if (length > 16) {
                cost += 20 * (length - 16);
            }
            break;
        case Kind::digits:
            cost += 120 * (1 + (length - 1) / 3);
            break;
        case Kind::space:
            cost += 3 * (1 + (length - 1) / 4);
            break;
        case Kind::newline:
            cost += 40 * (1 + (length - 1) / 2);
            break;
        case Kind::non_ascii:
            cost += 75 * length;
            break;
        case Kind::punctuation:
            cost += 106 + 48 * (length - 1);
            break;
        }
        first = last;
    }
    return cost;
}

} // namespace etl2md
