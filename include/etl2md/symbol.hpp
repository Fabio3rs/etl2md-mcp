#pragma once

#include <compare>
#include <cstdint>
#include <string>
#include <vector>

namespace etl2md {

struct SymbolAddress {
    std::uint32_t module{};
    std::uint32_t rva{};
    auto operator<=>(const SymbolAddress &) const = default;
};

struct ResolvedSymbol {
    SymbolAddress lookup;
    std::uint32_t function_rva{};
    std::string name;
    std::string file;
    std::uint32_t line{};
};

struct SymbolIndex {
    std::vector<ResolvedSymbol> resolved;
    std::size_t attempted{};
    bool limited{};

    [[nodiscard]] const ResolvedSymbol *at(SymbolAddress address) const;
};

} // namespace etl2md
