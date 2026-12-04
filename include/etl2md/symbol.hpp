#pragma once

#include <compare>
#include <cstdint>
#include <string>
#include <string_view>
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
    struct InlineFrame {
        std::string name, file;
        std::uint32_t line{};
    };
    std::vector<InlineFrame> inlines{};
    std::string outer_file{};
    std::uint32_t outer_line{};
};

struct ModuleSymbolStatus {
    std::uint32_t module{};
    std::string reason;
};

struct SymbolIndex {
    std::vector<ResolvedSymbol> resolved;
    std::size_t attempted{};
    bool limited{};
    std::vector<ModuleSymbolStatus> modules{};

    [[nodiscard]] const ResolvedSymbol *at(SymbolAddress address) const;
    [[nodiscard]] std::string_view reason(std::uint32_t module) const;
};

} // namespace etl2md
