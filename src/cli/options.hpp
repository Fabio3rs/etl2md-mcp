#pragma once

#include "etl2md/query.hpp"

#include <charconv>
#include <filesystem>
#include <functional>

namespace etl2md {

template <typename T> Result<T> decimal(std::string_view text) {
    if (text.empty()) {
        return std::unexpected(
            "INVALID_ARGUMENT: expected an unsigned decimal integer");
    }
    T value{};
    const auto *first = text.data();
    const auto *end = first + text.size();
    const auto parsed = std::from_chars(first, end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
        return std::unexpected(
            "INVALID_ARGUMENT: expected an unsigned decimal integer");
    }
    return value;
}

inline std::filesystem::path utf8_path(std::string_view path) {
    return std::filesystem::path(std::u8string(path.begin(), path.end()));
}

Result<void> set_filter(EventFilter &filter, std::string_view name,
                        std::string_view value);
[[nodiscard]] Result<std::uint64_t> duration_ns(std::string_view text);
Result<PropertyPredicate>
property_predicate(std::string_view field, std::string_view op,
                   std::optional<std::string_view> json_value);
Result<PropertyPredicate> property_predicate(std::string_view expression);
Result<void> select_inspection(QuerySpec &spec, std::string_view id);
Result<void> write_markdown(const std::filesystem::path &path,
                            std::string_view text);
Result<std::string> write_report(const CaptureSnapshot &capture,
                                 const QuerySpec &spec,
                                 const std::filesystem::path &directory);
struct ExportBundle {
    std::string index;
    std::size_t bytes{};
};
Result<ExportBundle>
export_events(const CaptureSnapshot &capture, QuerySpec spec,
              const std::filesystem::path &directory, bool headers_only = false,
              std::string_view artifact_prefix = {},
              std::size_t total_budget = 128U * 1024U * 1024U,
              EventPageCache *cache = nullptr, std::stop_token stop = {},
              const std::function<bool()> &can_publish = {});
int run_mcp(const std::filesystem::path &input_root,
            const std::filesystem::path &output_root,
            const std::filesystem::path &symbol_root = {});

} // namespace etl2md
