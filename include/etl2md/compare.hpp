#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

struct CompareSpec {
    View view{View::overview};
    EventFilter filter;
    // Per-capture process and thread instance IDs, scoped to their own catalog.
    std::optional<std::uint32_t> baseline_process, candidate_process;
    std::optional<std::uint32_t> baseline_thread, candidate_thread;
    std::optional<std::uint64_t> baseline_work, candidate_work;
    std::string workload;
    bool match_symbols{};
    std::size_t limit{50};
    std::size_t max_bytes{8192};
    std::string cursor;
    std::optional<std::size_t> max_tokens{};
};

[[nodiscard]] Result<MarkdownPage>
compare_markdown(const CaptureSnapshot &baseline,
                 const CaptureSnapshot &candidate, const CompareSpec &spec,
                 std::string_view artifact = {}, std::stop_token stop = {},
                 std::string_view cursor_scope = {});

} // namespace etl2md
