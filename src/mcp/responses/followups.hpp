#pragma once

#include "../paths.hpp"
#include "../protocol.hpp"

#include "etl2md/query.hpp"

namespace etl2md::mcp {

Result<void> populate_query_followups(const CaptureSnapshot &snapshot, const fs::path &source,
                                      const std::string &handle, const Json &args, const QuerySpec &spec,
                                      const QueryResult &plan, const MarkdownPage &page, std::stop_token stop,
                                      Json &structured);

} // namespace etl2md::mcp
