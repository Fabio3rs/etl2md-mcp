#pragma once

#include "../protocol.hpp"

#include "../../query/compare_plan.hpp"

namespace etl2md::mcp {

Result<void> populate_compare_response(const CaptureSnapshot &left, const CaptureSnapshot &right,
                                       const std::string &path, const Json &args, const CompareSpec &spec,
                                       const ComparePlan &plan, const MarkdownPage &page,
                                       std::stop_token stop, Json &structured);

} // namespace etl2md::mcp
