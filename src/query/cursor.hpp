#pragma once

#include "etl2md/query.hpp"

namespace etl2md {

std::string query_cursor_prefix(const CaptureSnapshot &capture, const QuerySpec &spec);
Result<std::size_t> query_page_offset(std::string_view cursor, std::string_view prefix);

} // namespace etl2md
