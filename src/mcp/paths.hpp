#pragma once

#include "etl2md/capture.hpp"

namespace etl2md::mcp {

namespace fs = std::filesystem;

bool normal_path(const fs::path &path);
bool inside(const fs::path &root, const fs::path &path);
fs::path resolved_path(const fs::path &path, std::error_code &error);
Result<fs::path> resolve_input(const fs::path &root, const fs::path &requested);

} // namespace etl2md::mcp
