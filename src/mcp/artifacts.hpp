#pragma once

#include "paths.hpp"

namespace etl2md::mcp {

class RequestControl;

inline constexpr std::size_t max_artifact_bytes = 128uz * 1024 * 1024;

struct Artifacts {
    fs::path root;
    std::string folder;
    std::size_t count{};
    std::size_t bytes{};

    std::string reserve_name(std::string_view prefix) const;

    std::string next() const { return reserve_name("page-") + ".md"; }

    Result<void> publish(const std::string &relative, std::string_view text,
                         RequestControl &request);
};

Result<Artifacts> make_artifacts(const fs::path &root);

} // namespace etl2md::mcp
