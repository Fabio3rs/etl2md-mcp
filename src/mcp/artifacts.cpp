#include "artifacts.hpp"
#include "request_control.hpp"

#include "../cli/options.hpp"

#include <random>
#include <stdexcept>

namespace etl2md::mcp {

namespace {
constexpr std::size_t max_pages = 1024;
} // namespace

std::string Artifacts::reserve_name(std::string_view prefix) const {
    if (count >= max_pages) {
        throw std::invalid_argument(
            "BUDGET_EXCEEDED: session artifact limit reached");
    }
    return folder + "/" + std::string(prefix) + std::to_string(count + 1);
}

Result<void> Artifacts::publish(const std::string &relative, std::string_view text,
                     RequestControl &request) {
    if (request.token().stop_requested()) {
        return std::unexpected("CANCELLED: publication cancelled");
    }
    if (text.size() > max_artifact_bytes - bytes) {
        return std::unexpected(
            "BUDGET_EXCEEDED: session artifact byte limit reached");
    }
    const auto path = root / relative;
    std::error_code ec;
    const auto parent = resolved_path(path.parent_path(), ec);
    if (ec || parent != root / folder || fs::exists(path, ec) || ec) {
        return std::unexpected(
            "OUTPUT_WRITE_FAILED: artifact destination changed");
    }
    const auto temp = parent / ("pending-" + std::to_string(count + 1));
    if (fs::symlink_status(temp, ec).type() != fs::file_type::not_found) {
        return std::unexpected(
            "OUTPUT_WRITE_FAILED: artifact staging path occupied");
    }
    auto written = write_markdown(temp, text);
    if (written && !request.commit()) {
        written = std::unexpected("CANCELLED: publication cancelled");
    }
    if (written) {
        fs::rename(temp, path, ec);
        if (!ec) {
            ++count;
            bytes += text.size();
            return {};
        }
        written = std::unexpected(
            "OUTPUT_WRITE_FAILED: could not publish Markdown");
    }
    fs::remove(temp, ec);
    return written;
}

Result<Artifacts> make_artifacts(const fs::path &root) {
    std::random_device random;
    for (int attempt = 0; attempt < 8; ++attempt) {
        const auto name = "etl2md-" + std::to_string(random()) + "-" +
                          std::to_string(random());
        std::error_code ec;
        if (fs::create_directory(root / name, ec)) {
            return Artifacts{root, name};
        }
        if (ec) {
            break;
        }
    }
    return std::unexpected(
        "OUTPUT_WRITE_FAILED: could not create session directory");
}

} // namespace etl2md::mcp
