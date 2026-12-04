#include "../session.hpp"
#include "../request_control.hpp"

#include "../../cli/options.hpp"

namespace etl2md::mcp {

Result<std::string> Session::export_capture(OpenCapture &opened, const QuerySpec &spec, bool headers_only,
                                       RequestControl &request) {
    const auto &snapshot = opened.snapshot;
    auto &pages = opened.pages;
    const auto stop = request.token();
    const auto relative = artifacts_.reserve_name("export-");
    const auto destination = artifacts_.root / relative;
    std::error_code ec;
    if (resolved_path(destination.parent_path(), ec) !=
            artifacts_.root / artifacts_.folder ||
        ec) {
        return std::unexpected(
            "OUTPUT_WRITE_FAILED: artifact destination changed");
    }
    auto bundle = export_events(
        snapshot, spec, destination, headers_only,
        relative, max_artifact_bytes - artifacts_.bytes, &pages, stop,
        [&] { return request.commit(); });
    if (!bundle) {
        return std::unexpected(std::move(bundle.error()));
    }
    ++artifacts_.count;
    artifacts_.bytes += bundle->bytes;
    return std::move(bundle->index);
}

} // namespace etl2md::mcp
