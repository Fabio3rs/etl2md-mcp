#include "../session.hpp"
#include "../request_control.hpp"
#include "../responses/common.hpp"

#include "../../cli/options.hpp"
#include "../../core/open_capture.hpp"
#include "etl2md/index.hpp"

namespace etl2md::mcp {

namespace {

constexpr std::size_t max_open_captures = 2;

} // namespace

Result<std::string> Session::open_capture(const Json &args, RequestControl &request, Json &structured) {
    const auto stop = request.token();
    if (captures_.size() >= max_open_captures) {
        return std::unexpected(
            "BUDGET_EXCEEDED: close a capture before opening another");
    }
    const auto path = resolve_input(
        input_,
        utf8_path(args.at("path").get_ref<const std::string &>()));
    if (!path) {
        return std::unexpected(path.error());
    }
    std::error_code source_error;
    const auto source_size = fs::file_size(*path, source_error);
    if (source_error) {
        return std::unexpected("INPUT_ERROR: cannot read capture size");
    }
    const auto source_modified = fs::last_write_time(*path, source_error);
    if (source_error) {
        return std::unexpected("INPUT_ERROR: cannot read capture timestamp");
    }
    const auto mode = args.value("symbols", symbol_root_.empty()
                                                ? std::string("none")
                                                : std::string("local"));
    if (mode == "local" && symbol_root_.empty()) {
        return std::unexpected(
            "SYMBOL_INPUT: server has no local symbol root");
    }
    auto requested_symbols = symbol_root_;
    if (args.contains("symbol_subdir")) {
        const auto directory = utf8_path(
            args.at("symbol_subdir").get_ref<const std::string &>());
        if (mode != "local" || directory.has_root_path() ||
            !normal_path(directory)) {
            return std::unexpected("SYMBOL_INPUT: expected a relative "
                                   "directory under the symbol root");
        }
        std::error_code ec;
        const auto root = resolved_path(symbol_root_, ec);
        if (ec) {
            return std::unexpected(
                "SYMBOL_INPUT: symbol root is unavailable");
        }
        requested_symbols = resolved_path(root / directory, ec);
        if (ec || !inside(root, requested_symbols) ||
            !fs::is_directory(requested_symbols, ec)) {
            return std::unexpected("SYMBOL_INPUT: symbol directory "
                                   "must be inside the symbol root");
        }
    }
    const auto storage = args.value("storage", std::string("memory"));
    const auto backing = storage == "disk" ? EventBacking::disk : EventBacking::memory;
    auto capture = [&]() -> Result<CaptureSnapshot> {
        if (!args.contains("index")) {
            return open_capture_file(*path, backing, stop);
        }
        const auto index = resolve_input(
            input_,
            utf8_path(args.at("index").get_ref<const std::string &>()));
        if (!index) {
            return std::unexpected(index.error());
        }
        return open_index(*index, *path, stop, backing);
    }();
    if (!capture) {
        return std::unexpected(std::move(capture.error()));
    }
    if (mode == "local" &&
        (args.contains("symbols") ||
         capture->metadata().source == CaptureSource::etl)) {
        if (const auto loaded =
                capture->load_local_symbols(requested_symbols, stop);
            !loaded) {
            return std::unexpected(loaded.error());
        }
    }
    auto handle = "C" + std::to_string(last_capture_ + 1);
    auto description = "Capture: " + handle + "\nRevision: " +
                       std::string(capture->revision()) +
                       "\nRetained event headers: " +
                       std::to_string(capture->events().size()) +
                       "\nViews: " + capture_views(*capture) + "\n";
    structured = {{"capture", handle}, {"revision", capture->revision()}, {"storage", storage},
                  {"source", capture->metadata().source == CaptureSource::perf ? "perf" : "etl"},
                  {"input_mode", args.contains("index") ? "verified_index"
                                 : is_capture_index(*path) ? "standalone_index" : "raw"}};
    if (!request.commit()) {
        return std::unexpected("CANCELLED: opening capture cancelled");
    }
    captures_.emplace(std::move(handle),
                      OpenCapture{std::move(*capture), {},
                          utf8_path(args.at("path").get_ref<const std::string &>()), source_size, source_modified,
                          mode == "local" ? requested_symbols : fs::path{}});
    ++last_capture_;
    return description;
}

} // namespace etl2md::mcp
