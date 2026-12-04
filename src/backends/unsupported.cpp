#include "etl2md/capture.hpp"

namespace etl2md {

Result<void> CaptureSnapshot::load_local_symbols(const std::filesystem::path &root,
                                                 std::stop_token stop) {
    if (metadata().source == CaptureSource::perf) {
        return load_elf_symbols(root, stop);
    }
    return std::unexpected("SYMBOL_UNAVAILABLE: local PDBs require Windows");
}

Result<SymbolIndex> resolve_local_stack_symbols(const CaptureSnapshot &, const std::filesystem::path &,
                                                std::span<const SymbolAddress>, std::stop_token) {
    return std::unexpected("BACKEND_UNAVAILABLE: local PE stack symbols require Windows");
}

Result<SourceStack> read_etl_source_stack(const std::filesystem::path &, const CaptureSnapshot &,
                                         const Event &, std::stop_token) {
    return std::unexpected("BACKEND_UNAVAILABLE: ETL inspection requires Windows");
}

Result<CaptureInput> read_etl(const std::filesystem::path &, std::size_t,
                              std::stop_token, SchemaCache, EventBacking) {
    return std::unexpected(
        "BACKEND_UNAVAILABLE: ETL ingestion requires Windows");
}

} // namespace etl2md
