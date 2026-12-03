#include "etl2md/capture.hpp"
#include "etl2md/index.hpp"

namespace etl2md {

Result<void> index_etl(const std::filesystem::path &,
                       const std::filesystem::path &, std::stop_token,
                       EventBacking) {
    return std::unexpected("BACKEND_UNAVAILABLE: indexing requires Windows");
}

Result<CaptureSnapshot> open_index(const std::filesystem::path &,
                                   const std::filesystem::path &,
                                   std::stop_token, EventBacking) {
    return std::unexpected(
        "BACKEND_UNAVAILABLE: indexed captures require Windows");
}

Result<void> CaptureSnapshot::load_local_symbols(const std::filesystem::path &,
                                                 std::stop_token) {
    return std::unexpected("SYMBOL_UNAVAILABLE: local PDBs require Windows");
}

Result<CaptureInput> read_etl(const std::filesystem::path &, std::size_t,
                              std::stop_token, SchemaCache, EventBacking) {
    return std::unexpected(
        "BACKEND_UNAVAILABLE: ETL ingestion requires Windows");
}

} // namespace etl2md
