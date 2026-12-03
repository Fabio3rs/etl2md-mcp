#include "etl2md/capture.hpp"

#include "../../core/digest.hpp"

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <dbghelp.h>

#include <algorithm>
#include <array>
#include <fstream>
#include <mutex>
#include <set>
#include <utility>

namespace etl2md {
namespace {

namespace fs = std::filesystem;
constexpr std::size_t max_addresses = 32'768;
constexpr std::size_t max_symbol_bytes = 8uz * 1024 * 1024;
constexpr std::size_t max_name = 512;
constexpr DWORD64 symbol_base = 0x10000000;
std::mutex dbghelp_mutex;

bool local_drive(const fs::path &path) {
    const auto drive = path.root_name().native();
    return drive.size() == 2 && drive.back() == L':' &&
           GetDriveTypeW(path.root_path().c_str()) == DRIVE_FIXED;
}

bool plain_path(const fs::path &path) {
    auto current = path.root_path();
    for (const auto &part : path.relative_path()) {
        current /= part;
        const auto flags = GetFileAttributesW(current.c_str());
        if (flags == INVALID_FILE_ATTRIBUTES ||
            (flags & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return false;
        }
    }
    return true;
}

fs::path leaf(const fs::path &path) {
    const auto name = path.filename();
    return name.empty() || name == L"." || name == L".." ||
                   name.native().find_first_of(L":*?;") != std::wstring::npos
               ? fs::path{}
               : name;
}

fs::path file_in(const fs::path &root, const fs::path &name) {
    if (name.empty()) {
        return {};
    }
    std::error_code error;
    const auto candidate = root / name;
    if (!plain_path(candidate)) {
        return {};
    }
    auto file = fs::canonical(candidate, error);
    if (error || file.parent_path() != root ||
        !fs::is_regular_file(file, error)) {
        return {};
    }
    return file;
}

template <typename T> bool read(std::ifstream &file, T &value) {
    return static_cast<bool>(
        file.read(reinterpret_cast<char *>(&value), sizeof(value)));
}

bool matches_image(const fs::path &path, const ImageRecord &expected) {
    std::ifstream file(path, std::ios::binary);
    IMAGE_DOS_HEADER dos{};
    if (!read(file, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < static_cast<LONG>(sizeof(dos))) {
        return false;
    }
    file.seekg(dos.e_lfanew);
    DWORD signature = 0;
    IMAGE_FILE_HEADER header{};
    IMAGE_OPTIONAL_HEADER32 image{};
    // SizeOfImage and CheckSum have the same offsets in both PE formats.
    constexpr auto prefix =
        offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum) + sizeof(image.CheckSum);
    static_assert(offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum) ==
                  offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum));
    if (!read(file, signature) || signature != IMAGE_NT_SIGNATURE ||
        !read(file, header) || header.SizeOfOptionalHeader < prefix ||
        !file.read(reinterpret_cast<char *>(&image), prefix) ||
        (image.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
         image.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)) {
        return false;
    }
    return expected.size == image.SizeOfImage &&
           (expected.timestamp != 0 || expected.checksum != 0) &&
           (expected.timestamp == 0 ||
            expected.timestamp == header.TimeDateStamp) &&
           (expected.checksum == 0 || expected.checksum == image.CheckSum);
}

fs::path verified_pdb(const fs::path &root, const ImageRecord &image) {
    const auto name =
        leaf(fs::path(std::u8string(image.path.begin(), image.path.end())));
    const auto binary = file_in(root, name);
    if (binary.empty() || !matches_image(binary, image)) {
        return {};
    }
    SYMSRV_INDEX_INFOW executable{};
    executable.sizeofstruct = sizeof(executable);
    if (!SymSrvGetFileIndexInfoW(binary.c_str(), &executable, 0) ||
        executable.age == 0 || IsEqualGUID(executable.guid, GUID{})) {
        return {};
    }
    const auto end = std::ranges::find(executable.pdbfile, L'\0');
    auto pdb = file_in(root, leaf(fs::path(executable.pdbfile, end)));
    SYMSRV_INDEX_INFOW info{};
    info.sizeofstruct = sizeof(info);
    if (pdb.empty() || !SymSrvGetFileIndexInfoW(pdb.c_str(), &info, 0) ||
        !IsEqualGUID(executable.guid, info.guid) ||
        executable.age != info.age) {
        return {};
    }
    return pdb;
}

class DbgHelpSession {
  public:
    explicit DbgHelpSession(const fs::path &root)
        : previous_options_(SymGetOptions()) {
        SymSetOptions(SYMOPT_EXACT_SYMBOLS | SYMOPT_IGNORE_CVREC |
                      SYMOPT_IGNORE_NT_SYMPATH | SYMOPT_NO_PROMPTS |
                      SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_UNDNAME |
                      SYMOPT_LOAD_LINES);
        ready_ = SymInitializeW(handle(), root.c_str(), FALSE) != FALSE;
    }
    ~DbgHelpSession() {
        if (ready_) {
            SymCleanup(handle());
        }
        SymSetOptions(previous_options_);
    }
    DbgHelpSession(const DbgHelpSession &) = delete;
    DbgHelpSession &operator=(const DbgHelpSession &) = delete;
    [[nodiscard]] bool ready() const { return ready_; }
    [[nodiscard]] HANDLE handle() { return static_cast<HANDLE>(this); }

  private:
    DWORD previous_options_;
    bool ready_{};
};

std::string utf8(std::wstring_view text) {
    if (text.empty() || !std::in_range<int>(text.size())) {
        return {};
    }
    const auto *wide = text.data();
    const auto length = static_cast<int>(text.size());
    const auto bytes =
        WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, length,
                            nullptr, 0, nullptr, nullptr);
    if (bytes <= 0) {
        return {};
    }
    std::string result(static_cast<std::size_t>(bytes), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, length,
                            result.data(), bytes, nullptr, nullptr) != bytes) {
        return {};
    }
    return result;
}

std::optional<ResolvedSymbol> resolve(HANDLE handle, SymbolAddress key) {
    alignas(SYMBOL_INFOW)
        std::array<std::byte, sizeof(SYMBOL_INFOW) + max_name * sizeof(wchar_t)>
            buffer{};
    auto *symbol = reinterpret_cast<SYMBOL_INFOW *>(buffer.data());
    symbol->SizeOfStruct = sizeof(SYMBOL_INFOW);
    symbol->MaxNameLen = max_name;
    DWORD64 displacement = 0;
    if (!SymFromAddrW(handle, symbol_base + key.rva, &displacement, symbol) ||
        symbol->Address < symbol_base || displacement > key.rva ||
        (displacement != 0 && displacement >= symbol->Size) ||
        symbol->NameLen == 0 || symbol->NameLen >= max_name) {
        return std::nullopt;
    }
    // Tag 5 is a function, and public PDB entries may instead carry flags.
    constexpr ULONG function_tag = 5;
    if (symbol->Tag != function_tag &&
        (symbol->Flags & (SYMFLAG_FUNCTION | SYMFLAG_PUBLIC_CODE)) == 0) {
        return std::nullopt;
    }
    auto name = utf8({symbol->Name, symbol->NameLen});
    if (name.empty()) {
        return std::nullopt;
    }
    ResolvedSymbol entry{.lookup = key,
                         .function_rva =
                             key.rva - static_cast<std::uint32_t>(displacement),
                         .name = std::move(name),
                         .file = {}};
    IMAGEHLP_LINEW64 line{};
    line.SizeOfStruct = sizeof(line);
    DWORD line_displacement = 0;
    if (SymGetLineFromAddrW64(handle, symbol_base + key.rva, &line_displacement,
                              &line) &&
        line.FileName && line.LineNumber != 0) {
        constexpr std::size_t max_path_chars = 1024;
        std::size_t length = 0;
        while (length < max_path_chars && line.FileName[length] != L'\0') {
            ++length;
        }
        if (length < max_path_chars) {
            entry.file = utf8({line.FileName, length});
            entry.line = entry.file.empty() ? 0 : line.LineNumber;
        }
    }
    return entry;
}

} // namespace

Result<void> CaptureSnapshot::load_local_symbols(const fs::path &directory,
                                                 std::stop_token stop) {
    std::error_code error;
    const auto absolute = fs::absolute(directory, error).lexically_normal();
    if (error || !local_drive(absolute) ||
        absolute.native().find(L';') != std::wstring::npos ||
        !plain_path(absolute)) {
        return std::unexpected(
            "SYMBOL_INPUT: expected a directory on a local drive");
    }
    const auto root = fs::canonical(absolute, error);
    if (error || !local_drive(root) ||
        root.native().find(L';') != std::wstring::npos ||
        !fs::is_directory(root, error)) {
        return std::unexpected("SYMBOL_INPUT: symbol directory is unavailable");
    }
    if (symbols_) {
        return std::unexpected(
            "SYMBOL_INPUT: capture already has a symbol index");
    }
    SymbolIndex result;
    std::set<SymbolAddress> addresses;
    const auto add_address = [&](SymbolAddress key) {
        if (key.module != 0) {
            addresses.insert(key);
            result.limited = addresses.size() >= max_addresses;
        }
    };
    for (const auto index : profile_event_indices()) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: symbol indexing cancelled");
        }
        const auto &event = events()[index];
        add_address(symbol_address(event, event.sample.instruction_pointer));
        if (result.limited) {
            break;
        }
    }
    for (std::uint32_t id = 1; id <= stacks_.paths() && !result.limited; ++id) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: symbol indexing cancelled");
        }
        const auto &stack = *stacks_.path(id);
        for (const auto address : stack.frames) {
            add_address(symbol_address(stack, address));
            if (result.limited) {
                break;
            }
        }
    }
    if (!addresses.empty()) {
        const std::scoped_lock lock(dbghelp_mutex);
        DbgHelpSession session(root);
        if (!session.ready()) {
            return std::unexpected(
                "SYMBOL_ERROR: DbgHelp initialization failed");
        }
        std::uint32_t current = 0;
        DWORD64 loaded = 0;
        std::size_t bytes = 0;
        for (const auto key : addresses) {
            if (stop.stop_requested()) {
                return std::unexpected("CANCELLED: symbol indexing cancelled");
            }
            if (current != key.module) {
                if (loaded != 0 &&
                    !SymUnloadModule64(session.handle(), loaded)) {
                    return std::unexpected(
                        "SYMBOL_ERROR: DbgHelp unload failed");
                }
                current = key.module;
                loaded = 0;
                const auto &image = modules_.by_id(current)->image;
                const auto pdb = verified_pdb(root, image);
                if (!pdb.empty() && image.size <= MAXDWORD) {
                    loaded = SymLoadModuleExW(session.handle(), nullptr,
                                              pdb.c_str(), nullptr, symbol_base,
                                              static_cast<DWORD>(image.size),
                                              nullptr, 0);
                }
            }
            ++result.attempted;
            if (loaded == symbol_base) {
                auto symbol = resolve(session.handle(), key);
                if (symbol) {
                    bytes += sizeof(ResolvedSymbol) * 2 + symbol->name.size() +
                             symbol->file.size();
                    if (bytes > max_symbol_bytes) {
                        result.limited = true;
                        break;
                    }
                    result.resolved.push_back(std::move(*symbol));
                }
            }
        }
    }
    Digest revision;
    revision.add(revision_);
    revision.add("local-symbols");
    revision.add(result.limited);
    revision.add(result.attempted);
    for (const auto &entry : result.resolved) {
        revision.add(entry.lookup.module);
        revision.add(entry.lookup.rva);
        revision.add(entry.function_rva);
        revision.add(entry.name);
        revision.add(entry.file);
        revision.add(entry.line);
    }
    revision_ = revision.hex();
    symbols_ = std::move(result);
    return {};
}

} // namespace etl2md
