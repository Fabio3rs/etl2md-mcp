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
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#if defined(__GNUG__)
#include <cxxabi.h>
#endif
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

fs::path local_image(const fs::path &root, const ImageRecord &image) {
    const auto name = leaf(fs::path(std::u8string(image.path.begin(), image.path.end())));
    return file_in(root, name);
}

fs::path verified_pdb(const fs::path &root, const ImageRecord &image) {
    const auto binary = local_image(root, image);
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

template <class T>
std::optional<T> pe_field(std::span<const std::byte> bytes, std::uint64_t offset) {
    if (offset > bytes.size() || sizeof(T) > bytes.size() - offset) {
        return std::nullopt;
    }
    T value{};
    std::memcpy(&value, bytes.data() + offset, sizeof(value));
    return value;
}

struct RuntimeFunction {
    std::uint32_t begin, end, unwind;
};

void resolve_coff(const fs::path &binary, const ImageRecord &image,
                  std::span<const SymbolAddress> keys, SymbolIndex &result,
                  std::uintmax_t &remaining, std::stop_token stop) {
    std::error_code ec;
    const auto size = fs::file_size(binary, ec);
    if (ec || size > 64U * 1024U * 1024U || size > remaining) {
        return;
    }
    remaining -= size;
    std::ifstream file(binary, std::ios::binary);
    std::vector<std::byte> bytes(static_cast<std::size_t>(size));
    if (!file.read(reinterpret_cast<char *>(bytes.data()), static_cast<std::streamsize>(size))) {
        return;
    }
    const auto dos = pe_field<IMAGE_DOS_HEADER>(bytes, 0);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE ||
        dos->e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
        return;
    }
    const auto nt = static_cast<std::uint64_t>(dos->e_lfanew);
    const auto coff = pe_field<IMAGE_FILE_HEADER>(bytes, nt + sizeof(DWORD));
    const auto optional_at = nt + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    const auto pe = pe_field<IMAGE_OPTIONAL_HEADER64>(bytes, optional_at);
    if (pe_field<DWORD>(bytes, nt) != IMAGE_NT_SIGNATURE || !coff || !pe ||
        coff->Machine != IMAGE_FILE_MACHINE_AMD64 || coff->SizeOfOptionalHeader < sizeof(*pe) ||
        pe->Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC || pe->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION ||
        image.size != pe->SizeOfImage || image.timestamp == 0 || image.checksum == 0 ||
        image.timestamp != coff->TimeDateStamp || image.checksum != pe->CheckSum ||
        coff->NumberOfSections == 0 || coff->NumberOfSections > 96 ||
        coff->PointerToSymbolTable == 0 || coff->NumberOfSymbols == 0) {
        return;
    }
    std::vector<IMAGE_SECTION_HEADER> sections;
    const auto sections_at = optional_at + coff->SizeOfOptionalHeader;
    for (std::size_t i = 0; i < coff->NumberOfSections; ++i) {
        const auto section = pe_field<IMAGE_SECTION_HEADER>(bytes, sections_at + i * sizeof(IMAGE_SECTION_HEADER));
        if (!section) {
            return;
        }
        sections.push_back(*section);
    }
    const auto exception = pe->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const auto table = std::ranges::find_if(sections, [&](const auto &section) {
        return exception.VirtualAddress >= section.VirtualAddress &&
            std::uint64_t(exception.VirtualAddress) + exception.Size <=
                std::uint64_t(section.VirtualAddress) + section.SizeOfRawData;
    });
    if (table == sections.end() || exception.Size == 0 ||
        exception.Size % sizeof(RuntimeFunction) != 0) {
        return;
    }
    const auto unwind_at = std::uint64_t(table->PointerToRawData) + exception.VirtualAddress - table->VirtualAddress;
    if (unwind_at > bytes.size() || exception.Size > bytes.size() - unwind_at) {
        return;
    }
    std::map<SymbolAddress, std::uint32_t> starts;
    for (std::uint32_t offset = 0; offset < exception.Size; offset += sizeof(RuntimeFunction)) {
        if (stop.stop_requested()) {
            return;
        }
        const auto function = pe_field<RuntimeFunction>(bytes, unwind_at + offset).value();
        if (function.begin >= function.end || function.end > image.size) {
            continue;
        }
        for (auto key = std::ranges::lower_bound(keys, function.begin, {}, &SymbolAddress::rva);
             key != keys.end() && key->rva < function.end; ++key) {
            const auto [entry, inserted] = starts.try_emplace(*key, function.begin);
            if (!inserted && entry->second != function.begin) {
                entry->second = 0;
            }
        }
    }
    if (starts.empty()) {
        return;
    }

    std::set<std::uint32_t> requested;
    for (const auto &[key, start] : starts) {
        if (start != 0) {
            requested.insert(start);
        }
    }
    static_assert(sizeof(IMAGE_SYMBOL) == IMAGE_SIZEOF_SYMBOL);
    const auto symbols_at = std::uint64_t(coff->PointerToSymbolTable);
    const auto strings_at = symbols_at + std::uint64_t(coff->NumberOfSymbols) * IMAGE_SIZEOF_SYMBOL;
    const auto string_size = pe_field<DWORD>(bytes, strings_at);
    if (!string_size || *string_size < sizeof(DWORD) || *string_size > bytes.size() - strings_at) {
        return;
    }
    std::map<std::uint32_t, std::string> names;
    for (std::uint32_t i = 0; i < coff->NumberOfSymbols;) {
        if (stop.stop_requested()) {
            return;
        }
        const auto at = symbols_at + std::uint64_t(i) * IMAGE_SIZEOF_SYMBOL;
        const auto symbol = pe_field<IMAGE_SYMBOL>(bytes, at).value();
        if (symbol.NumberOfAuxSymbols >= coff->NumberOfSymbols - i) {
            return;
        }
        i += 1 + symbol.NumberOfAuxSymbols;
        if (!ISFCN(symbol.Type) || symbol.SectionNumber <= 0 ||
            static_cast<std::size_t>(symbol.SectionNumber) > sections.size()) {
            continue;
        }
        const auto &section = sections[symbol.SectionNumber - 1];
        if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 ||
            symbol.Value >= section.Misc.VirtualSize ||
            symbol.Value > UINT32_MAX - section.VirtualAddress) {
            continue;
        }
        const auto start = section.VirtualAddress + symbol.Value;
        if (!requested.contains(start)) {
            continue;
        }
        std::string_view raw(reinterpret_cast<const char *>(bytes.data() + at), 8);
        if (symbol.N.Name.Short == 0) {
            const auto offset = symbol.N.Name.Long;
            if (offset < sizeof(DWORD) || offset >= *string_size) {
                continue;
            }
            raw = {reinterpret_cast<const char *>(bytes.data() + strings_at + offset),
                   std::min<std::size_t>(*string_size - offset, max_name + 1)};
            if (raw.find('\0') == std::string_view::npos) {
                continue;
            }
        }
        raw = raw.substr(0, raw.find('\0'));
        if (raw.empty() || raw.size() > max_name ||
            !std::ranges::all_of(raw, [](unsigned char c) { return c >= ' ' && c <= '~'; })) {
            continue;
        }
        std::string name(raw);
#if defined(__GNUG__)
        if (raw.starts_with("_Z")) {
            int status{};
            const std::unique_ptr<char, decltype(&std::free)> demangled(
                abi::__cxa_demangle(name.c_str(), nullptr, nullptr, &status), &std::free);
            if (status == 0 && demangled && std::strlen(demangled.get()) <= 4096) {
                name = demangled.get();
            }
        }
#endif
        auto [existing, inserted] = names.try_emplace(start, name);
        if (!inserted && existing->second != name) {
            existing->second.clear();
        }
    }
    for (const auto &[key, start] : starts) {
        const auto found = names.find(start);
        if (found == names.end() || found->second.empty()) {
            continue;
        }
        result.resolved.push_back({.lookup = key, .function_rva = start, .name = found->second, .file = {}});
    }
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

Result<void> resolve_pdb_addresses(const CaptureSnapshot &capture, const fs::path &root,
                                   const auto &addresses, SymbolIndex &result, std::stop_token stop) {
    if (addresses.empty()) {
        return {};
    }
    const std::scoped_lock lock(dbghelp_mutex);
    DbgHelpSession session(root);
    if (!session.ready()) {
        return std::unexpected("SYMBOL_ERROR: DbgHelp initialization failed");
    }
    std::uint32_t current = 0;
    DWORD64 loaded = 0;
    std::size_t bytes = 0;
    for (const auto key : addresses) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: symbol lookup cancelled");
        }
        if (current != key.module) {
            if (loaded != 0 && !SymUnloadModule64(session.handle(), loaded)) {
                return std::unexpected("SYMBOL_ERROR: DbgHelp unload failed");
            }
            current = key.module;
            loaded = 0;
            const auto &image = capture.modules().by_id(current)->image;
            const auto pdb = verified_pdb(root, image);
            if (!pdb.empty() && image.size <= MAXDWORD) {
                loaded = SymLoadModuleExW(session.handle(), nullptr, pdb.c_str(), nullptr,
                                          symbol_base, static_cast<DWORD>(image.size), nullptr, 0);
            }
        }
        ++result.attempted;
        if (loaded == symbol_base) {
            if (auto symbol = resolve(session.handle(), key)) {
                bytes += sizeof(ResolvedSymbol) * 2 + symbol->name.size() + symbol->file.size();
                if (bytes > max_symbol_bytes) {
                    result.limited = true;
                    break;
                }
                result.resolved.push_back(std::move(*symbol));
            }
        }
    }
    return {};
}

} // namespace

Result<SymbolIndex> resolve_local_stack_symbols(const CaptureSnapshot &capture, const fs::path &directory,
                                               std::span<const SymbolAddress> keys, std::stop_token stop) {
    std::error_code ec;
    const auto absolute = fs::absolute(directory, ec).lexically_normal();
    if (ec || !local_drive(absolute) || !plain_path(absolute)) {
        return std::unexpected("SYMBOL_INPUT: expected a directory on a local drive");
    }
    const auto root = fs::canonical(absolute, ec);
    if (ec || !local_drive(root) || root.native().find(L';') != std::wstring::npos ||
        !fs::is_directory(root, ec)) {
        return std::unexpected("SYMBOL_INPUT: symbol directory is unavailable");
    }
    SymbolIndex result;
    std::set<SymbolAddress> missing;
    for (const auto key : keys) {
        if (key.module != 0 && capture.modules().by_id(key.module) &&
            (!capture.symbols() || !capture.symbols()->at(key))) {
            missing.insert(key);
        }
    }
    if (auto resolved = resolve_pdb_addresses(capture, root, missing, result, stop); !resolved) {
        return std::unexpected(resolved.error());
    }
    std::map<std::uint32_t, std::vector<SymbolAddress>> by_module;
    for (const auto key : missing) {
        if (!result.at(key)) {
            by_module[key.module].push_back(key);
        }
    }
    std::uintmax_t remaining = 128U * 1024U * 1024U;
    for (const auto &[id, addresses] : by_module) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: file stack symbol lookup cancelled");
        }
        const auto &image = capture.modules().by_id(id)->image;
        const auto binary = local_image(root, image);
        if (!binary.empty()) {
            resolve_coff(binary, image, addresses, result, remaining, stop);
        }
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: file stack symbol lookup cancelled");
    }
    std::ranges::sort(result.resolved, {}, &ResolvedSymbol::lookup);
    return result;
}

Result<void> CaptureSnapshot::load_local_symbols(const fs::path &directory,
                                                 std::stop_token stop) {
    if (metadata().source == CaptureSource::perf) {
        return load_elf_symbols(directory, stop);
    }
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
    if (auto resolved = resolve_pdb_addresses(*this, root, addresses, result, stop); !resolved) {
        return std::unexpected(resolved.error());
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
