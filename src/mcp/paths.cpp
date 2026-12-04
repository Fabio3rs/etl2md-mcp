#include "paths.hpp"

#include <algorithm>
#include <memory>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace etl2md::mcp {

bool normal_path(const fs::path &path) {
#ifdef _WIN32
    const auto name = path.root_name().native();
    if (!name.empty() && (name.size() != 2 || name.back() != L':' ||
                          !path.has_root_directory())) {
        return false;
    }
#endif
    for (const auto &part : path.relative_path()) {
        const auto item = part.u8string();
        if (item == u8".." || item.find(u8':') != std::u8string::npos) {
            return false;
        }
#ifdef _WIN32
        if ((!item.empty() && item != u8"." &&
             (item.back() == u8'.' || item.back() == u8' ')) ||
            item.find_first_of(u8"*?<>|") != std::u8string::npos) {
            return false;
        }
#endif
    }
    return true;
}

bool inside(const fs::path &root, const fs::path &path) {
    const auto mismatch = std::ranges::mismatch(root, path);
    return mismatch.in1 == root.end() && mismatch.in2 != path.end();
}

fs::path resolved_path(const fs::path &path, std::error_code &error) {
#ifdef _WIN32
    // The MinGW filesystem canonicalizer can retain junction components.
    const auto opened = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (opened == INVALID_HANDLE_VALUE) {
        error = {static_cast<int>(GetLastError()), std::system_category()};
        return {};
    }
    const std::unique_ptr<void, decltype(&CloseHandle)> handle(opened, CloseHandle);
    constexpr DWORD flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    const auto capacity = GetFinalPathNameByHandleW(handle.get(), nullptr, 0, flags);
    if (capacity == 0) {
        error = {static_cast<int>(GetLastError()), std::system_category()};
        return {};
    }
    std::wstring text(capacity, L'\0');
    const auto length = GetFinalPathNameByHandleW(handle.get(), text.data(), capacity, flags);
    if (length == 0) {
        error = {static_cast<int>(GetLastError()), std::system_category()};
        return {};
    }
    if (length >= capacity || length < 7 || !text.starts_with(L"\\\\?\\") || text[5] != L':' || text[6] != L'\\') {
        error = std::make_error_code(std::errc::invalid_argument);
        return {};
    }
    text.resize(length);
    error.clear();
    return fs::path(text.substr(4));
#else
    return fs::canonical(path, error);
#endif
}

Result<fs::path> resolve_input(const fs::path &root,
                               const fs::path &requested) {
    if (!normal_path(requested)) {
        return std::unexpected("INPUT_DENIED: invalid local path");
    }
    std::error_code ec;
    auto path = resolved_path(root / requested, ec);
    if (ec || !normal_path(path) || !inside(root, path) ||
        !fs::is_regular_file(path, ec)) {
        return std::unexpected("INPUT_DENIED: capture must be a regular file "
                               "inside the input root");
    }
    return path;
}

} // namespace etl2md::mcp
