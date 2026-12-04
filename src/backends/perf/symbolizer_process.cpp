#include "symbolizer_process.hpp"

#include <cstdlib>
#include <thread>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
#endif

namespace etl2md {
namespace {

namespace fs = std::filesystem;
constexpr auto max_output = 32U * 1024U * 1024U;
constexpr auto poll_interval = std::chrono::milliseconds(10);

bool output_exceeds_budget(const fs::path &path) {
    std::error_code error;
    const auto bytes = fs::file_size(path, error);
    return !error && bytes > max_output;
}

std::string_view stop_reason(const fs::path &output,
                             std::chrono::steady_clock::time_point deadline,
                             std::stop_token stop) {
    if (stop.stop_requested()) {
        return "CANCELLED: ELF symbolization cancelled";
    }
    if (std::chrono::steady_clock::now() >= deadline) {
        return "SYMBOL_ERROR: llvm-symbolizer timed out";
    }
    if (output_exceeds_budget(output)) {
        return "SYMBOL_ERROR: llvm-symbolizer output budget exceeded";
    }
    return {};
}

#ifdef _WIN32
struct Handle {
    HANDLE value;
    ~Handle() {
        if (value && value != INVALID_HANDLE_VALUE) {
            CloseHandle(value);
        }
    }
    explicit operator bool() const {
        return value != nullptr && value != INVALID_HANDLE_VALUE;
    }
};

struct ProcessAttributes {
    LPPROC_THREAD_ATTRIBUTE_LIST value{};
    ~ProcessAttributes() {
        if (value) {
            DeleteProcThreadAttributeList(value);
        }
    }
};
#endif

} // namespace

fs::path llvm_symbolizer() {
#ifdef _WIN32
    constexpr auto binary = L"llvm-symbolizer.exe";
    constexpr wchar_t separator = L';';
    const auto *configured = _wgetenv(L"ETL2MD_LLVM_SYMBOLIZER");
    const auto *path = _wgetenv(L"PATH");
#else
    constexpr auto binary = "llvm-symbolizer";
    constexpr char separator = ':';
    const auto *configured = std::getenv("ETL2MD_LLVM_SYMBOLIZER");
    const auto *path = std::getenv("PATH");
#endif
    const auto usable = [](const fs::path &file) -> fs::path {
        std::error_code error;
        if (!file.is_absolute()) {
            return {};
        }
#ifdef _WIN32
        if (file.root_name().native().size() != 2 ||
            GetDriveTypeW(file.root_path().c_str()) != DRIVE_FIXED) {
            return {};
        }
#endif
        const auto result = fs::canonical(file, error);
        return !error && fs::is_regular_file(result, error) ? result
                                                            : fs::path{};
    };
    if (configured && *configured) {
        return usable(configured);
    }
    if (path) {
        std::basic_string_view paths(path);
        while (!paths.empty()) {
            const auto end = paths.find(separator);
            if (const auto candidate =
                    usable(fs::path(paths.substr(0, end)) / binary);
                !candidate.empty()) {
                return candidate;
            }
            if (end == paths.npos) {
                break;
            }
            paths.remove_prefix(end + 1);
        }
    }
    return {};
}

Result<void> run_symbolizer(const fs::path &tool, const fs::path &object,
                            std::chrono::steady_clock::time_point deadline,
                            std::stop_token stop) {
    const auto root = object.parent_path();
    const auto input = root / "addresses.txt";
    const auto output = root / "symbols.jsonl";
    constexpr auto process_error =
        "SYMBOL_ERROR: cannot launch llvm-symbolizer";
    if (const auto reason = stop_reason({}, deadline, stop); !reason.empty()) {
        return std::unexpected(std::string(reason));
    }
#ifdef _WIN32
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE};
    const Handle in{CreateFileW(input.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                &attributes, OPEN_EXISTING,
                                FILE_ATTRIBUTE_NORMAL, nullptr)};
    const Handle out{CreateFileW(output.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                 &attributes, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, nullptr)};
    const Handle err{CreateFileW(
        L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &attributes,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    if (!in || !out || !err) {
        return std::unexpected(process_error);
    }
    SIZE_T attribute_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_size);
    std::vector<std::byte> storage(attribute_size);
    auto *list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(list, 1, 0, &attribute_size)) {
        return std::unexpected(process_error);
    }
    const ProcessAttributes list_owner{list};
    HANDLE inherited[]{in.value, out.value, err.value};
    if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   static_cast<void *>(inherited), sizeof(inherited), nullptr,
                                   nullptr)) {
        return std::unexpected(process_error);
    }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = in.value;
    startup.StartupInfo.hStdOutput = out.value;
    startup.StartupInfo.hStdError = err.value;
    startup.lpAttributeList = list;
    const auto &root_arg = root.native();
    auto command = L"\"" + tool.native() +
                   L"\" --inlines --demangle --no-debuginfod"
                   L" --output-style=JSON \"--obj=" +
                   object.native() + L"\" \"--debug-file-directory=" +
                   root_arg + L"\" \"--fallback-debug-path=" + root_arg + L"\"";
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(tool.c_str(), command.data(), nullptr, nullptr, TRUE,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW,
                        nullptr, root.c_str(), &startup.StartupInfo,
                        &process)) {
        return std::unexpected(process_error);
    }
    const Handle child{process.hProcess}, thread{process.hThread};
    DWORD waited;
    do {
        waited = WaitForSingleObject(child.value,
                                     static_cast<DWORD>(poll_interval.count()));
        if (const auto reason = stop_reason(output, deadline, stop);
            !reason.empty() || waited == WAIT_FAILED) {
            TerminateProcess(child.value, 1);
            WaitForSingleObject(child.value, 1000);
            return std::unexpected(reason.empty() ? process_error
                                                  : std::string(reason));
        }
    } while (waited == WAIT_TIMEOUT);
    DWORD status{};
    if (!GetExitCodeProcess(child.value, &status) || status != 0) {
        return std::unexpected("SYMBOL_ERROR: llvm-symbolizer failed");
    }
#else
    auto command =
        std::vector<std::string>{tool.string(),
                                 "--inlines",
                                 "--demangle",
                                 "--no-debuginfod",
                                 "--output-style=JSON",
                                 "--obj=" + object.string(),
                                 "--debug-file-directory=" + root.string(),
                                 "--fallback-debug-path=" + root.string()};
    std::vector<char *> argv;
    for (auto &arg : command) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        return std::unexpected(process_error);
    }
    pid_t child = -1;
    const bool launched =
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, input.c_str(),
                                         O_RDONLY, 0) == 0 &&
        posix_spawn_file_actions_addopen(
            &actions, STDOUT_FILENO, output.c_str(),
            O_WRONLY | O_CREAT | O_TRUNC, 0600) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null",
                                         O_WRONLY, 0) == 0 &&
        posix_spawn(&child, tool.c_str(), &actions, nullptr, argv.data(),
                    environ) == 0;
    posix_spawn_file_actions_destroy(&actions);
    if (!launched) {
        return std::unexpected(process_error);
    }
    int status{};
    for (;;) {
        const auto waited = waitpid(child, &status, WNOHANG);
        if (waited == child) {
            break;
        }
        if (waited < 0 && errno != EINTR) {
            return std::unexpected(
                "SYMBOL_ERROR: cannot wait for llvm-symbolizer");
        }
        if (const auto reason = stop_reason(output, deadline, stop);
            !reason.empty()) {
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
            }
            return std::unexpected(std::string(reason));
        }
        std::this_thread::sleep_for(poll_interval);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return std::unexpected("SYMBOL_ERROR: llvm-symbolizer failed");
    }
#endif
    if (const auto reason = stop_reason(output, deadline, stop);
        !reason.empty()) {
        return std::unexpected(std::string(reason));
    }
    return {};
}

} // namespace etl2md
