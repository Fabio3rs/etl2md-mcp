#include "elf.hpp"
#include "symbolizer_process.hpp"

#include "../../core/digest.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <fstream>
#include <map>
#include <random>
#include <set>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace etl2md {
namespace {

namespace fs = std::filesystem;
using Json = nlohmann::json;
constexpr std::size_t max_addresses = 65'536;
constexpr std::size_t max_modules = 128;
constexpr std::size_t max_symbol_bytes = 24U * 1024U * 1024U;
constexpr std::uintmax_t max_object_bytes = 128U * 1024U * 1024U;
constexpr std::size_t max_json_line = 128U * 1024U;
constexpr std::size_t max_inline_depth = 32;

class Stage {
  public:
    Stage() {
        std::random_device random;
        const auto temp = fs::temp_directory_path();
        for (int attempt = 0; attempt < 8; ++attempt) {
            directory = temp / ("etl2md-symbols-" + std::to_string(random()) +
                                "-" + std::to_string(random()));
            binary = directory / "image.elf";
            debug = directory / "debug.elf";
            input = directory / "addresses.txt";
            output = directory / "symbols.jsonl";
            if (fs::create_directory(directory)) {
#ifndef _WIN32
                std::error_code error;
                fs::permissions(directory, fs::perms::owner_all, error);
                if (error) {
                    std::error_code ignored;
                    fs::remove(directory, ignored);
                    throw std::runtime_error("SYMBOL_IO: cannot secure symbol staging directory");
                }
#endif
                return;
            }
        }
        throw std::runtime_error(
            "SYMBOL_IO: could not reserve symbol staging directory");
    }

    ~Stage() {
        std::error_code ignored;
        for (const auto *file : {&binary, &debug, &input, &output}) {
            fs::remove(*file, ignored);
        }
        fs::remove(directory, ignored);
    }

    Stage(const Stage &) = delete;
    Stage &operator=(const Stage &) = delete;
    fs::path binary, debug, input, output;

  private:
    fs::path directory;
};

fs::path recorded_relative(std::string_view path) {
    fs::path result;
    if (!path.starts_with('/') ||
        path.find_first_of("\\:") != std::string_view::npos ||
        path.find('\0') != std::string_view::npos) {
        return {};
    }
    path.remove_prefix(1);
    while (!path.empty()) {
        const auto slash = path.find('/');
        const auto part = path.substr(0, slash);
        if (part.empty() || part == "." || part == ".." || part.back() == '.' ||
            part.back() == ' ' || part.find_first_of("*?\"<>|") != part.npos) {
            return {};
        }
        result /= fs::path(std::u8string_view(
            reinterpret_cast<const char8_t *>(part.data()), part.size()));
        if (slash == path.npos) {
            break;
        }
        path.remove_prefix(slash + 1);
        if (path.empty()) {
            return {};
        }
    }
    return result;
}

std::optional<ElfImage> stage_verified(const fs::path &root,
                                       const fs::path &candidate,
                                       const fs::path &target,
                                       std::string_view build_id) {
    if (candidate.empty()) {
        return std::nullopt;
    }
    std::error_code error;
    const auto file = fs::canonical(candidate, error);
    if (error || std::ranges::mismatch(root, file).in1 != root.end() ||
        !fs::is_regular_file(file, error) || error ||
        fs::file_size(file, error) > max_object_bytes || error) {
        return std::nullopt;
    }
    // Verify the staged bytes that the child will actually open.
    if (!fs::copy_file(file, target, fs::copy_options::overwrite_existing,
                       error) ||
        error || fs::file_size(target, error) > max_object_bytes || error) {
        return std::nullopt;
    }
    auto image = read_elf(target);
    return image && image->build_id == build_id ? std::move(image)
                                                : std::nullopt;
}

std::optional<std::uint64_t> hex_address(std::string_view text) {
    if (!text.starts_with("0x")) {
        return std::nullopt;
    }
    text.remove_prefix(2);
    std::uint64_t result{};
    const auto *first = text.data();
    const auto *end = first + text.size();
    const auto parsed = std::from_chars(first, end, result, 16);
    return parsed.ec == std::errc{} && parsed.ptr == end ? std::optional(result)
                                                         : std::nullopt;
}

std::string json_string(const Json &object, const char *field) {
    const auto found = object.find(field);
    if (found != object.end() && found->is_string()) {
        const auto &value = found->get_ref<const std::string &>();
        if (value.size() <= 4096 && value != "??") {
            return value;
        }
    }
    return {};
}

std::uint32_t json_line(const Json &object) {
    const auto found = object.find("Line");
    if (found != object.end() && found->is_number_unsigned()) {
        const auto value = found->get<std::uint64_t>();
        if (value <= UINT32_MAX) {
            return static_cast<std::uint32_t>(value);
        }
    }
    return 0;
}

std::optional<ResolvedSymbol>
resolved_entry(const Json &response, std::uint64_t address, SymbolAddress key) {
    const auto found = response.find("Symbol");
    if (found == response.end() || !found->is_array() || found->empty() ||
        found->size() > max_inline_depth ||
        hex_address(json_string(response, "Address")) != address) {
        return std::nullopt;
    }
    const auto &outer = found->back();
    const auto &inner = found->front();
    auto name = json_string(outer, "FunctionName");
    if (name.empty()) {
        return std::nullopt;
    }
    const auto start = hex_address(json_string(outer, "StartAddress"));
    // A function without a verified start remains scoped to the sampled IP.
    const auto offset =
        start && *start <= address && address - *start <= key.rva
            ? static_cast<std::uint32_t>(address - *start)
            : 0;
    ResolvedSymbol result{.lookup = key,
                          .function_rva = key.rva - offset,
                          .name = std::move(name),
                          .file = json_string(inner, "FileName"),
                          .line = json_line(inner), .outer_file = {}};
    if (found->size() > 1) {
        result.outer_file = json_string(outer, "FileName");
        result.outer_line = json_line(outer);
    }
    for (auto it = found->begin(); it != found->end() - 1; ++it) {
        auto name = json_string(*it, "FunctionName");
        if (!name.empty()) {
            result.inlines.push_back({std::move(name),
                                      json_string(*it, "FileName"),
                                      json_line(*it)});
        }
    }
    return result;
}

std::size_t symbol_cost(const ResolvedSymbol &value) {
    auto cost = 2 * sizeof(value) + value.name.size() + value.file.size() + value.outer_file.size();
    for (const auto &frame : value.inlines) {
        cost += 2 * sizeof(frame) + frame.name.size() + frame.file.size();
    }
    return cost;
}

bool local_path(const fs::path &path) {
#ifdef _WIN32
    return path.root_name().native().size() == 2 &&
           GetDriveTypeW(path.root_path().c_str()) == DRIVE_FIXED;
#else
    return path.is_absolute();
#endif
}

} // namespace

Result<void> CaptureSnapshot::load_elf_symbols(const fs::path &directory,
                                               std::stop_token stop) {
    try {
        if (symbols_) {
            return std::unexpected(
                "SYMBOL_INPUT: capture already has a symbol index");
        }
        const auto tool = llvm_symbolizer();
        std::error_code error;
        const auto absolute = fs::absolute(directory, error);
        if (error || !local_path(absolute)) {
            return std::unexpected(
                "SYMBOL_INPUT: expected a local symbol directory");
        }
        const auto root = fs::canonical(absolute, error);
        if (error || !local_path(root) || !fs::is_directory(root, error)) {
            return std::unexpected(
                "SYMBOL_INPUT: symbol directory is unavailable");
        }
        SymbolIndex result;
        std::map<std::uint32_t, std::set<std::uint32_t>> requests;
        std::size_t queued = 0;
        const auto add = [&](SymbolAddress key) {
            if (key.module != 0 && !result.limited) {
                queued += requests[key.module].insert(key.rva).second;
                result.limited =
                    queued == max_addresses || requests.size() == max_modules;
            }
        };
        constexpr std::string_view cancelled =
            "CANCELLED: ELF symbol indexing cancelled";
        for (const auto index : profile_event_indices()) {
            if (stop.stop_requested()) {
                return std::unexpected(std::string(cancelled));
            }
            const auto &event = events()[index];
            add(symbol_address(event, event.sample.instruction_pointer));
            if (result.limited) {
                break;
            }
        }
        for (std::uint32_t id = 1; id <= stacks_.paths() && !result.limited;
             ++id) {
            if (stop.stop_requested()) {
                return std::unexpected(std::string(cancelled));
            }
            const auto &stack = *stacks_.path(id);
            for (const auto address : stack.frames) {
                add(symbol_address(stack, address));
            }
        }
        for (const auto &path : switch_out_paths_) {
            if (stop.stop_requested()) {
                return std::unexpected(std::string(cancelled));
            }
            if (result.limited) {
                break;
            }
            if (path.first_sample_ns == unknown_time) {
                continue;
            }
            for (const auto address : path.frames) {
                add(symbol_address(path, address));
            }
        }
        const auto stage = !tool.empty() && !requests.empty()
                               ? std::make_unique<Stage>()
                               : nullptr;
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(35);
        std::size_t memory = 0;
        for (const auto &[module, offsets] : requests) {
            if (stop.stop_requested()) {
                return std::unexpected(std::string(cancelled));
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                result.limited = true;
                break;
            }
            auto &status =
                result.modules.emplace_back(module, "No recorded ELF build ID");
            const auto &mapping = modules_.by_id(module)->image;
            if (mapping.build_id.size() < 4) {
                continue;
            }
            if (!stage) {
                status.reason = "llvm-symbolizer unavailable";
                continue;
            }
            const auto relative = recorded_relative(mapping.path);
            const auto cache = root / ".build-id" /
                               mapping.build_id.substr(0, 2) /
                               mapping.build_id.substr(2);
            status.reason =
                "No local executable ELF with the recorded build ID";
            std::optional<ElfImage> image;
            const std::array candidates{
                cache, relative.empty() ? fs::path() : root / relative,
                relative.empty() ? fs::path() : root / relative.filename()};
            for (const auto &candidate : candidates) {
                image =
                    stage_verified(root, candidate, stage->binary, mapping.build_id);
                if (image && !image->code.empty()) {
                    break;
                }
            }
            if (!image || image->code.empty()) {
                continue;
            }
            auto debug_path = cache;
            debug_path += ".debug";
            const auto separate =
                stage_verified(root, debug_path, stage->debug, mapping.build_id);
            const bool use_debug = separate &&
                                   separate->machine == image->machine &&
                                   separate->width == image->width &&
                                   separate->big_endian == image->big_endian;
            std::map<std::uint64_t, SymbolAddress> addresses;
            for (const auto rva : offsets) {
                if (rva <= UINT64_MAX - mapping.file_offset) {
                    if (const auto address =
                            image->address_at(mapping.file_offset + rva)) {
                        addresses.emplace(*address, SymbolAddress{module, rva});
                    }
                }
            }
            status.reason =
                "No sampled file offsets in an executable ELF segment";
            if (addresses.empty()) {
                continue;
            }
            {
                std::ofstream job(stage->input);
                for (const auto &[address, key] : addresses) {
                    job << "0x" << std::hex << address << '\n';
                }
                job.close();
                if (!job) {
                    return std::unexpected(
                        "SYMBOL_IO: cannot write symbolizer batch");
                }
            }
            const auto run = run_symbolizer(tool, use_debug ? stage->debug : stage->binary,
                                            deadline, stop);
            if (!run) {
                if (stop.stop_requested()) {
                    return std::unexpected(std::string(cancelled));
                }
                status.reason = run.error();
                continue;
            }
            result.attempted += addresses.size();
            status.reason = "No function for this address in the verified ELF";
            std::ifstream output(stage->output);
            std::string line;
            for (const auto &[address, key] : addresses) {
                if (stop.stop_requested()) {
                    return std::unexpected(std::string(cancelled));
                }
                if (!std::getline(output, line) ||
                    line.size() > max_json_line) {
                    status.reason = "Incomplete llvm-symbolizer response";
                    break;
                }
                const auto response = Json::parse(line, nullptr, false);
                if (!response.is_object()) {
                    status.reason = "Malformed llvm-symbolizer response";
                    break;
                }
                if (auto value = resolved_entry(response, address, key)) {
                    const auto cost = symbol_cost(*value);
                    if (cost > max_symbol_bytes - memory) {
                        result.limited = true;
                        break;
                    }
                    memory += cost;
                    result.resolved.push_back(std::move(*value));
                }
            }
            if (memory == max_symbol_bytes) {
                break;
            }
        }
        std::ranges::sort(result.resolved, {}, &ResolvedSymbol::lookup);
        Digest revision;
        revision.add(revision_);
        revision.add("verified-elf-symbols");
        revision.add(result.limited);
        revision.add(result.attempted);
        for (const auto &module : result.modules) {
            revision.add(module.module);
            revision.add(module.reason);
        }
        for (const auto &entry : result.resolved) {
            revision.add(entry.lookup.module);
            revision.add(entry.lookup.rva);
            revision.add(entry.function_rva);
            revision.add(entry.name);
            revision.add(entry.file);
            revision.add(entry.line);
            if (!entry.outer_file.empty() && entry.outer_line != 0) {
                revision.add("outer-source");
                revision.add(entry.outer_file);
                revision.add(entry.outer_line);
            }
            for (const auto &source : entry.inlines) {
                revision.add(source.name);
                revision.add(source.file);
                revision.add(source.line);
            }
        }
        revision_ = revision.hex();
        symbols_ = std::move(result);
        return {};
    } catch (const std::exception &exception) {
        return std::unexpected(exception.what());
    }
}

} // namespace etl2md
