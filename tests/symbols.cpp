#include "etl2md/compare.hpp"
#include "etl2md/query.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <fstream>
#include <iostream>
#include <stdexcept>

namespace {

using namespace etl2md;

void check(bool condition, const char *message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

CaptureSnapshot capture_for(const std::filesystem::path &binary, bool drift) {
    std::ifstream file(binary, std::ios::binary);
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 pe{};
    file.read(reinterpret_cast<char *>(&dos), sizeof(dos));
    file.seekg(dos.e_lfanew);
    file.read(reinterpret_cast<char *>(&pe), sizeof(pe));
    check(file.good() && pe.Signature == IMAGE_NT_SIGNATURE,
          "could not open the PE test fixture");
    constexpr std::uint64_t base = 0x400000;
    constexpr std::uint64_t first = 0x1000;
    const auto sample = [](std::uint64_t sequence, std::uint64_t address) {
        return Event{.sequence = sequence,
                     .time_ns = sequence,
                     .profile_state = ProfileState::decoded,
                     .sample = {address, 9},
                     .sample_ticks = sequence};
    };
    return CaptureSnapshot(
        {.pointer_size = 8},
        {sample(4, base + first), sample(5, base + first + 1),
         sample(6, base + first - 1)},
        {},
        {{.time = {1, 1},
          .pid = 7,
          .kind = EntityKind::process,
          .transition = Transition::start},
         {.time = {2, 2},
          .pid = 7,
          .tid = 9,
          .kind = EntityKind::thread,
          .transition = Transition::start}},
        {{{4, 9, 0}, 7, 11, {base + first, base + first + 2}}}, {}, 0,
        {{.time = {3, 3},
          .base = base,
          .size = pe.OptionalHeader.SizeOfImage,
          .pid = 7,
          .timestamp = pe.FileHeader.TimeDateStamp + static_cast<DWORD>(drift),
          .transition = Transition::start,
          .path = "\\Device\\Volume\\etl2md_fixture.exe"}});
}

} // namespace

int main(int argc, char **argv) {
    try {
        check(argc == 4,
              "expected matching, foreign and candidate PDB directories");
        const std::filesystem::path matching(argv[1]), foreign(argv[2]);
        const auto binary = matching / "etl2md_fixture.exe";
        auto exact = capture_for(binary, false);
        const auto revision = std::string(exact.revision());
        const auto loaded = exact.load_local_symbols(matching);
        if (!loaded) {
            throw std::runtime_error(loaded.error());
        }
        check(exact.revision() != revision,
              "local symbols did not update revision");
        auto spec = QuerySpec{.view = View::cpu_functions};
        const auto ranked = execute_query(exact, spec);
        check(ranked && ranked->matched_samples == 3 &&
                  ranked->samples_with_symbols == 2 &&
                  ranked->items.size() == 2,
              "incorrect function counts or unresolved sample coverage");
        const auto &first = std::get<FunctionRow>(ranked->items.front());
        check(first.count == 2 && first.location.rva == 0x1000 &&
                  first.evidence == 4,
              "samples inside one function did not aggregate");
        const auto page = query_markdown(exact, spec);
        check(page && page->text.find("etl2md&#95;profile&#95;fixture") !=
                          std::string::npos,
              "function name missing from Markdown");
        spec.view = View::events;
        spec.filter.symbol = "profile_fixture";
        const auto filtered = execute_query(exact, spec);
        check(filtered && filtered->matched_items == 2 &&
                  filtered->unresolved_context_events == 1,
              "symbol name filter returned incorrect evidence");
        spec.filter = {};
        spec.filter.sequence = 4;
        const auto evidence = query_markdown(exact, spec);
        check(evidence &&
                  evidence->text.find("etl2md&#95;profile&#95;fixture") !=
                      std::string::npos &&
                  evidence->text.find("symbol&#95;fixture.cpp:") !=
                      std::string::npos,
              "symbol or source location missing from event inspection");
        spec = {.view = View::stack, .filter = {.stack = 1}};
        const auto stack = query_markdown(exact, spec);
        check(stack && stack->text.find("| 1 | 0x401002 | M1 | 0x1002 | "
                                        "etl2md&#95;profile&#95;fixture |") !=
                           std::string::npos,
              "the representative stack frame did not resolve");
        auto wrong_pdb = capture_for(binary, false);
        auto wrong_pe = capture_for(binary, true);
        check(wrong_pdb.load_local_symbols(foreign).has_value() &&
                  wrong_pdb.symbols()->attempted == 4 &&
                  wrong_pdb.symbols()->resolved.empty() &&
                  wrong_pe.load_local_symbols(matching).has_value() &&
                  wrong_pe.symbols()->resolved.empty(),
              "foreign PDB or different PE accepted");
        const std::filesystem::path candidate_root(argv[3]);
        auto candidate =
            capture_for(candidate_root / "etl2md_fixture.exe", false);
        check(candidate.load_local_symbols(candidate_root).has_value(),
              "candidate build did not load its verified PDB");
        CompareSpec comparison{.view = View::cpu_hotspots,
                               .match_symbols = true};
        const auto aligned = compare_markdown(exact, candidate, comparison);
        check(aligned && aligned->returned == 1 &&
                  aligned->text.find("etl2md&#95;profile&#95;fixture | 2 | 2 | "
                                     "0 | 0% | equal") != std::string::npos,
              "verified names in two distinct builds did not align");
        comparison.match_symbols = false;
        const auto exact_build = compare_markdown(exact, candidate, comparison);
        check(exact_build && exact_build->returned == 6 &&
                  exact_build->text.find("| new |") != std::string::npos &&
                  exact_build->text.find("| removed |") != std::string::npos,
              "build-RVA mode merged unrelated images");
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
