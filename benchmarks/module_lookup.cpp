#include "etl2md/capture.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>

namespace {

struct Lookup {
    std::uint32_t process{};
    etl2md::EventTime time;
    std::uint64_t address{};
};

} // namespace

int main(int argc, char **argv) {
    using namespace etl2md;
    if (argc != 2) {
        std::cerr << "usage: etl2md_module_lookup_bench FILE.etl\n";
        return 2;
    }
    const auto capture = open_etl(argv[1]);
    if (!capture) {
        std::cerr << capture.error() << '\n';
        return 1;
    }
    const auto &index = capture->modules();
    const auto modules = index.modules();
    if (modules.empty() || capture->profile_event_indices().empty()) {
        std::cerr << "capture needs image records and CPU samples\n";
        return 1;
    }
    const auto process_count =
        capture->identities().lifetimes(EntityKind::process).size();
    std::vector<std::vector<std::uint32_t>> by_process(process_count + 1);
    for (std::size_t pos = 0; pos < modules.size(); ++pos) {
        by_process[modules[pos].process].push_back(
            static_cast<std::uint32_t>(pos + 1));
    }
    std::vector<Lookup> lookups;
    for (const auto pos : capture->profile_event_indices()) {
        const auto &event = capture->events()[pos];
        if (event.time_ns == unknown_time) {
            continue;
        }
        const auto ip = event.sample.instruction_pointer;
        constexpr std::uint64_t kernel_start = 0xffff800000000000ULL;
        const bool kernel =
            capture->metadata().pointer_size == 8 && ip >= kernel_start;
        const auto process = kernel ? 0 : capture->context(event).process;
        if (kernel || process != 0) {
            lookups.push_back({process, {event.time_ns, event.sequence}, ip});
        }
    }
    if (lookups.empty()) {
        std::cerr << "capture has no lookup with a known address space\n";
        return 1;
    }
    const auto indexed = [&](const Lookup &lookup) {
        return index.at(lookup.process, lookup.time, lookup.address);
    };
    const auto scan = [&](const Lookup &lookup) -> std::uint32_t {
        std::uint32_t found = 0;
        for (const auto id : by_process[lookup.process]) {
            const auto &module = modules[id - 1];
            const auto &image = module.image;
            if (lookup.address >= image.base &&
                lookup.address - image.base < image.size &&
                image.time <= lookup.time &&
                (!module.end || lookup.time < *module.end ||
                 lookup.time == image.time)) {
                if (found != 0) {
                    return 0;
                }
                found = id;
            }
        }
        return found;
    };
    std::vector<std::uint32_t> expected;
    for (const auto &lookup : lookups) {
        const auto reference = scan(lookup);
        if (reference != indexed(lookup)) {
            std::cerr << "module lookup mismatch\n";
            return 1;
        }
        expected.push_back(reference);
    }
    std::vector<std::uint32_t> results(lookups.size());
    std::vector<double> scan_ns, index_ns;
    const auto time = [&](const auto &lookup, auto &times) {
        const auto start = std::chrono::steady_clock::now();
        std::ranges::transform(lookups, results.begin(), lookup);
        const auto elapsed = std::chrono::steady_clock::now() - start;
        times.push_back(
            std::chrono::duration<double, std::nano>(elapsed).count() /
            static_cast<double>(results.size()));
        return results == expected;
    };
    for (int pass = 0; pass < 31; ++pass) {
        const bool same = (pass % 2 == 0)
                              ? time(scan, scan_ns) && time(indexed, index_ns)
                              : time(indexed, index_ns) && time(scan, scan_ns);
        if (!same) {
            return 1;
        }
    }
    std::ranges::sort(scan_ns);
    std::ranges::sort(index_ns);
    std::cout << "modules,lookups,resolved,scan_p50_ns,index_p50_ns\n"
              << modules.size() << ',' << lookups.size() << ','
              << lookups.size() - std::ranges::count(expected, 0) << ','
              << scan_ns[scan_ns.size() / 2] << ','
              << index_ns[index_ns.size() / 2] << '\n';
}
