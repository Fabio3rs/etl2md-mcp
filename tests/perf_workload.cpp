#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string_view>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>

namespace {

// Distinct frame-pointer callchains and a stable 4:1 instruction contrast.
[[gnu::noinline]] std::uint64_t heavy(std::uint64_t value) {
    for (auto index = 0; index != 1'000'000; ++index) {
        value = (value << 9) ^ (value >> 7) ^ (value * 7 + 15);
    }
    return value;
}

[[gnu::noinline]] std::uint64_t light(std::uint64_t value) {
    for (auto index = 0; index != 250'000; ++index) {
        value = (value << 9) ^ (value >> 7) ^ (value * 7 + 15);
    }
    return value;
}

int grow_rss() {
    constexpr std::size_t bytes = 32U * 1024 * 1024;
    const auto page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        return 1;
    }
    void *mapping = mmap(nullptr, bytes, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) {
        return 1;
    }
    // Force a private resident page on each write.
    auto *pages = static_cast<volatile std::byte *>(mapping);
    for (std::size_t offset = 0; offset < bytes;
         offset += static_cast<std::size_t>(page_size)) {
        pages[offset] = std::byte{1};
    }
    std::cout << getpid() << '\n';
    return munmap(mapping, bytes) != 0;
}

} // namespace

int main(int argc, char **argv) {
    using namespace std::chrono_literals;
    if (argc != 2) {
        std::cerr << "usage: perf_workload NEW_OUTPUT_FILE|--grow-rss\n";
        return 2;
    }
    if (std::string_view(argv[1]) == "--grow-rss") {
        return grow_rss();
    }
    const std::filesystem::path path(argv[1]);
    if (std::filesystem::exists(path)) {
        std::cerr << "output already exists\n";
        return 2;
    }
    std::ofstream output(path, std::ios::binary | std::ios::noreplace);
    if (!output) {
        return 2;
    }
    auto digest = std::uint64_t{1};
    std::jthread cpu([&] {
        const auto end = std::chrono::steady_clock::now() + 1400ms;
        while (std::chrono::steady_clock::now() < end) {
            digest = light(heavy(digest));
        }
    });
    const std::array<char, 64 * 1024> buffer{};
    for (auto index = 0; index != 16; ++index) {
        output.write(buffer.data(), buffer.size());
        output.flush();
        std::this_thread::sleep_for(40ms);
    }
    cpu.join();
    std::cout << digest << '\n';
    return output ? 0 : 1;
}
