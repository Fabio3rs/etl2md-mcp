#include "etl2md/index.hpp"
#include "etl2md/query.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <iostream>

int main(int argc, char **argv) {
    using namespace etl2md;
    using clock = std::chrono::steady_clock;
    using microseconds = std::chrono::duration<double, std::micro>;
    if (argc != 3) {
        std::cerr << "usage: etl2md_event_pages_bench CAPTURE EVENT_ID\n";
        return 2;
    }
    std::uint16_t event_id = 0;
    const std::string_view value(argv[2]);
    const auto parsed =
        std::from_chars(value.data(), value.data() + value.size(), event_id);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) {
        std::cerr << "expected a decimal event ID\n";
        return 2;
    }
    auto loaded = open_capture_file(argv[1], EventBacking::disk);
    if (!loaded) {
        std::cerr << loaded.error() << '\n';
        return 1;
    }
    const auto &capture = *loaded;
    QuerySpec spec{.filter = {.event_id = event_id}};
    EventPageCache cache;
    const auto page = [&](EventPageCache *index) -> Result<MarkdownPage> {
        auto result = execute_query(capture, spec, {}, index);
        if (!result) {
            return std::unexpected(std::move(result.error()));
        }
        return render_markdown(capture, spec, *result);
    };
    const auto start = clock::now();
    const auto first = page(&cache);
    const auto cold = microseconds(clock::now() - start).count();
    if (!first || first->next_cursor.empty()) {
        std::cerr << (first ? "need multiple result pages" : first.error())
                  << '\n';
        return 1;
    }
    std::vector<double> scanned, cached;
    auto cursor = first->next_cursor;
    const auto timed = [&](EventPageCache *index,
                           std::vector<double> &samples) {
        const auto begin = clock::now();
        auto result = page(index);
        samples.push_back(microseconds(clock::now() - begin).count());
        return result;
    };
    for (int repetition = 0; repetition < 31; ++repetition) {
        spec.cursor = cursor;
        const auto a = repetition % 2 == 0 ? timed(nullptr, scanned)
                                           : timed(&cache, cached);
        const auto b = repetition % 2 == 0 ? timed(&cache, cached)
                                           : timed(nullptr, scanned);
        if (!a || !b || a->text != b->text ||
            a->next_cursor != b->next_cursor) {
            std::cerr << "cached page differs from the scan\n";
            return 1;
        }
        cursor = a->next_cursor.empty() ? first->next_cursor : a->next_cursor;
    }
    std::ranges::sort(scanned);
    std::ranges::sort(cached);
    std::cout << "events,first_cached_us,scan_p50_us,scan_p95_us,"
                 "cached_p50_us,cached_p95_us\n"
              << capture.events().size() << ',' << cold << ',' << scanned[15]
              << ',' << scanned[29] << ',' << cached[15] << ',' << cached[29]
              << '\n';
}
