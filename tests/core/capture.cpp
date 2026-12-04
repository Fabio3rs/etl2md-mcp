#include "test_support.hpp"
#include "etl2md/query.hpp"

#include <algorithm>

namespace etl2md::test {

void test_capture_order() {
    using namespace etl2md;
    const auto verify = [](std::vector<Event> records, std::size_t unknown) {
        const CaptureSnapshot snapshot({}, records);
        std::ranges::sort(records, {}, [](const Event &event) {
            return std::pair{event.time_ns, event.sequence};
        });
        check(snapshot.unknown_timestamps() == unknown &&
                  std::ranges::equal(snapshot.events(), records, {}, &Event::sequence,
                                     &Event::sequence),
              "event order differs from timestamp and sequence order");
    };
    std::vector<Event> mixed{
        {.sequence = 6},
        {.sequence = 2, .time_ns = 10},
        {.sequence = 3, .time_ns = 10},
        {.sequence = 1},
        {.sequence = 5, .time_ns = 11},
        {.sequence = 4},
    };
    verify(mixed, 3);
    std::swap(mixed[1], mixed[2]); // An inverted sequence within a timestamp tie.
    verify(mixed, 3);

    std::vector<Event> untimed(300);
    for (std::size_t i = 0; i < untimed.size(); ++i) {
        untimed[i].sequence = untimed.size() - i;
    }
    verify(untimed, untimed.size());
    untimed.push_back({.sequence = 301, .time_ns = 1}); // Beyond the scratch limit.
    verify(untimed, 300);
}

void test_disk_events() {
    using namespace etl2md;
    CaptureInput input{};
    input.events = RecordStore<Event>(EventBacking::disk);
    std::vector<Event> resident;
    constexpr std::uint64_t count = 24'000;
    for (std::uint64_t id = 1; id <= count; ++id) {
        const Event item{.sequence = id,
                         .time_ns = (count - id) / 2,
                         .profile_state = ProfileState::decoded,
                         .sample = {id % 13, 7}};
        resident.push_back(item);
        input.events.push_back(item);
    }
    const CaptureSnapshot memory({}, std::move(resident));
    const CaptureSnapshot disk(std::move(input));
    check(disk.revision() == memory.revision() &&
              disk.profile_samples() == memory.profile_samples() &&
              disk.events().size() == count,
          "mapped growth or ordering changed the capture");
    QuerySpec spec{.view = View::events,
                   .filter = {.from_ns = 100, .to_ns = 200},
                   .limit = 10};
    const auto expected = query_markdown(memory, spec);
    const auto page = query_markdown(disk, spec);
    check(expected && page && expected->text == page->text &&
              expected->next_cursor == page->next_cursor,
          "mapped time window or cursor changed");
    spec.view = View::cpu_hotspots;
    const auto hotspots = query_markdown(disk, spec);
    const auto reference = query_markdown(memory, spec);
    check(hotspots && reference && hotspots->text == reference->text,
          "mapped sample positions changed hotspots");
}

} // namespace etl2md::test
