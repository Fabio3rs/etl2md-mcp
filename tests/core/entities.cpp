#include "test_support.hpp"
#include "etl2md/query.hpp"

namespace etl2md::test {

void test_lifetimes() {
    using namespace etl2md;
    using enum EntityKind;
    using enum Transition;
    std::array<std::byte, 24> process_prefix{};
    process_prefix[7] = std::byte{0xff};
    process_prefix[8] = std::byte{7};
    const auto decoded =
        decode_lifetime_prefix(process, 4, 3, 8, process_prefix);
    check(decoded && decoded->pid == 7 &&
              decoded->process_key == 0xff00000000000000ULL &&
              decoded->transition == rundown_start,
          "process prefix did not decode the payload identity");
    check(!decode_lifetime_prefix(process, 4, 3, 8,
                                  std::span(process_prefix).first(7)) &&
              !decode_lifetime_prefix(process, 8, 3, 8, process_prefix) &&
              !decode_lifetime_prefix(process, 4, 36, 8, process_prefix),
          "invalid lifecycle record was accepted");

    std::vector<LifetimeRecord> records{
        {.time = {100, 1},
         .process_key = 90,
         .pid = 7,
         .kind = process,
         .transition = start,
         .image = "First | workload"},
        {.time = {100, 2},
         .pid = 7,
         .tid = 42,
         .kind = thread,
         .transition = start},
        {.time = {200, 5},
         .process_key = 90,
         .pid = 7,
         .kind = process,
         .transition = end},
        {.time = {300, 7},
         .process_key = 91,
         .pid = 7,
         .kind = process,
         .transition = rundown_start},
        {.time = {300, 8},
         .pid = 7,
         .tid = 42,
         .kind = thread,
         .transition = start},
        {.time = {350, 10},
         .process_key = 90,
         .pid = 7,
         .kind = process,
         .transition = end},
        {.time = {380, 12},
         .process_key = 91,
         .pid = 7,
         .kind = process,
         .transition = rundown_end},
        {.time = {390, 13}, .pid = 77, .kind = process, .transition = end},
    };
    std::vector<Event> events{
        {.sequence = 1, .time_ns = 100, .header_pid = 77, .lifecycle = true},
        {.sequence = 2,
         .time_ns = 100,
         .header_pid = 77,
         .header_tid = 18,
         .lifecycle = true},
        {.sequence = 3,
         .time_ns = 100,
         .profile_state = ProfileState::decoded,
         .sample = {22, 42}},
        {.sequence = 4, .time_ns = 200, .header_pid = 7, .header_tid = 42},
        {.sequence = 5, .time_ns = 200, .header_pid = 77, .lifecycle = true},
        {.sequence = 6,
         .time_ns = 200,
         .profile_state = ProfileState::decoded,
         .sample = {22, 42}},
        {.sequence = 7, .time_ns = 300, .lifecycle = true},
        {.sequence = 8, .time_ns = 300, .lifecycle = true},
        {.sequence = 9,
         .time_ns = 300,
         .profile_state = ProfileState::decoded,
         .sample = {22, 42}},
        {.sequence = 10, .time_ns = 350, .lifecycle = true},
        {.sequence = 11, .time_ns = 360, .header_pid = 7, .header_tid = 42},
        {.sequence = 12, .time_ns = 380, .lifecycle = true},
        {.sequence = 13, .time_ns = 390, .lifecycle = true},
        {.sequence = 14, .time_ns = 395, .header_pid = 77},
    };
    const CaptureSnapshot capture({}, std::move(events), {},
                                  std::move(records));
    const auto retained = capture.events();
    const auto &identities = capture.identities();
    check(capture.context(retained[1]).thread == 1 &&
              capture.context(retained[1]).process == 1,
          "thread start borrowed the creator's header context");
    check(capture.context(retained[3]).thread == 1 &&
              capture.context(retained[4]).process == 1,
          "timestamp ties did not preserve the exact event order");
    check(capture.context(retained[5]).thread == 0 &&
              capture.context(retained[5]).process == 0,
          "sample between instances matched a stale TID");
    check(capture.context(retained[8]).thread == 2 &&
              capture.context(retained[8]).process == 2,
          "reused PID and TID did not get new identities");
    check(capture.context(retained[10]).process == 2 &&
              capture.context(retained[10]).thread == 2 &&
              capture.context(retained[9]).process == 1 &&
              identities.lifetimes(process).size() == 3,
          "late exit with an old process key did not preserve both lifetimes");
    check(capture.context(retained[13]).process == 0,
          "end-only evidence was joined to later events");
    const auto &first_thread = *identities.by_id(thread, 1);
    check(first_thread.owner_ended && first_thread.end == EventTime{200, 5},
          "process termination failed to bound the earlier thread");

    LifetimeIndex::LookupCache lifetime_cache;
    const auto check_context = [&](const Event &event) {
        const auto expected = capture.context(event);
        const auto cached = capture.context(event, &lifetime_cache);
        check(cached.process == expected.process && cached.thread == expected.thread,
              "cached context changed process or thread attribution");
    };
    for (const auto &event : retained) {
        check_context(event);
    }
    // Revisit the earlier lifetime after the same PID and TID were reused.
    check_context(retained[2]);
    check_context({.sequence = 16, .time_ns = unknown_time, .header_pid = 7, .header_tid = 42});

    auto query = QuerySpec{};
    query.view = View::cpu_hotspots;
    query.filter.process = 2;
    query.filter.thread = 2;
    const auto hotspot = execute_query(capture, query);
    check(hotspot && hotspot->matched_samples == 1 &&
              hotspot->unresolved_context_events == 1 &&
              std::get<HotspotRow>(hotspot->items.front()).evidence == 9,
          "process and thread filters did not scope CPU samples");
    query.view = View::threads;
    const auto thread_page = query_markdown(capture, query);
    check(thread_page && thread_page->text.find("| T2 | 42 | 7 | P2 |") !=
                             std::string::npos,
          "thread drill-down missed the owning process");
    query.view = View::processes;
    query.filter = {};
    query.filter.process = 1;
    const auto process_page = query_markdown(capture, query);
    check(process_page && process_page->text.find("First &#124; workload") !=
                              std::string::npos,
          "process image did not render safely");
}

void test_modules() {
    using namespace etl2md;
    std::array<std::byte, 58> payload{};
    payload[1] = std::byte{0x10};
    payload[9] = std::byte{1};
    payload[16] = std::byte{7};
    payload[20] = std::byte{2};
    payload[24] = std::byte{3};
    std::span<const std::byte> bytes(payload);
    const auto decoded = decode_image_prefix(bytes, 3, 10, 8);
    check(decoded && decoded->base == 0x1000 && decoded->size == 0x100 &&
              decoded->pid == 7 && decoded->checksum == 2 &&
              decoded->timestamp == 3 &&
              decoded->transition == Transition::start && bytes.size() == 2,
          "invalid ImageLoad v3 prefix");
    check(!decode_image_prefix(bytes, 3, 10, 8),
          "truncated ImageLoad prefix was decoded");
    const std::vector<LifetimeRecord> records{
        {.time = {1, 1},
         .pid = 7,
         .kind = EntityKind::process,
         .transition = Transition::start},
        {.time = {2, 2},
         .pid = 7,
         .tid = 9,
         .kind = EntityKind::thread,
         .transition = Transition::start},
        {.time = {80, 80},
         .pid = 7,
         .kind = EntityKind::process,
         .transition = Transition::end},
        {.time = {90, 90},
         .pid = 7,
         .kind = EntityKind::process,
         .transition = Transition::start},
        {.time = {91, 91},
         .pid = 7,
         .tid = 9,
         .kind = EntityKind::thread,
         .transition = Transition::start},
    };
    const auto image = [](std::uint64_t time, std::uint64_t sequence,
                          Transition transition, std::string path,
                          std::uint64_t base = 0x1000, std::uint32_t pid = 7,
                          std::uint32_t checksum = 1) {
        return ImageRecord{.time = {time, sequence},
                           .base = base,
                           .size = 0x100,
                           .pid = pid,
                           .checksum = checksum,
                           .transition = transition,
                           .path = std::move(path)};
    };
    constexpr std::uint64_t kernel = 0xfffff80000000000ULL;
    const CaptureSnapshot capture(
        {.pointer_size = 8},
        {{.sequence = 15,
          .time_ns = 15,
          .profile_state = ProfileState::decoded,
          .sample = {0x1010, 9}},
         {.sequence = 45,
          .time_ns = 45,
          .profile_state = ProfileState::decoded,
          .sample = {0x1010, 9}},
         {.sequence = 95,
          .time_ns = 95,
          .profile_state = ProfileState::decoded,
          .sample = {0x1010, 9}}},
        {}, records, {}, {}, 0,
        {image(10, 10, Transition::rundown_start, "first.dll"),
         image(20, 20, Transition::end, "first.dll"),
         image(20, 21, Transition::start, "second|module.dll", 0x1000, 7, 2),
         image(25, 25, Transition::end, "first.dll"),
         image(30, 30, Transition::start, "overlap.dll", 0x1080),
         image(40, 40, Transition::start, "kernel.exe", kernel, 0),
         image(100, 100, Transition::rundown_end, "isolated.dll")});
    const auto &index = capture.modules();
    check(
        index.at(1, {15, 15}, 0x1010) == 1 &&
            index.at(1, {20, 20}, 0x1010) == 0 &&
            index.at(1, {20, 21}, 0x1010) == 2 &&
            index.at(1, {35, 35}, 0x1080) == 0 &&
            index.at(1, {45, 45}, 0x1010) == 2 &&
            index.at(1, {80, 80}, 0x1010) == 0 &&
            index.at(2, {95, 95}, 0x1010) == 0 &&
            index.at(2, {100, 100}, 0x1010) == 5 &&
            index.at(2, {101, 101}, 0x1010) == 0 &&
            capture.module_for(capture.events()[1], kernel) == 4,
        "module lookup crossed an instance, ambiguous range or event boundary");
    QuerySpec spec;
    spec.filter.module = 2;
    const auto selected = execute_query(capture, spec);
    check(selected && selected->matched_items == 1 &&
              std::get<Event>(selected->items.front()).sequence == 45 &&
              selected->unresolved_context_events == 1,
          "module filter did not use the sample's process and time");
    spec.view = View::modules;
    const auto info = query_markdown(capture, spec);
    check(info &&
              info->text.find("second&#124;module.dll") != std::string::npos &&
              info->text.find("| E21, E80 |") != std::string::npos,
          "module inspection lost image path or evidence");
}

} // namespace etl2md::test
