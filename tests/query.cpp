#include "etl2md/query.hpp"
#include "etl2md/compare.hpp"

#include "../src/format/page_budget.hpp"
#include "../src/query/ready_statistics.hpp"

#include <algorithm>
#include <iostream>
#include <limits>
#include <stdexcept>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <evntcons.h>
#include <evntrace.h>

#include "../src/backends/etw/tdh_decode.hpp"
#endif

namespace {

void check(bool condition, const char *message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void test_token_budget() {
    using namespace etl2md;
    static_assert(estimate_token_units("") == 0);
    static_assert(estimate_token_units("a") > 0);
    static_assert(estimate_token_units("12345678901234567890") >
                  estimate_token_units("plain ordinary words"));
    static_assert(estimate_token_units("\xE6\xBC\xA2\xF0\x9F\x93\x88") >
                  estimate_token_units("letters"));
    static_assert(estimate_token_units("QqWrTyAZxPUomLqytKvGDWRtPdroJKda") >
                  estimate_token_units("words separated by some spaces"));

    PageBudget bytes(10, 100, "start");
    check(!bytes.try_add("row", "footer"), "footer exceeded byte budget");
    check(bytes.try_add("row", "..") && bytes.try_add(".."),
          "exact byte budget was rejected");
    PageBudget tokens(100, 4, "hi\n");
    check(!tokens.try_add("123\n", "123456789"),
          "footer exceeded token budget");
    check(tokens.try_add("123\n", "a") && tokens.try_add("a"),
          "token budget lost progress after a rejected row");
}

void test_query() {
    using namespace etl2md;
    const auto provider =
        parse_provider("{0A2EC020-5AB3-4317-9591-FA03DCE63844}");
    check(provider && provider_text(*provider) ==
                          "0a2ec020-5ab3-4317-9591-fa03dce63844",
          "provider GUID must round-trip");
    check(!parse_provider("0a2ec020-5ab3-4317-9591-fa03dce6384g"),
          "bad GUID accepted");
    check(
        parse_provider(std::string_view("0a2ec020-5ab3-4317-9591-fa03dce63844X")
                           .substr(0, 36)) == provider,
        "bounded GUID input required null termination");
    check(relative_ns(102, 100) == 200 &&
              relative_ns(99, 100) == unknown_time &&
              relative_ns(INT64_MAX, 1) == unknown_time,
          "FILETIME conversion failed");

    const std::vector<Event> events{
        {.sequence = 1,
         .time_ns = 300,
         .provider = *provider,
         .header_tid = 42},
        {.sequence = 2,
         .time_ns = 100,
         .provider = *provider,
         .header_tid = 42},
        {.sequence = 3,
         .time_ns = 100,
         .provider = *provider,
         .header_tid = 42},
        {.sequence = 4, .time_ns = 100, .provider = *provider, .header_tid = 9},
        {.sequence = 5, .provider = *provider, .header_tid = 42},
        {.sequence = 6,
         .time_ns = 200,
         .provider = *provider,
         .header_tid = 42},
    };
    const CaptureSnapshot capture({}, events);
    check(capture.time_inversions() == 1 && capture.unknown_timestamps() == 1,
          "capture clock diagnostics are wrong");

    auto spec = QuerySpec{};
    spec.filter = {.from_ns = 100,
                   .to_ns = 300,
                   .provider = provider.value(),
                   .header_tid = 42};
    spec.limit = 1;
    for (const auto sequence : {2, 3, 6}) {
        const auto page = query_markdown(capture, spec);
        check(page && page->returned == 1, "expected one item per page");
        check(page->text.find("| E" + std::to_string(sequence) + " |") !=
                  std::string::npos,
              "paging lost or reordered an item");
        check(page->text.find("Matched: 3") != std::string::npos,
              "wrong total match count");
        if (sequence != 6) {
            auto changed = spec;
            changed.filter.header_tid = 9;
            changed.cursor = page->next_cursor;
            check(!query_markdown(capture, changed),
                  "cursor survived changed filter");
            auto different = events;
            different[0].event_id = 99;
            changed = spec;
            changed.cursor = page->next_cursor;
            check(!query_markdown(CaptureSnapshot({}, std::move(different)),
                                  changed),
                  "cursor survived changed snapshot");
        }
        spec.cursor = page->next_cursor;
    }
    check(spec.cursor.empty(), "last page advertised continuation");

    spec.limit = 3;
    const auto full = query_markdown(capture, spec);
    check(full && full->returned == 3, "expected three results");
    spec.max_bytes = full->text.size() - 1;
    const auto reduced = query_markdown(capture, spec);
    check(reduced && reduced->returned < 3 && !reduced->next_cursor.empty() &&
              reduced->text.size() <= spec.max_bytes,
          "byte budget must continue after the last emitted row");
    spec.max_bytes = 10;
    check(!query_markdown(capture, spec), "impossible byte budget accepted");

    spec.max_bytes = 8192;
    spec.view = View::providers;
    const auto providers = query_markdown(capture, spec);
    check(providers && providers->returned == 1 &&
              providers->text.find(provider_text(*provider) + " | 3 |") !=
                  std::string::npos,
          "provider aggregation must apply filters");
    spec.filter.from_ns = 300;
    check(!execute_query(capture, spec), "empty time interval accepted");
    spec.filter.from_ns = 100;
    std::stop_source stop;
    stop.request_stop();
    check(!execute_query(capture, spec, stop.get_token()),
          "cancelled query succeeded");

    for (const auto from : {0U, 100U, 200U, 400U}) {
        for (const auto to : {0U, 100U, 300U, 400U}) {
            auto filter = EventFilter{};
            if (from != 0) {
                filter.from_ns = from;
            }
            if (to != 0) {
                filter.to_ns = to;
            }
            if (from != 0 && to != 0 && from >= to) {
                continue;
            }
            std::vector<std::uint64_t> reference, indexed;
            for (const auto &event : capture.events()) {
                if (matches(event, filter)) {
                    reference.push_back(event.sequence);
                }
            }
            for (const auto &event : select_time(capture.events(), filter)) {
                if (matches(event, filter)) {
                    indexed.push_back(event.sequence);
                }
            }
            check(reference == indexed, "time index differs from full scan");
        }
    }
}

void test_profile() {
    using namespace etl2md;
    std::array<std::byte, 16> raw{};
    raw[0] = std::byte{0x21};
    raw[7] = std::byte{0xff};
    raw[8] = std::byte{42};
    const auto decoded = decode_profile_sample(raw, 8, 2);
    check(decoded && decoded->instruction_pointer == 0xff00000000000021ULL &&
              decoded->thread_id == 42,
          "bad x64 sample");
    check(!decode_profile_sample(raw, 8, 1) &&
              !decode_profile_sample(raw, 3, 2) &&
              !decode_profile_sample(std::span(raw).first(15), 8, 2),
          "unsupported sample layout accepted");
    std::array<std::byte, 12> raw_x86{};
    raw_x86[0] = std::byte{0x21};
    raw_x86[4] = std::byte{99};
    const auto x86 = decode_profile_sample(raw_x86, 4, 2);
    check(x86 && x86->instruction_pointer == 0x21 && x86->thread_id == 99,
          "bad x86 sample");

    const CaptureSnapshot capture(
        {},
        {
            {.sequence = 1,
             .time_ns = 100,
             .profile_state = ProfileState::decoded,
             .sample = *decoded},
            {.sequence = 2,
             .time_ns = 200,
             .profile_state = ProfileState::decoded,
             .sample = *x86},
            {.sequence = 3,
             .time_ns = 300,
             .profile_state = ProfileState::decoded,
             .sample = *decoded,
             .sample_ticks = 300},
            {.sequence = 4,
             .time_ns = 400,
             .profile_state = ProfileState::unsupported},
        },
        {}, {}, {{{300, 42, 0}, 7, 10, {decoded->instruction_pointer}}});
    auto spec = QuerySpec{};
    spec.view = View::cpu_hotspots;
    auto result = execute_query(capture, spec);
    check(result && result->matched_samples == 3 &&
              result->matched_items == 2 &&
              std::get<HotspotRow>(result->items[0]).count == 2 &&
              std::get<HotspotRow>(result->items[0]).evidence == 3 &&
              std::get<HotspotRow>(result->items[0]).stack == 1,
          "CPU aggregate or evidence is wrong");
    spec.filter.sample_tid = 99;
    const auto page = query_markdown(capture, spec);
    check(page &&
              page->text.find("| 99 | 0x21 | 1 | E2 |") != std::string::npos &&
              page->text.find("coverage: 3/4") != std::string::npos,
          "CPU filtering or coverage is wrong");
    spec.view = View::findings;
    spec.filter = {};
    spec.rule = FindingRule::cpu_hotspot_share;
    spec.threshold = 6666;
    spec.min_samples = 3;
    const auto finding = execute_query(capture, spec);
    check(finding && finding->matched_items == 1 &&
              finding->findings->observations == 3 &&
              std::get<HotspotRow>(finding->items.front()).evidence == 3,
          "CPU finding threshold or underlying hotspot evidence changed");
    spec.threshold = 6667;
    const auto below = execute_query(capture, spec);
    check(below && below->matched_items == 0 &&
              below->findings->hotspot_samples == 2,
          "CPU finding rounded a sample share upward");
}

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

void test_stacks() {
    using namespace etl2md;
    check(relative_counter_ns(31, 10, 3'000'000) == 7000 &&
              relative_counter_ns(11, 10, 3) == 333333333 &&
              relative_counter_ns(9, 10, 3) == unknown_time &&
              relative_counter_ns(INT64_MAX, 1, 1) == unknown_time,
          "raw-clock normalization failed");
    std::array<std::byte, 24> bytes{};
    bytes[0] = std::byte{100};
    bytes[8] = std::byte{7};
    bytes[12] = std::byte{9};
    bytes[16] = std::byte{0x33};
    bytes[23] = std::byte{0xff};
    const auto stack = decode_stack_walk(bytes, 2, 8);
    check(stack && stack->key.ticks == 100 && stack->key.tid == 9 &&
              stack->pid == 7 &&
              stack->frames ==
                  std::vector<std::uint64_t>{0xff00000000000033ULL},
          "invalid x64 stack payload decode");
    const auto x86 = decode_stack_walk(std::span(bytes).first(20), 2, 4);
    check(x86 && x86->frames.front() == 0x33 &&
              !decode_stack_walk(std::span(bytes).first(23), 2, 8) &&
              !decode_stack_walk(bytes, 1, 8),
          "pointer width, version or truncation check failed");

    std::vector<Event> samples;
    for (std::uint64_t index = 1; index <= 8; ++index) {
        const auto ticks = index == 7 ? 600 : index * 100;
        samples.push_back({.sequence = index,
                           .time_ns = ticks,
                           .cpu = 2,
                           .profile_state = ProfileState::decoded,
                           .sample = {0x30, 9},
                           .sample_ticks = ticks});
    }
    const auto walk = [](std::uint64_t ticks, std::uint64_t evidence,
                         std::initializer_list<std::uint64_t> frames,
                         std::uint32_t pid = 7) {
        return StackWalkRecord{{ticks, 9, 2}, pid, evidence, frames};
    };
    const CaptureSnapshot capture(
        {.raw_clock_hz = 10'000'000, .stack_walks = 9}, std::move(samples), {},
        {{.time = {10, 10},
          .pid = 7,
          .kind = EntityKind::process,
          .transition = Transition::start},
         {.time = {11, 11},
          .pid = 7,
          .tid = 9,
          .kind = EntityKind::thread,
          .transition = Transition::start}},
        {walk(100, 101, {0x30, 0x20, 0x30}),
         walk(100, 102, {0x30, 0x20, 0x30}), // Identical duplicate.
         walk(200, 103, {0x30, 0x20, 0x30}), walk(300, 104, {0x30, 0x20, 0x30}),
         walk(300, 105,
              {0x22, 0x19}), // Another fragment with an unanchored leaf.
         walk(400, 106, {0x30, 0x20}),
         walk(400, 107, {0x30, 0x21}),     // Two contradictory anchored paths.
         walk(500, 108, {0x30, 0x20}, 12), // Wrong PID.
         walk(600, 109, {0x30, 0x20})});   // Two prospective samples.
    const auto &stacks = capture.stacks();
    check(stacks.linked() == 3 && stacks.paths() == 1 &&
              stacks.fragments() == 1 && stacks.ambiguous() == 3 &&
              stacks.rejected() == 1 && stacks.for_sample(3)->fragment &&
              !stacks.for_sample(4),
          "incorrect duplicate, fragmented or ambiguous stack association");
    auto query = QuerySpec{};
    query.view = View::cpu_calltree;
    query.filter.process = 1;
    const auto tree = execute_query(capture, query);
    check(tree && tree->matched_samples == 8 &&
              tree->samples_with_stacks == 3 && tree->items.size() == 3,
          "incorrect call tree sample coverage");
    const auto root = std::get<CallTreeRow>(tree->items.front());
    const auto leaf = std::get<CallTreeRow>(tree->items.back());
    check(root.address == 0x30 && root.inclusive == 3 && root.self == 0 &&
              leaf.address == 0x30 && leaf.parent != 0 && leaf.self == 3,
          "recursive addresses collapsed or self counts are wrong");
    query.max_depth = 2;
    const auto truncated = execute_query(capture, query);
    check(truncated && truncated->depth_limited_samples == 3 &&
              std::get<CallTreeRow>(truncated->items.back()).self == 0,
          "depth cap assigned self samples to an ancestor");
    query = {};
    query.filter.stack = 1;
    const auto filtered = execute_query(capture, query);
    check(filtered && filtered->matched_items == 3,
          "stack filter did not select only samples with that stack");
    query.view = View::stack;
    query.limit = 1;
    const auto inspected = query_markdown(capture, query);
    check(inspected &&
              inspected->text.find("| 0 | 0x30 |") != std::string::npos &&
              inspected->text.find("Reference sample: E1 | StackWalk: E101") !=
                  std::string::npos &&
              !inspected->next_cursor.empty(),
          "stack inspection lost its evidence or pagination");
    query.cursor = inspected->next_cursor;
    const auto second = query_markdown(capture, query);
    check(second && second->text.find("| 1 | 0x20 |") != std::string::npos,
          "stack inspection cursor skipped a frame");
}

void test_cached_stacks() {
    using namespace etl2md;
    std::array<std::byte, 24> bytes{};
    bytes[0] = std::byte{100};
    bytes[8] = std::byte{7};
    bytes[12] = std::byte{9};
    bytes[16] = std::byte{0x33};
    const auto decoded = decode_stack_reference(bytes, 2, 8, true);
    check(decoded && decoded->kernel && decoded->cache_key == 0x33 &&
              decoded->key.ticks == 100 && decoded->pid == 7 &&
              decoded->key.tid == 9 &&
              !decode_stack_reference(bytes, 2, 4, false) &&
              !decode_stack_reference(std::span(bytes).first(23), 2, 8, false),
          "invalid cached stack reference decode");
    const auto definition = decode_stack_definition(bytes, 2, 8);
    const auto invalid =
        decode_stack_definition(std::span(bytes).first(23), 2, 8);
    check(definition && definition->cache_key == 100 &&
              definition->frames ==
                  std::vector<std::uint64_t>{0x900000007ULL, 0x33} &&
              invalid && invalid->cache_key == 100 && invalid->frames.empty(),
          "invalid stack definition decode or lost malformed boundary");

    constexpr std::uint64_t kernel_ip = 0xfffff80000000030ULL;
    std::vector<Event> samples;
    for (std::uint64_t id = 1; id <= 6; ++id) {
        samples.push_back({.sequence = id,
                           .time_ns = id * 100,
                           .cpu = 2,
                           .profile_state = ProfileState::decoded,
                           .sample = {id == 2 ? kernel_ip : 0x30, 9},
                           .sample_ticks = id * 100});
    }
    const auto ref = [](std::uint64_t target, std::uint64_t arrival,
                        std::uint64_t evidence, std::uint64_t key,
                        bool kernel) {
        return StackWalkRecord{{target, 9, 2}, 7,     evidence, {}, key,
                               arrival,        kernel};
    };
    const std::vector references{
        ref(100, 410, 30, 5, false), ref(200, 420, 31, 5, true),
        ref(300, 430, 40, 5, false), ref(400, 440, 51, 5, false),
        ref(500, 510, 52, 9, false), ref(600, 610, 53, 5, false),
    };
    const std::vector<StackDefinition> definitions{
        {5, 440, 50, {0x30, 0x22}},
        {5, 630, 80, {0x30, 0x23}},
        {5, 465, 55, {}}, // Lost frames at a generation boundary.
        {5, 425, 34, {kernel_ip, kernel_ip + 8}},
        {5, 430, 39, {0x30, 0x21}},
    };
    const CaptureSnapshot capture({}, samples, {}, {}, references, definitions);
    const auto &stacks = capture.stacks();
    check(stacks.linked() == 4 && stacks.keyed() == 4 &&
              stacks.unresolved_refs() == 2 && !stacks.for_sample(4) &&
              !stacks.for_sample(5),
          "incorrect cached stack coverage");
    for (const auto &[sample, boundary, root] :
         std::array<std::array<std::uint64_t, 3>, 4>{{{1, 39, 0x21},
                                                      {2, 34, kernel_ip + 8},
                                                      {3, 50, 0x22},
                                                      {6, 80, 0x23}}}) {
        const auto *link = stacks.for_sample(sample);
        const auto *path = link ? stacks.path(link->stack) : nullptr;
        check(path && path->first_definition == boundary &&
                  path->frames.back() == root,
              "stack lookup crossed a generation or address domain");
    }
    const CaptureSnapshot limited({}, samples, {}, {}, references, definitions,
                                  15);
    check(limited.metadata().stack_budget_exceeded &&
              limited.stacks().linked() == 0 &&
              limited.revision() != capture.revision(),
          "cached stack paths exceeded their retained frame budget");

    for (auto &sample : samples) {
        sample.sample.instruction_pointer = kernel_ip;
    }
    const std::vector<StackWalkRecord> split{
        ref(100, 701, 101, 20, true),
        ref(100, 702, 102, 21, false),
        ref(100, 703, 103, 21, false), // Identical repeated reference.
        ref(200, 704, 104, 20, true),
        ref(200, 705, 105, 21, false),
        ref(200, 706, 106, 22, false), // Different user candidate.
        ref(300, 707, 107, 20, true),
        {{300, 9, 2}, 8, 108, {0x30, 0x20}}, // Different PID.
        ref(400, 709, 109, 20, true),
        ref(400, 710, 110, 23, false),            // Missing definition.
        {{500, 9, 2}, 7, 111, {kernel_ip, 0x30}}, // Already crosses domains.
        {{500, 9, 2}, 7, 112, {0x30, 0x20}},
        {{600, 9, 2}, 7, 113, {kernel_ip, kernel_ip + 8}},
        {{600, 9, 2}, 7, 114, {0x30, 0x29}},
    };
    const std::vector<StackDefinition> split_definitions{
        {20, 800, 120, {kernel_ip, kernel_ip + 8}},
        {21, 801, 121, {0x30, 0x20}},
        {22, 802, 122, {0x30, 0x28}},
    };
    const CaptureSnapshot joined({.pointer_size = 8}, samples, {}, {}, split,
                                 split_definitions);
    const auto &split_stacks = joined.stacks();
    check(split_stacks.joined() == 2 && split_stacks.fragments() == 4 &&
              split_stacks.linked() == 6 && split_stacks.keyed() == 4,
          "incorrect coverage for mixed kernel/user stacks");
    const auto *linked = split_stacks.for_sample(1);
    const auto *path = linked ? split_stacks.path(linked->stack) : nullptr;
    check(path && path->first_walk == 101 && path->first_definition == 120 &&
              path->first_user_walk == 102 &&
              path->first_user_definition == 121 &&
              path->frames == std::vector<std::uint64_t>{kernel_ip,
                                                         kernel_ip + 8, 0x30,
                                                         0x20},
          "joined stack lost frame order or an evidence reference");
    for (const auto sample : {2, 3, 4, 5}) {
        check(split_stacks.for_sample(sample)->fragment,
              "unsafe stack join was not left partial");
    }
    const CaptureSnapshot split_limited({.pointer_size = 8}, samples, {}, {},
                                        split, split_definitions, 31);
    check(split_limited.stacks().over_budget(),
          "joined stack did not charge both cached fragments");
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

void test_scheduler() {
    using namespace etl2md;
    std::array<std::byte, 24> payload{};
    payload[0] = std::byte{0x01};
    payload[1] = std::byte{0x02};
    payload[4] = std::byte{0x03};
    const auto decoded = decode_cswitch(payload, 2);
    check(decoded.incoming == 0x201 && decoded.outgoing == 3 &&
              !decode_cswitch(std::span(payload).first(23), 2).valid() &&
              !decode_cswitch(payload, 1).valid(),
          "CSwitch layout or version validation failed");

    CaptureInput input{};
    input.lifecycle = {
        {.time = {1, 1},
         .pid = 7,
         .kind = EntityKind::process,
         .transition = Transition::start},
        {.time = {2, 2},
         .pid = 7,
         .tid = 11,
         .kind = EntityKind::thread,
         .transition = Transition::start},
        {.time = {3, 3},
         .pid = 7,
         .tid = 12,
         .kind = EntityKind::thread,
         .transition = Transition::start},
        {.time = {4, 4},
         .pid = 7,
         .tid = 13,
         .kind = EntityKind::thread,
         .transition = Transition::start},
        {.time = {175, 19},
         .pid = 7,
         .tid = 11,
         .kind = EntityKind::thread,
         .transition = Transition::start},
    };
    input.scheduler = {
        11,
        {{{100, 10}, {11, 0}, 0},
         {{110, 11}, {13, 0}, 1},
         {{120, 12}, {12, 11}, 0},
         {{130, 13}, {0, 13}, 1},
         {{140, 14}, {11, 13}, 0}, // Broken chain.
         {{150, 15}, {}, 0},       // Unknown switch is a barrier.
         {{160, 16}, {12, 11}, 0},
         {{170, 17}, {11, 12}, 0},
         {{180, 20}, {12, 11}, 0}, // TID reused inside the candidate interval.
         {{190, 21}, {0, 12}, 0}}};
    const CaptureSnapshot capture(std::move(input));
    const auto &scheduler = capture.scheduler();
    check(scheduler.records() == 11 && scheduler.intervals().size() == 4 &&
              scheduler.malformed() == 1 && scheduler.gaps() == 4 &&
              scheduler.observed_cpus() == 2 && scheduler.limited(),
          "scheduler gaps, reused TIDs or coverage are incorrect");

    QuerySpec spec{.view = View::scheduler_running,
                   .filter = {.from_ns = 115,
                              .to_ns = 125,
                              .cpu = 0,
                              .process = 1,
                              .pid = 7,
                              .tid = 11}};
    const auto page = query_markdown(capture, spec);
    check(page && page->text.contains(
                      "| 115 | 120 | 5 | 0 | 11 | 7 | T1 | P1 | E10 | E12 |"),
          "scheduler window, identity filters or evidence are incorrect");
    spec.filter.provider = ProviderId{};
    check(!execute_query(capture, spec),
          "scheduler accepted an unrelated header filter");
}

void test_ready_queue() {
    using namespace etl2md;
    constexpr auto largest_count = std::numeric_limits<std::size_t>::max();
    check(ready_rank(largest_count, 99) ==
              largest_count - largest_count / 100 - 1,
          "nearest-rank calculation overflowed");
    std::array<std::byte, 8> payload{};
    payload[0] = std::byte{11};
    payload[6] = std::byte{1};
    const auto notice = decode_ready_thread(payload, 2, {140, 12});
    check(notice.tid == 11 && notice.flags == 1 && notice.usable() &&
              !decode_ready_thread(std::span(payload).first(7), 2, {140, 12})
                   .usable(),
          "ReadyThread layout validation failed");

    CaptureInput input{};
    input.metadata.duration_ns = 281;
    input.scheduler.seen = 9;
    input.scheduler.switches = {
        {{100, 10}, {11, 0}, 0},
        {{120, 11}, {12, 11, 5, 6}, 0},
        {{160, 13}, {11, 12}, 0},
        {{165, 14}, {12, 11, 1, 0}, 0},
        {{200, 17}, {11, 0}, 1},
        {{205, 18}, {0, 11, 5, 4}, 1},
        {{250, 21}, {11, 0}, 1},
        {{260, 23}, {}, 1}, // The damaged switch breaks pending evidence.
        {{270, 25}, {12, 0}, 1},
    };
    input.scheduler.ready_seen = 6;
    input.scheduler.ready = {
        notice,
        {{168, 15}, 11, 0x06}, // Resource still swapped out.
        {{170, 16}, 11, 0},
        {{230, 19}, 11, 0}, // Ambiguous duplicate readying.
        {{235, 20}, 11, 0},
        {{255, 22}, 12, 0}, // Still pending at capture end.
    };
    const CaptureSnapshot capture(std::move(input));
    check(capture.scheduler().ready_intervals().size() == 2 &&
              capture.scheduler().ready_censored() == 3 &&
              capture.scheduler().ready_ignored() == 1,
          "ReadyThread coverage counts are incorrect");
    QuerySpec spec{.view = View::scheduler_ready,
                   .filter = {.from_ns = 155, .to_ns = 201, .tid = 11},
                   .limit = 1};
    const auto page = query_markdown(capture, spec);
    check(
        page && !page->next_cursor.empty() &&
            page->text.contains(
                "total=50 | p50=20 | p95=30 | p99=30 | max=30") &&
            page->text.contains("| 140 | 160 | 20 | 20 | 6 | 0 | 11 | N/A | "
                                "N/A | N/A | E11 | ReadyThread | E12 | E13 |"),
        "ready latency, blocked evidence or exact selection statistics are "
        "wrong");
    spec.cursor = page->next_cursor;
    const auto second = query_markdown(capture, spec);
    check(
        second &&
            second->text.contains("| 170 | 200 | 30 | N/A | N/A | 1 | 11 |") &&
            second->text.contains("| N/A | ReadyThread | E16 | E17 |"),
        "cross-CPU dispatch lost ReadyThread evidence");
    spec.cursor.clear();
    spec.filter.from_ns = 210;
    spec.filter.to_ns = 280;
    const auto empty = query_markdown(capture, spec);
    check(empty && empty->text.contains("Ready latency (ns): N/A."),
          "censored and ambiguous ReadyThread observations entered quantiles");

    spec.view = View::findings;
    spec.rule = FindingRule::ready_p99;
    spec.filter.from_ns = 155;
    spec.filter.to_ns = 201;
    spec.threshold = 30;
    spec.min_samples = 2;
    const auto finding = query_markdown(capture, spec);
    check(finding && finding->returned == 1 &&
              finding->text.contains("| 2 | 20 | 30 | 30 | 30 | E16 | E17 |"),
          "ready finding lost the exact percentile evidence or inclusive "
          "threshold");
    spec.min_samples = 3;
    const auto insufficient = query_markdown(capture, spec);
    check(insufficient && insufficient->returned == 0 &&
              insufficient->text.contains("Below minimum: 1") &&
              insufficient->text.contains("Selected P99 (ns): 30"),
          "ready finding hid the measured value or accepted too few pairs");

    SchedulerInput preemption{
        .seen = 8,
        .switches =
            {
                {{100, 1}, {12, 11, 1}, 0},
                {{130, 2}, {11, 13}, 1},
                {{140, 3}, {13, 11, 1}, 1},
                {{150, 4}, {}, 0},
                {{160, 5}, {11, 12}, 0},
                {{170, 6}, {12, 11, 7}, 0},
                {{180, 7}, {11, 12}, 0},
                {{200, 9}, {11, 13}, 0},
            },
    };
    const SchedulerIndex index(preemption, LifetimeIndex{}, {});
    check(index.ready_from_switch() == 1 && index.ready_records() == 0 &&
              index.ready_intervals().size() == 1 &&
              index.ready_intervals()[0].ready_from_switch &&
              index.ready_intervals()[0].latency.first.sequence == 1 &&
              index.ready_intervals()[0].latency.last.sequence == 2 &&
              index.ready_intervals()[0].latency.cpu == 1,
          "outgoing Ready state, cross-CPU dispatch or invalid evidence "
          "handled incorrectly");
    preemption.ready_budget = 0;
    const SchedulerIndex capped(preemption, LifetimeIndex{}, {});
    check(capped.ready_intervals().empty() &&
              capped.ready_switch_skipped() == 2,
          "Ready switch retention exceeded its memory budget");
}

void test_disk_io() {
    using namespace etl2md;
    std::array<std::byte, 44> read{};
    read[0] = std::byte{2};  // DiskNumber.
    read[9] = std::byte{16}; // TransferSize = 4096.
    read[28] = std::byte{7}; // 32-bit IRP begins after FileObject.
    read[40] = std::byte{100};
    const Event header{
        .sequence = 12, .time_ns = 40, .version = 3, .opcode = 10};
    const auto decoded = decode_disk_record(header, read, 4);
    check(decoded.irp == 7 && decoded.disk == 2 && decoded.bytes == 4096 &&
              decoded.tid == 100 && decoded.time == EventTime{40, 12} &&
              decode_disk_record(header, std::span(read).first(43), 4).irp ==
                  0 &&
              decode_disk_record(header, read, 8).irp == 0,
          "32-bit DiskIo layout or strict version length check is incorrect");

    constexpr ProviderId disk{0x3d, 0x6f, 0xa8, 0xd4, 0xfe, 0x05, 0x11, 0xd0,
                              0x9d, 0xda, 0x00, 0xc0, 0x4f, 0xd7, 0xba, 0x7c};
    std::vector<Event> events;
    PropertyStore properties{.names = {"Irp", "IssuingThreadId", "DiskNumber",
                                       "TransferSize", "HighResResponseTime"},
                             .values = {}};
    const auto put = [&](std::uint8_t opcode, std::uint64_t time,
                         std::uint64_t irp, std::uint64_t tid,
                         std::uint16_t cpu, bool malformed = false) {
        const std::uint64_t sequence = events.size() + 1;
        const auto offset =
            static_cast<std::uint32_t>(properties.values.size());
        const bool read_or_write = opcode == 10 || opcode == 11;
        properties.values.insert(properties.values.end(), {{0, irp}, {1, tid}});
        if (read_or_write || opcode == 14) {
            properties.values.push_back({2, std::uint64_t{1}});
            if (read_or_write) {
                properties.values.push_back({3, std::uint64_t{4096}});
            }
            properties.values.push_back({4, std::uint64_t{700}});
        }
        events.push_back({.sequence = sequence,
                          .time_ns = time,
                          .provider = disk,
                          .cpu = cpu,
                          .version = 3,
                          .opcode = opcode,
                          .first_property = offset,
                          .property_count = static_cast<std::uint16_t>(
                              properties.values.size() - offset),
                          .payload_state = malformed ? PayloadState::partial
                                                     : PayloadState::decoded});
    };
    put(12, 10, 7, 100, 0);
    put(10, 20, 7, 100, 1); // Valid cross-CPU read.
    put(13, 25, 7, 100, 1);
    put(13, 30, 7, 100, 1);
    put(11, 40, 7, 100, 1); // Ambiguous duplicate.
    put(15, 50, 8, 100, 1);
    put(14, 60, 8, 100, 1); // Flush has no transfer size.
    put(12, 70, 7, 100, 1);
    put(13, 75, 9, 100, 1, true); // Breaks pending evidence.
    put(10, 80, 7, 100, 1);
    put(13, 95, 9, 100, 1);
    put(11, 85, 9, 100, 1); // Timestamp inversion, so no duration.
    const CaptureSnapshot capture({}, std::move(events), std::move(properties));
    const auto &disk_index = capture.disk();
    check(disk_index.candidates() == 12 && disk_index.undecoded() == 1 &&
              disk_index.operations().size() == 5 &&
              disk_index.operations()[4].started.ns == unknown_time,
          "disk I/O evidence coverage or time bounds are incorrect");
    QuerySpec spec{.view = View::disk_io,
                   .filter = {.from_ns = 20, .to_ns = 80, .cpu = 1, .tid = 100},
                   .limit = 1};
    const auto first = query_markdown(capture, spec);
    check(first &&
              first->text.contains(
                  "Paired starts in selection: 2 | Read bytes: 4096 | "
                  "Written bytes: 4096.") &&
              first->text.contains("| 20 | Read | 1 | 4096 | 10 | 10 | 1 | 100 "
                                   "| N/A | N/A | N/A | E1 | E2 |"),
          "disk I/O filter must select by completion and expose both events");
    spec.cursor = first->next_cursor;
    const auto second = query_markdown(capture, spec);
    check(second &&
              second->text.contains("| 40 | Write | 1 | 4096 | N/A | N/A |"),
          "duplicate IRP start produced a latency");
    spec.cursor = second->next_cursor;
    const auto third = query_markdown(capture, spec);
    check(third && third->next_cursor.empty() &&
              third->text.contains("| 60 | Flush | 1 | N/A | 50 | 10 |"),
          "flush latency, pagination or half-open completion window changed");
    spec.cursor.clear();
    spec.view = View::timeline;
    spec.metric = TimelineMetric::disk_write_bytes;
    spec.limit = 10;
    spec.bucket_ns = 30;
    const auto timeline = execute_query(capture, spec);
    check(timeline && timeline->items.size() == 3 &&
              std::get<TimelineRow>(timeline->items[0]).observed == 0 &&
              std::get<TimelineRow>(timeline->items[1]).sum == 4096 &&
              std::get<TimelineRow>(timeline->items[1]).first_evidence == 5 &&
              std::get<TimelineRow>(timeline->items[2]).observed == 0,
          "disk timeline mixed operations or assigned bytes at the request");
    spec.view = View::findings;
    spec.metric.reset();
    spec.rule = FindingRule::disk_write_rate;
    spec.min_samples = 1;
    spec.threshold = 136'533'333'333;
    const auto finding = execute_query(capture, spec);
    check(finding && finding->matched_items == 1 &&
              std::get<TimelineRow>(finding->items.front()).sum == 4096 &&
              finding->findings->candidates == 3 &&
              finding->findings->below_minimum == 2,
          "disk write rate evaluated the wrong operation, bucket or minimum");
    ++*spec.threshold;
    const auto below = execute_query(capture, spec);
    check(below && below->matched_items == 0,
          "disk write rate rounded above its exact value");
    spec.filter.from_ns = 35;
    spec.filter.to_ns = 44;
    const auto clipped = execute_query(capture, spec);
    check(clipped && clipped->matched_items == 1 &&
              std::get<TimelineRow>(clipped->items.front()).end -
                      std::get<TimelineRow>(clipped->items.front()).start ==
                  9,
          "partial disk bucket used the nominal width to evaluate its rate");
    spec.threshold = UINT64_MAX;
    const auto oversized = execute_query(capture, spec);
    check(oversized && oversized->matched_items == 0,
          "extreme disk threshold wrapped and produced a false finding");
    spec.filter.from_ns = 20;
    spec.threshold = 1;
    spec.limit = 1;
    spec.filter.to_ns = 86;
    const auto first_burst = query_markdown(capture, spec);
    check(first_burst && !first_burst->next_cursor.empty(),
          "disk findings failed to paginate distinct buckets");
    spec.cursor = first_burst->next_cursor;
    ++*spec.threshold;
    check(!execute_query(capture, spec),
          "threshold change reused an earlier findings cursor");
}

void test_file_io() {
    using namespace etl2md;
    std::array<std::byte, 48> payload{};
    payload[8] = std::byte{9};
    payload[16] = std::byte{50};
    payload[24] = std::byte{100};
    payload[32] = std::byte{7};
    payload[36] = std::byte{64};
    Event header{.sequence = 2, .time_ns = 20, .version = 3, .opcode = 67};
    std::span<const std::byte> path;
    const auto decoded = decode_file_record(header, payload, 8, path);
    check(decoded.key == 9 && decoded.object == 50 && decoded.extra == 100 &&
              decoded.tid == 7 && decoded.value == 64 && path.empty() &&
              decode_file_record(header, std::span(payload).first(43), 8, path)
                      .key == 0,
          "FileIo v3 read decoding and length guard");

    CaptureInput input{};
    input.metadata.duration_ns = 81;
    auto &files = input.files;
    files.paths = {"disk\\Read.txt", "disk\\opened|file.txt"};
    files.records = {
        {.time = {10, 1}, .key = 100, .path = 1, .opcode = 32},
        decoded,
        {.time = {26, 3}, .key = 9, .extra = 60, .opcode = 76},
        {.time = {30, 4}, .key = 100, .opcode = 35},
        {.time = {35, 5},
         .key = 9,
         .object = 50,
         .extra = 100,
         .value = 64,
         .tid = 7,
         .opcode = 67},
        {.time = {39, 6},
         .key = 9,
         .extra = 64,
         .value = 0xc0000001,
         .opcode = 76},
        {.time = {40, 7}, .key = 10, .object = 52, .path = 2, .opcode = 64},
        {.time = {45, 8}, .key = 10, .opcode = 76},
        {.time = {50, 9},
         .key = 11,
         .object = 52,
         .value = 200,
         .tid = 7,
         .opcode = 68},
        {.time = {60, 10}, .key = 11, .extra = 180, .opcode = 76},
        {.time = {65, 11}, .key = 12, .object = 52, .opcode = 66},
        {.time = {66, 12}, .key = 12, .opcode = 76},
        {.time = {70, 13},
         .key = 13,
         .object = 52,
         .value = 200,
         .tid = 7,
         .opcode = 68},
        {.time = {75, 14},
         .key = 13,
         .object = 52,
         .value = 200,
         .tid = 7,
         .opcode = 68},
        {.time = {77, 15}, .key = 13, .extra = 200, .opcode = 76},
        {.time = {80, 16}, .key = 100, .path = 1, .opcode = 36},
    };
    files.seen = files.records.size();
    files.requests = 5;
    const CaptureSnapshot capture(std::move(input));
    const auto rows = capture.files().operations();
    check(rows.size() == 5 && rows[0].name_evidence == 1 &&
              rows[0].has_transfer && rows[0].transferred == 60 &&
              !rows[1].has_transfer && rows[1].path == 0 &&
              rows[1].status == 0xc0000001 && rows[1].completed.sequence == 6 &&
              rows[2].name_evidence == 7 && rows[2].has_transfer &&
              rows[3].path == 0 && rows[3].completed.sequence == 0 &&
              rows[4].completed.sequence == 0,
          "FileIo paths must respect name and object lifetimes and ambiguous "
          "completions");
    QuerySpec spec{
        .view = View::file_io,
        .filter = {.from_ns = 20, .to_ns = 50, .text = "READ.TXT", .tid = 7},
        .limit = 1};
    const auto page = query_markdown(capture, spec);
    check(page && page->returned == 1 && page->next_cursor.empty() &&
              page->text.contains("Path filter undecidable: 1") &&
              page->text.contains("| 20 | Read | 64 | 60 | 26 | 6 |") &&
              page->text.contains("| E1 | E2 | E3 |"),
          "FileIo path filter, half-open request window or evidence changed");
    const auto ranked = execute_query(
        capture, {.view = View::file_io,
                  .filter = {.file_write = false, .path = "READ.TXT"},
                  .limit = 1,
                  .sort = QuerySort::duration_desc});
    check(ranked && !ranked->items.empty() &&
              std::get<FileOperation>(ranked->items.front()).started.sequence ==
                  2,
          "file path and operation must apply before ranking by duration");
    const auto grouped = execute_query(
        capture, {.view = View::file_io,
                  .filter = {.from_ns = 20, .to_ns = 50, .file_write = false},
                  .limit = 1,
                  .sort = QuerySort::bytes_desc,
                  .group_by = IoGroup::path});
    check(grouped && grouped->matched_items == 2 &&
              grouped->selected_operations == 2 && grouped->items.size() == 1,
          "file I/O aggregation must count groups before pagination");
    const auto &bucket = std::get<IoGroupRow>(grouped->items.front());
    check(bucket.bytes == 60 && bucket.durations == 1 && bucket.p95 == 6 &&
              bucket.evidence == 3,
          "file I/O group must retain bytes, nearest-rank statistics and "
          "evidence");
    spec.view = View::timeline;
    spec.metric = TimelineMetric::file_read_bytes;
    spec.filter.text.reset();
    spec.bucket_ns = 50;
    const auto timeline = execute_query(capture, spec);
    check(timeline && timeline->items.size() == 1 &&
              std::get<TimelineRow>(timeline->items[0]).records == 2 &&
              std::get<TimelineRow>(timeline->items[0]).observed == 1 &&
              std::get<TimelineRow>(timeline->items[0]).sum == 60,
          "timeline fabricated a transfer for an unsuccessful file request");
}

void test_compare() {
    using namespace etl2md;
    const auto trace = [](std::uint64_t base, std::uint32_t tid,
                          std::uint32_t build, std::uint64_t duration,
                          std::initializer_list<std::uint64_t> offsets) {
        std::vector<Event> events;
        for (const auto offset : offsets) {
            const auto sequence = 10 + events.size();
            events.push_back({.sequence = sequence,
                              .time_ns = sequence,
                              .profile_state = ProfileState::decoded,
                              .sample = {base + offset, tid}});
        }
        return CaptureSnapshot(
            {.duration_ns = duration, .pointer_size = 8}, std::move(events), {},
            {{.time = {1, 1},
              .pid = 7,
              .kind = EntityKind::process,
              .transition = Transition::start},
             {.time = {2, 2},
              .pid = 7,
              .tid = tid,
              .kind = EntityKind::thread,
              .transition = Transition::start}},
            {}, {}, 0,
            {{.time = {3, 3},
              .base = base,
              .size = 0x100,
              .pid = 7,
              .checksum = build,
              .timestamp = 20,
              .transition = Transition::start,
              .path = base == 0x1000 ? "C:\\build\\MODULE.dll"
                                     : "D:\\temp\\module.dll"}});
    };
    const auto baseline = trace(0x1000, 9, 1, 100, {0x10, 0x10, 0x30, 0x200});
    const auto candidate = trace(0x7000, 12, 1, 80, {0x10, 0x20});
    CompareSpec spec{.view = View::cpu_hotspots,
                     .baseline_thread = 1,
                     .candidate_thread = 1,
                     .baseline_work = 2,
                     .candidate_work = 1,
                     .limit = 2};
    const auto first = compare_markdown(baseline, candidate, spec);
    check(first && first->returned == 2 && !first->next_cursor.empty() &&
              first->text.contains("Common window (ns): [0, 80)") &&
              first->text.contains("Selected samples: 4 | Mapped: 3") &&
              first->text.contains("module.dll+0x10") &&
              first->text.contains(
                  "| 2 | 1 | -1 | -50% | changed | 1 | 1 | 0% | E10 | E10 |"),
          "comparison failed to align ASLR or normalize work by side");
    spec.cursor = first->next_cursor;
    const auto remainder = compare_markdown(baseline, candidate, spec);
    check(remainder && remainder->returned == 1 &&
              remainder->text.contains("| 1 | 0 | -1 | -100% | removed |"),
          "comparison pagination or removed groups changed");
    check(!compare_markdown(candidate, baseline, spec),
          "swapping comparison sides accepted the old cursor");
    spec.cursor.clear();
    const auto new_build = trace(0x7000, 12, 2, 80, {0x10});
    spec.limit = 10;
    const auto changed_build = compare_markdown(baseline, new_build, spec);
    check(changed_build && changed_build->returned == 3 &&
              changed_build->text.contains("| 0 | 1 | 1 | N/A | new |") &&
              changed_build->text.contains("| 2 | 0 | -2 | -100% | removed |"),
          "identical RVAs from different PE builds were merged");
    spec.filter.tid = 9;
    check(!compare_markdown(baseline, candidate, spec),
          "comparison accepted a shared capture-local TID");
    spec = CompareSpec{};
    const auto overview = compare_markdown(baseline, candidate, spec);
    check(overview && overview->returned == 8 &&
              overview->text.contains(
                  "| Timed events | 4 | 2 | -2 | -50% | changed |") &&
              overview->text.contains(
                  "| Disk write bytes | N/A | N/A | N/A | N/A | N/A |"),
          "overview fabricated unavailable evidence or lost aligned counts");
    spec.max_bytes = 100;
    check(!compare_markdown(baseline, candidate, spec),
          "comparison ignored the Markdown budget");
}

void test_timeline() {
    using namespace etl2md;
    CaptureInput input{};
    input.metadata.duration_ns = 50;
    input.events = RecordStore<Event>(std::vector<Event>{
        {.sequence = 1, .time_ns = 5, .cpu = 0},
        {.sequence = 2,
         .time_ns = 10,
         .cpu = 1,
         .profile_state = ProfileState::decoded,
         .sample = {42, 11}},
        {.sequence = 3, .time_ns = 19, .cpu = 0},
        {.sequence = 4, .time_ns = 20, .cpu = 1},
        {.sequence = 5, .time_ns = 40, .cpu = 0},
        {.sequence = 6, .time_ns = unknown_time, .cpu = 1},
    });
    input.scheduler.seen = 4;
    input.scheduler.switches = {
        {{5, 1}, {11, 0}, 0},
        {{15, 2}, {12, 11, 1}, 0},
        {{24, 4}, {11, 12}, 0},
        {{45, 5}, {0, 11}, 0},
    };
    const CaptureSnapshot capture(std::move(input));
    QuerySpec spec{.view = View::timeline,
                   .filter = {.from_ns = 7, .to_ns = 41},
                   .limit = 2,
                   .bucket_ns = 10};
    const auto first = query_markdown(capture, spec);
    check(
        first && first->returned == 2 && !first->next_cursor.empty() &&
            first->text.contains("| 7 | 10 | 0 | 0 | 0 |") &&
            first->text.contains(
                "| 10 | 20 | 2 | 2 | 2 | 1 | 1 | 1 | 200000000 | E2 | E3 |"),
        "timeline rate, clipped first bucket or half-open boundaries changed");
    spec.cursor = first->next_cursor;
    const auto second = query_markdown(capture, spec);
    check(second && second->returned == 2 &&
              second->text.contains("| 20 | 30 | 1 |") &&
              second->text.contains("| 30 | 40 | 0 |"),
          "timeline pagination lost boundary or empty buckets");
    spec.bucket_ns = 20;
    check(!execute_query(capture, spec),
          "width changed without invalidating cursor");
    spec.cursor.clear();
    spec.limit = 10;
    const auto parent = execute_query(capture, spec);
    check(parent && parent->items.size() == 3 &&
              std::get<TimelineRow>(parent->items[0]).sum == 2 &&
              std::get<TimelineRow>(parent->items[1]).sum == 1 &&
              std::get<TimelineRow>(parent->items[2]).end == 41,
          "coarser timeline changed aggregate counts");

    spec.metric = TimelineMetric::cpu_samples;
    spec.bucket_ns = 10;
    spec.filter.cpu = 1;
    auto plan = execute_query(capture, spec);
    check(plan && std::get<TimelineRow>(plan->items[1]).sum == 1 &&
              std::get<TimelineRow>(plan->items[2]).sum == 0,
          "CPU timeline ignored CPU selection or included non-samples");
    spec.filter.cpu.reset();
    spec.filter.tid = 11;
    spec.metric = TimelineMetric::scheduled_ns;
    plan = execute_query(capture, spec);
    check(plan && std::get<TimelineRow>(plan->items[0]).sum == 3 &&
              std::get<TimelineRow>(plan->items[1]).sum == 5 &&
              std::get<TimelineRow>(plan->items[2]).sum == 6 &&
              std::get<TimelineRow>(plan->items[3]).sum == 10 &&
              std::get<TimelineRow>(plan->items[4]).sum == 1,
          "scheduled intervals were not intersected with every bucket");
    spec.metric = TimelineMetric::ready_ns;
    plan = execute_query(capture, spec);
    check(plan && std::get<TimelineRow>(plan->items[1]).observed == 0 &&
              std::get<TimelineRow>(plan->items[2]).sum == 9 &&
              std::get<TimelineRow>(plan->items[2]).first_evidence == 2,
          "ready interval used the wrong timestamp or duration");

    spec.bucket_ns = 0;
    check(!execute_query(capture, spec), "zero timeline bucket width accepted");
    std::stop_source cancellation;
    cancellation.request_stop();
    spec.bucket_ns = 10;
    check(!execute_query(capture, spec, cancellation.get_token()),
          "cancelled timeline was materialized");

    const CaptureSnapshot edge({.duration_ns = unknown_time - 1},
                               {{.sequence = 1, .time_ns = unknown_time - 2}});
    QuerySpec bounded{.view = View::timeline,
                      .filter = {.from_ns = unknown_time - 7},
                      .bucket_ns = 10};
    const auto tail = execute_query(edge, bounded);
    check(tail && !tail->items.empty() &&
              std::get<TimelineRow>(tail->items.back()).end ==
                  unknown_time - 1 &&
              std::get<TimelineRow>(tail->items.back()).sum == 1,
          "last timeline bucket overflowed its clipped end");
    bounded.filter.from_ns.reset();
    bounded.bucket_ns = 1;
    check(!execute_query(edge, bounded),
          "unbounded number of timeline buckets accepted");
}

void test_event_page_cache() {
    using namespace etl2md;
    const std::vector<std::uint64_t> ids{2, 3, 64, 65, 8193, 8194, 12'377};
    std::vector<Event> events;
    for (std::uint64_t id = 1; id <= 13'000; ++id) {
        const auto match = std::ranges::find(ids, id) != ids.end();
        events.push_back(
            {.sequence = id,
             .time_ns = id / 2,
             .event_id = static_cast<std::uint16_t>(match ? 3 : 4)});
    }
    const CaptureSnapshot capture({}, std::move(events));
    auto spec = QuerySpec{.filter = {.event_id = 3}, .limit = 1};
    EventPageCache cache;
    std::vector<std::uint64_t> actual;
    do {
        const auto cached = execute_query(capture, spec, {}, &cache);
        const auto reference = execute_query(capture, spec);
        check(cached && reference && cached->matched_items == ids.size(),
              "selection cache changed the total across sparse blocks");
        const auto page = render_markdown(capture, spec, *cached);
        const auto expected = render_markdown(capture, spec, *reference);
        check(page && expected && page->text == expected->text &&
                  page->next_cursor == expected->next_cursor,
              "selection cache changed a page or cursor");
        for (std::size_t index = 0; index < page->returned; ++index) {
            actual.push_back(std::get<Event>(cached->items[index]).sequence);
        }
        if (actual.size() == 1) {
            // A drill-down and then another filter must leave old cursors
            // usable against the original query.
            const auto inspect = execute_query(
                capture, QuerySpec{.filter = {.sequence = 2}}, {}, &cache);
            const auto other = execute_query(
                capture, QuerySpec{.filter = {.event_id = 4}}, {}, &cache);
            check(inspect && inspect->matched_items == 1 && other &&
                      other->matched_items == 13'000 - ids.size(),
                  "cache reused a different filter");
        }
        spec.limit = 2;
        spec.cursor = page->next_cursor;
    } while (!spec.cursor.empty());
    check(actual == ids, "rank seek skipped or duplicated a sparse match");

    std::stop_source cancel;
    cancel.request_stop();
    check(!execute_query(capture, spec, cancel.get_token(), &cache),
          "cached page ignored cancellation");
    const auto plan = execute_query(capture, spec, {}, &cache);
    check(plan &&
              !render_markdown(capture, spec, *plan, {}, cancel.get_token()),
          "rendering ignored cancellation");
}

#ifdef _WIN32
void test_usbport() {
    using namespace etl2md;
    // Packed bulk/interrupt payload fields in the installed USBPORT manifest.
    // The controller, device and endpoint prefixes include the fixed PortPath.
    constexpr GUID provider{0xc88a4ef5,
                            0xd048,
                            0x4013,
                            {0x94, 0x08, 0xe0, 0x4b, 0x7d, 0xb2, 0x81, 0x4a}};
    TdhDecoder decoder(default_store_bytes / 4, SchemaCache::reuse);
    std::vector<Event> events;
    const auto emit = [&](std::uint16_t id, std::uint64_t request,
                          std::uint32_t bytes, std::uint32_t status,
                          bool truncated = false) {
        const bool iso = id == 27 || id == 72;
        std::vector<std::byte> payload;
        const auto append = [&](const auto &value) {
            const auto range = std::as_bytes(std::span{&value, 1});
            payload.insert(payload.end(), range.begin(), range.end());
        };
        append(std::uint64_t{1});
        append(std::uint32_t{1});
        append(std::array<std::uint16_t, 4>{2, 0, 0x1234, 0x5678});
        append(std::uint64_t{2});
        append(std::array<std::uint16_t, 2>{0x1234, 0x0102});
        append(std::array<std::uint32_t, 9>{1, 2, 0, 0, 0, 0, 0, 2, 3});
        append(std::array<std::uint64_t, 3>{4, 3, 2});
        append(std::array<std::uint8_t, 4>{7, 5, 0x81, 2});
        append(std::uint16_t{64});
        append(std::uint8_t{1});
        append(std::array<std::uint64_t, 2>{request, request + 0x1000});
        if (iso) {
            append(std::uint16_t{2});
        }
        append(std::array<std::uint16_t, 2>{
            static_cast<std::uint16_t>(iso ? 188 : 128),
            static_cast<std::uint16_t>(iso ? 10 : 9)});
        append(status);
        append(std::array<std::uint64_t, 3>{2, 0, 3});
        if (!truncated) {
            append(std::array<std::uint32_t, 2>{1, bytes});
            append(std::array<std::uint64_t, 11>{});
            if (iso) {
                append(std::array<std::uint32_t, 3>{10, 4, id == 72 ? 1U : 0U});
                append(std::array<std::uint32_t, 6>{0, 64, 0, 128, 64, 0});
            }
            if (id == 71) {
                append(std::uint16_t{3});
                append(std::array<std::uint8_t, 3>{0x11, 0x22, 0x33});
            }
        }
        EVENT_RECORD record{};
        record.EventHeader.ProviderId = provider;
        record.EventHeader.Flags = EVENT_HEADER_FLAG_64_BIT_HEADER;
        const auto opcode = static_cast<UCHAR>(id == 26 || id == 27   ? 25
                                               : id == 70 || id == 72 ? 26
                                                                      : 27);
        record.EventHeader.EventDescriptor = {
            id,
            0,
            16,
            4,
            opcode,
            static_cast<USHORT>(iso ? 13 : 12),
            0x8000000000000001ULL};
        record.UserData = payload.data();
        record.UserDataLength = static_cast<USHORT>(payload.size());
        const auto sequence = events.size() + 1;
        Event event{.sequence = sequence,
                    .time_ns = sequence * 100,
                    .provider = normalize_guid(provider),
                    .event_id = id,
                    .payload_bytes = record.UserDataLength,
                    .opcode = opcode};
        decoder.decode(record, event);
        events.push_back(event);
    };
    emit(26, 0x100, 4096, 0);
    emit(71, 0x100, 1024, 0);
    emit(26, 0x100, 512, 0);
    emit(70, 0x100, 0, 0xc0000001U);
    emit(70, 0x200, 256, 0, true);
    emit(70, 0x300, 64, 0);
    emit(27, 0x400, 1024, 0);
    emit(72, 0x400, 256, 0);
    const CaptureSnapshot capture({}, std::move(events),
                                  decoder.take_properties());
    const auto usb = capture.usb().operations();
    check(usb.size() == 4 && capture.usb().seen() == 8 &&
              capture.usb().undecoded() == 1,
          "USBPORT TDH templates did not retain usable completions");
    check(usb[0].provider == UsbProvider::usbport && !usb[0].nt_status &&
              usb[0].requested_bytes == 4096 &&
              usb[0].transferred_bytes == 1024 &&
              usb[0].started == EventTime{100, 1},
          "USBPORT length came from the wrong field or lost its dispatch");
    check(usb[1].requested_bytes == 512 && !usb[1].transferred_bytes &&
              usb[1].usbd_status == 0xc0000001U &&
              usb[2].transferred_bytes == 64 && !usb[2].requested_bytes,
          "USBPORT failure or orphan altered correlation or byte coverage");
    check(usb[3].kind == UsbTransfer::isochronous &&
              usb[3].requested_bytes == 1024 &&
              usb[3].transferred_bytes == 256 && usb[3].packets &&
              usb[3].packets->total == 4 && usb[3].packets->errors == 1 &&
              usb[3].started == EventTime{700, 7},
          "USBPORT isochronous metadata did not survive the schema plan");
    const auto page = query_markdown(capture, {.view = View::usb_io});
    check(page && page->text.find("| USBPORT | Isochronous | 1024 | 256 | "
                                  "100 | 0 | 0x0 | N/A | 4 | 1 | E7 | E8 |") !=
                      std::string::npos,
          "USBPORT Markdown did not preserve the distinct status fields");
    const auto ranked = execute_query(
        capture, {.view = View::usb_io, .sort = QuerySort::duration_desc});
    check(
        ranked && ranked->items.size() == 4 &&
            std::get<UsbOperation>(ranked->items[0]).completed.sequence == 2 &&
            std::get<UsbOperation>(ranked->items[1]).completed.sequence == 4 &&
            std::get<UsbOperation>(ranked->items[2]).completed.sequence == 8 &&
            std::get<UsbOperation>(ranked->items[3]).completed.sequence == 6,
        "equal durations must preserve index order and unknown durations sort "
        "last");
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
#endif

} // namespace

int main() {
    try {
        test_token_budget();
        test_query();
        test_profile();
        test_lifetimes();
        test_stacks();
        test_cached_stacks();
        test_modules();
        test_scheduler();
        test_ready_queue();
        test_disk_io();
        test_file_io();
        test_compare();
        test_timeline();
        test_event_page_cache();
#ifdef _WIN32
        test_usbport();
        test_disk_events();
#endif
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
