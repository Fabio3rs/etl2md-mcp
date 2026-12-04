#include "etl2md/query.hpp"
#include "etl2md/compare.hpp"

#include "../src/core/digest.hpp"
#include "../src/core/process_memory.hpp"
#include "../src/format/page_budget.hpp"
#include "../src/query/grouping.hpp"
#include "../src/query/compare_plan.hpp"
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

void test_event_groups() {
    using namespace etl2md;
    PropertyStore properties{.names = {"code"},
                             .values = {{0, std::int64_t{8}},
                                        {0, std::uint64_t{8}},
                                        {0, std::string{"N/A"}},
                                        {0, std::int64_t{8}}}};
    std::vector<Event> events;
    for (std::uint32_t index = 0; index < 5; ++index) {
        events.push_back({.sequence = index + 1,
                          .time_ns = index,
                          .event_id = static_cast<std::uint16_t>(index == 4),
                          .first_property = index,
                          .property_count = static_cast<std::uint16_t>(index < 4)});
    }
    const CaptureSnapshot capture({}, std::move(events), std::move(properties));
    QuerySpec spec{.view = View::events,
                   .sort = QuerySort::count_desc,
                   .group_by = {{GroupDimension::property, "code"}}};
    const auto result = execute_query(capture, spec);
    check(result && result->matched_items == 4 && result->grouped_records == 5,
          "grouping merged distinct property types or dropped missing values");
    const auto report = render_markdown(capture, spec, *result);
    check(report && report->text.contains("| i64:8 | 2 | E1 |") &&
              report->text.contains("| u64:8 | 1 | E2 |") &&
              report->text.contains("| \"N/A\" | 1 | E3 |") &&
              report->text.contains("| N/A | 1 | E5 |"),
          "distinct keys must remain distinguishable in the report");
    QuerySpec distinct_spec{.limit = 1, .group_by = {{GroupDimension::event, {}}},
        .distinct_by = GroupField{GroupDimension::property, "code"},
        .sort_keys = {{GroupSortField::distinct_count, SortOrder::desc}},
        .metrics = {QueryMeasure::count, QueryMeasure::distinct_count, QueryMeasure::known_count,
                    QueryMeasure::missing_count}};
    const auto distinct_head = query_markdown(capture, distinct_spec);
    check(distinct_head && distinct_head->text.contains("| 4 | 3 | 4 | 0 | E1 |"),
          "distinct properties must preserve their types and ignore duplicates");
    distinct_spec.cursor = distinct_head->next_cursor;
    check(!distinct_spec.cursor.empty(), "distinct counts were not paginated");
    const auto distinct_tail = query_markdown(capture, distinct_spec);
    check(distinct_tail && distinct_tail->text.contains("| 1 | 0 | 0 | 1 | E5 |"),
          "a missing property must contribute only to the missing denominator");
    distinct_spec.distinct_by = GroupField{GroupDimension::cpu, {}};
    const auto incorrect_operand = execute_query(capture, distinct_spec);
    check(!incorrect_operand && incorrect_operand.error().starts_with("INVALID_CURSOR"),
          "a distinct cursor must preserve the field being counted");
    constexpr auto largest = std::numeric_limits<std::uint64_t>::max();
    check(coverage_threshold(largest, 10'000) == largest &&
              coverage_threshold(largest, 5'000) == largest / 2 + 1 &&
              coverage_share(largest / 2, largest) == 4'999 &&
              parse_coverage_percent("80.25%").value_or(0) == 8'025 &&
              !parse_coverage_percent("100.01") && !parse_coverage_percent("1.008"),
          "percentage arithmetic lost precision or accepted an invalid target");
    QuerySpec representative = spec;
    representative.coverage.target_bps = 6000;
    representative.limit = 1;
    const auto top = query_markdown(capture, representative);
    check(top && !top->next_cursor.empty() &&
              top->text.contains("Displayed share: 40.00% | Omitted share: 60.00%") &&
              top->text.contains("Coverage target 60.00%: more groups available"),
          "the first page must report its own share without claiming the target was reached");
    representative.cursor = top->next_cursor;
    const auto next = query_markdown(capture, representative);
    check(next && next->next_cursor.empty() &&
              next->text.contains("Coverage target 60.00%: reached | Weight through this page: 3 / 5"),
          "a paged coverage selection must stop at the smallest qualifying prefix");
    representative.coverage.min_percent_bps = 4000;
    const auto stale = execute_query(capture, representative);
    check(!stale && stale.error().starts_with("INVALID_CURSOR"),
          "coverage changes must invalidate an existing cursor");
    representative.cursor.clear();
    const auto cutoff = query_markdown(capture, representative);
    check(cutoff && cutoff->next_cursor.empty() &&
              cutoff->text.contains("unattainable with this selection policy"),
          "the target must be marked unattainable when the minimum excludes the tail");
    representative.sort = QuerySort::count_asc;
    check(!execute_query(capture, representative),
          "the coverage target must reject ordering that does not rank its measure");
    std::vector<Event> many;
    PropertyStore unique{.names = {"code"}};
    for (std::uint32_t index = 0; index <= 262'144; ++index) {
        unique.values.push_back({0, std::uint64_t{index}});
        many.push_back({.sequence = index + 1,
                        .time_ns = index,
                        .first_property = index,
                        .property_count = 1});
    }
    const CaptureSnapshot large({}, std::move(many), std::move(unique));
    spec.limit = 1;
    const auto exceeded = execute_query(large, spec);
    check(!exceeded && exceeded.error().starts_with("BUDGET_EXCEEDED"),
          "group quota must fail explicitly even for a small page");
    distinct_spec.cursor.clear();
    distinct_spec.distinct_by = GroupField{GroupDimension::property, "code"};
    const auto too_many_values = execute_query(large, distinct_spec);
    check(!too_many_values && too_many_values.error().contains("262144 distinct group values"),
          "the distinct aggregation must report its own quota independently of the page limit");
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
    const auto diagnosis = execute_query(capture, {.view = View::diagnose});
    check(diagnosis.has_value(), "CPU diagnosis failed");
    const auto cpu = std::ranges::find_if(diagnosis->items, [](const auto &item) {
        return std::get<DiagnosisRow>(item).rule == FindingRule::cpu_hotspot_share;
    });
    check(cpu != diagnosis->items.end(), "CPU diagnosis row is missing");
    const auto &row = std::get<DiagnosisRow>(*cpu);
    const auto *share = std::get_if<double>(&row.measurement);
    check(row.state == DiagnosisState::insufficient && row.summary.observations == 3 &&
              share && *share > 6666.0 && *share < 6667.0,
          "CPU diagnosis lost or rounded the measured share of the three samples");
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
    std::size_t stack_hint = 0;
    for (const auto sample : {0U, 1U, 2U, 3U, 4U, 3U, 3U, 2U, 7U, 1U}) {
        check(stacks.for_sample(sample, stack_hint) == stacks.for_sample(sample),
              "scan hint changed an out-of-order or missing stack result");
    }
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
    payload[12] = std::byte{0x06};
    payload[13] = std::byte{0x80};
    payload[14] = std::byte{0x05};
    for (const auto version : {2U, 4U}) {
        const auto decoded = decode_cswitch(payload, version);
        check(decoded.incoming == 0x201 && decoded.outgoing == 3 &&
                  decoded.wait_reason == 6 && decoded.outgoing_state == 5 &&
                  !decode_cswitch(std::span(payload).first(23), version).valid(),
              "CSwitch layout validation failed");
    }
    check(!decode_cswitch(payload, 1).valid(), "unknown CSwitch layout must stay unavailable");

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
    check(duration_rank(largest_count, 990) ==
              largest_count - largest_count / 100 - 1,
          "nearest-rank calculation overflowed");
    check(duration_rank(1001, 999) == 999 && duration_rank(1001, 900) == 900,
          "nearest rank at p90 or p99.9 is incorrect");
    DurationMoments upper(UINT64_MAX);
    upper.add(UINT64_MAX);
    upper.add(UINT64_MAX - 2);
    check(!upper.sum() && upper.variance() == 1.0,
          "duration sum wrapped or variance lost integer differences");
    DurationMoments zero(0);
    zero.add(0);
    check(zero.sum() == 0 && zero.mean() == 0.0 && zero.variance() == 0.0,
          "a measured zero duration must count as known");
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
    spec.sort = QuerySort::duration_desc;
    const auto ranked = query_markdown(capture, spec);
    check(ranked && !ranked->next_cursor.empty() &&
              ranked->text.contains("| 170 | 200 | 30 |") &&
              ranked->text.contains("total=50 | p50=20 | p95=30 | p99=30 | max=30"),
          "ready duration ranking changed the selected distribution");
    spec.cursor = ranked->next_cursor;
    const auto ranked_tail = query_markdown(capture, spec);
    check(ranked_tail && ranked_tail->next_cursor.empty() &&
              ranked_tail->text.contains("| 140 | 160 | 20 |"),
          "ready duration cursor skipped a wait or changed the ranking");
    spec.cursor.clear();
    spec.sort = QuerySort::native;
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

    const SchedulerInput cut{
        .seen = 2,
        .switches = {{{10, 1}, {12, 11, 5}, 0}, {{50, 3}, {11, 12}, 0}},
        .ready_seen = 2,
        .ready = {{{20, 2}, 11, 0}},
        .ready_budget = 0,
    };
    for (const auto backing : {EventBacking::memory, EventBacking::disk}) {
        const SchedulerIndex bounded(cut, LifetimeIndex{}, {}, backing);
        const auto pairs = bounded.blocked_intervals();
        check(pairs.size() == 1 && pairs.front().first == EventTime{10, 1} &&
                  pairs.front().last == EventTime{20, 2} && bounded.ready_intervals().empty(),
              "Verified blocked pair was dropped at the ready retention boundary");
    }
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
    put(10, 91, 10, 100, 1); // Completion without a matching start.
    const CaptureSnapshot capture({}, std::move(events), std::move(properties));
    const auto &disk_index = capture.disk();
    check(disk_index.candidates() == 13 && disk_index.undecoded() == 1 &&
              disk_index.operations().size() == 6 &&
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
    QuerySpec latency = spec;
    latency.metric = TimelineMetric::disk_read_ns;
    latency.filter.to_ns = 93;
    latency.filter.disk_device = 1;
    latency.bucket_ns = 100;
    latency.group_by = {{GroupDimension::device, {}}};
    latency.sort_keys = {{GroupSortField::p99, SortOrder::desc}};
    latency.metrics = {QueryMeasure::count, QueryMeasure::observed, QueryMeasure::p99};
    const auto ranked = execute_query(capture, latency);
    check(ranked && ranked->items.size() == 1, "disk latency timeline must expose one device group");
    const auto &bucket = std::get<TimelineRow>(ranked->items.front());
    check(bucket.records == 3 && bucket.observed == 1 && bucket.sum == 10 &&
              bucket.quantiles[*timeline_quantile(GroupSortField::p99)] == 10 &&
              bucket.group_disk_device == 1 && bucket.rank_request == 1 && bucket.rank_evidence == 2,
          "disk latency rank must expose a measured pair and use completion time");
    latency.metric = TimelineMetric::disk_write_ns;
    const auto unavailable = execute_query(capture, latency);
    check(!unavailable && unavailable.error().starts_with("VIEW_UNAVAILABLE"),
          "unpaired writes must not advertise timeline latency");
    latency.metric = TimelineMetric::disk_flush_ns;
    const auto flush = execute_query(capture, latency);
    check(flush && flush->items.size() == 1 && std::get<TimelineRow>(flush->items[0]).sum == 10,
          "flush latency must be independent of transferred bytes");
    latency.view = View::disk_io;
    latency.metric.reset();
    latency.group_by.clear();
    latency.sort_keys.clear();
    latency.metrics.clear();
    latency.bucket_ns.reset();
    latency.filter.disk_operation = DiskOperationKind::flush;
    latency.sort = QuerySort::duration_desc;
    const auto detail = execute_query(capture, latency);
    check(detail && detail->selected_operations == 1,
          "disk operation and device filters must preserve the detail scope");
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
                  .filter = {.file_operation = FileOperationKind::read, .path = "READ.TXT"},
                  .limit = 1,
                  .sort = QuerySort::duration_desc});
    check(ranked && !ranked->items.empty() &&
              std::get<FileOperation>(ranked->items.front()).started.sequence ==
                  2,
          "file path and operation must apply before ranking by duration");
    const auto grouped = execute_query(
        capture, {.view = View::file_io,
                  .filter = {.from_ns = 20, .to_ns = 50, .file_operation = FileOperationKind::read},
                  .limit = 1,
                  .sort = QuerySort::bytes_desc,
                  .group_by = {{GroupDimension::path, {}}}});
    check(grouped && grouped->matched_items == 2 &&
              grouped->selected_operations == 2 && grouped->items.size() == 1,
          "file I/O aggregation must count groups before pagination");
    const auto &bucket = std::get<GroupRow>(grouped->items.front());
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

    CaptureInput sync_input{};
    sync_input.metadata.duration_ns = 81;
    sync_input.files.paths = {"disk\\Sync.txt"};
    auto &sync_records = sync_input.files.records;
    sync_records.push_back({.time = {10, 1}, .key = 100, .path = 1, .opcode = 32});
    for (const auto pointers : {4U, 8U}) {
        for (const auto version : {std::uint8_t{2}, std::uint8_t{3}}) {
            const bool v2 = version == 2;
            std::array<std::byte, 32> flush{};
            const auto length = (v2 ? 4 : 3) * pointers + (v2 ? 0 : 4);
            const auto object_at = (v2 ? 2 : 1) * pointers;
            const auto id = sync_records.size() + 1;
            flush[0] = static_cast<std::byte>(id);
            flush[object_at] = std::byte{50};
            flush[object_at + pointers] = std::byte{100};
            flush[v2 ? pointers : 3 * pointers] = std::byte{7};
            const Event start{.sequence = id, .time_ns = id * 5 + 10,
                              .version = version, .opcode = 73};
            const auto bytes = std::span(flush).first(length);
            const auto request = decode_file_record(start, bytes, pointers, path);
            check(request.is_request() && request.key == id && request.object == 50 &&
                      request.extra == 100 && request.tid == 7 &&
                      !decode_file_record(start, bytes.first(length - 1), pointers, path).is_request(),
                  "FileIo flush must validate and decode each layout");
            sync_records.push_back(request);
            const bool failure = id == 8;
            sync_records.push_back({.time = {start.time_ns + 7, id + 1}, .key = id,
                                    .value = failure ? 0xc0000001 : 0U, .opcode = 76});
        }
    }
    sync_records.push_back({.time = {65, 10}, .key = 11, .object = 50, .opcode = 73});
    sync_records.push_back({.time = {72, 11}, .key = 11, .opcode = 76});
    sync_input.files.requests = 4;
    sync_input.files.seen = sync_records.size();
    const CaptureSnapshot sync_capture(std::move(sync_input));
    const auto sync = query_markdown(sync_capture, {.view = View::file_io,
        .filter = {.file_operation = FileOperationKind::sync, .path = "Sync.txt"}});
    check(sync && sync->returned == 4 && sync->text.contains("| Sync | N/A | N/A |") &&
              sync->text.contains("0xc0000001"),
          "ETW sync must expose status and name evidence without byte counts or legacy rows");
    const auto sync_timeline = execute_query(sync_capture, {.view = View::timeline,
        .bucket_ns = 100, .metric = TimelineMetric::file_sync_ns,
        .sort_keys = {{GroupSortField::p99, SortOrder::desc}}});
    check(sync_timeline && sync_timeline->items.size() == 1 &&
              std::get<TimelineRow>(sync_timeline->items.front()).observed == 4 &&
              std::get<TimelineRow>(sync_timeline->items.front()).sum == 28 &&
              std::get<TimelineRow>(sync_timeline->items.front()).rank_request == 8 &&
              std::get<TimelineRow>(sync_timeline->items.front()).rank_evidence == 9,
          "ETW sync timeline rank must retain paired events");

    CaptureInput aliases{};
    aliases.metadata.duration_ns = 100;
    aliases.files.paths = {"disk\\second.lsrec", "disk\\second.lsrec", "disk\\second.lsrec.tmp"};
    for (const auto id : {1U, 2U, 3U}) {
        const auto time = static_cast<std::uint64_t>(id * 10);
        aliases.files.records.push_back({.time = {time, time}, .key = id, .path = id, .opcode = 32});
        aliases.files.records.push_back({.time = {time + 1, time + 1}, .key = 100 + id,
                                         .extra = id, .value = 1, .opcode = 73});
        aliases.files.records.push_back({.time = {time + 2, time + 2}, .key = 100 + id, .opcode = 76});
    }
    aliases.files.requests = 3;
    aliases.files.seen = aliases.files.records.size();
    const CaptureSnapshot alias_capture(std::move(aliases));
    const auto alias_timeline = execute_query(alias_capture, {.view = View::timeline,
        .filter = {.path = "second.lsrec"}, .bucket_ns = 100, .metric = TimelineMetric::file_sync_ns,
        .group_by = {{GroupDimension::path, {}}}, .sort_keys = {{GroupSortField::count, SortOrder::desc}}});
    check(alias_timeline && alias_timeline->items.size() == 2 &&
              std::get<TimelineRow>(alias_timeline->items.front()).records == 2 &&
              std::get<TimelineRow>(alias_timeline->items.front()).group_path == "disk\\second.lsrec",
          "Repeated ETW names must share a group while suffixes retain separate groups");
    const auto exact = execute_query(alias_capture, {.view = View::file_io,
        .filter = {.file_operation = FileOperationKind::sync, .path = "SECOND",
                   .path_exact = "disk\\second.lsrec"}});
    check(exact && exact->selected_operations == 2,
          "Exact ETW path must constrain the file selection without a duration sort");
}

void test_group_sort_keys() {
    using namespace etl2md;
    const CaptureSnapshot capture({}, std::vector<Event>{});
    QuerySpec spec{.view = View::file_io,
                   .limit = 4,
                   .group_by = {{GroupDimension::cpu, {}}},
                   .sort_keys = {{GroupSortField::p99, SortOrder::asc},
                                 {GroupSortField::count, SortOrder::desc}}};
    const auto page = [&](std::size_t offset) {
        Groups groups;
        for (std::uint64_t id = 0; id < 70; ++id) {
            GroupKey key{};
            key[0] = id;
            for (std::uint64_t n = 0; n <= id % 3; ++n) {
                check(groups.add(key, {.evidence = id * 3 + n + 1,
                                       .elapsed = id < 65 ? std::optional{id % 5}
                                                          : std::nullopt}).has_value(),
                      "cannot create group ranking fixture");
            }
        }
        QueryResult result{};
        result.offset = offset;
        check(groups.page(capture, spec, result, {}).has_value(),
              "group rank query failed");
        return result;
    };
    std::vector<std::uint64_t> expected;
    for (std::uint64_t latency = 0; latency <= 5; ++latency) {
        for (std::uint64_t count : {3, 2, 1}) {
            for (std::uint64_t key = 0; key < 70; ++key) {
                if ((key < 65 ? key % 5 : 5) == latency && key % 3 + 1 == count) {
                    expected.push_back(key);
                }
            }
        }
    }
    for (const auto offset : {0uz, 6uz, 65uz}) {
        const auto result = page(offset);
        std::uint64_t prefix = 0;
        for (const auto id : std::span(expected).first(offset)) {
            prefix += id % 3 + 1;
        }
        check(result.matched_items == expected.size() &&
                  result.group_coverage.prefix_weight == prefix &&
                  result.items.size() == spec.limit,
              "partial and full ranks must preserve pagination coverage");
        for (std::size_t i = 0; i < result.items.size(); ++i) {
            const auto &row = std::get<GroupRow>(result.items[i]);
            check(row.label == std::to_string(expected[offset + i]),
                  "group sort changed the tie order or unknown placement");
        }
    }
}

void test_compare() {
    using namespace etl2md;
    CompareRow extreme{"counter", CompareValue{UINT64_MAX}, CompareValue{0}};
    const auto exact = compare_numbers(extreme, CompareSpec{}, ComparePlan{});
    check(exact.delta && exact.delta->magnitude == UINT64_MAX && exact.delta->negative &&
              exact.status == "removed" && exact.delta_percent == -100,
          "comparison truncated an absolute delta outside signed 64 bits");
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
                  "| 2 | 1 | -1 | -50% | changed | 0.5 | 1 | 1 | 0 | 0% | E10 | E10 |"),
          "comparison failed to align ASLR or normalize work by side");
    spec.cursor = first->next_cursor;
    const auto remainder = compare_markdown(baseline, candidate, spec);
    check(remainder && remainder->returned == 1 &&
              remainder->text.contains("| 1 | 0 | -1 | -100% | removed |"),
          "comparison pagination or removed groups changed");
    check(!compare_markdown(candidate, baseline, spec),
          "swapping comparison sides accepted the old cursor");
    spec.sort = CompareSort::delta_desc;
    check(!compare_markdown(baseline, candidate, spec),
          "a different hotspot order accepted the old cursor");
    spec.cursor.clear();
    const auto increases = prepare_compare(baseline, candidate, spec, {});
    check(increases && increases->rows.size() == 3 &&
              increases->rows.front().name.contains("+0x20") &&
              increases->rows[1].name.contains("+0x10"),
          "descending delta did not prioritize increases or preserve the cost tiebreaker");
    spec.sort = CompareSort::delta_asc;
    const auto decreases = prepare_compare(baseline, candidate, spec, {});
    check(decreases && decreases->rows.front().name.contains("+0x10") &&
              decreases->rows.back().name.contains("+0x20"),
          "ascending delta did not prioritize decreases");
    spec.sort.reset();
    spec.cursor = first->next_cursor;
    spec.window = CompareWindow::independent;
    check(!compare_markdown(baseline, candidate, spec),
          "changing normalization windows accepted the old cursor");
    spec.cursor.clear();
    const auto independent_page = compare_markdown(baseline, candidate, spec);
    check(independent_page && !independent_page->next_cursor.empty(), "independent comparison lost pagination");
    spec.cursor = independent_page->next_cursor;
    spec.candidate_from_ns = 10;
    check(!compare_markdown(baseline, candidate, spec), "a different side-specific window accepted the old cursor");
    spec.candidate_from_ns.reset();
    spec.window = CompareWindow::common;
    spec.cursor.clear();
    const auto new_build = trace(0x7000, 12, 2, 80, {0x10});
    spec.limit = 10;
    const auto changed_build = compare_markdown(baseline, new_build, spec);
    check(changed_build && changed_build->returned == 3 &&
              changed_build->text.contains("| 0 | 1 | 1 | N/A | new |") &&
              changed_build->text.contains("| 2 | 0 | -2 | -100% | removed |"),
          "identical RVAs from different PE builds were merged");
    spec.sort = CompareSort::absolute_delta_asc;
    const auto modest_changes = prepare_compare(baseline, new_build, spec, {});
    check(modest_changes && modest_changes->rows.size() == 3 &&
              modest_changes->rows.back().baseline.number == 2 &&
              modest_changes->rows.back().candidate.number == 0,
          "ascending absolute delta placed the largest reduction before smaller changes");
    spec.sort.reset();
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
    spec.window = CompareWindow::independent;
    spec.metric = TimelineMetric::events;
    const auto independent = compare_markdown(baseline, candidate, spec);
    check(independent && independent->returned == 1 &&
              independent->text.contains("Baseline window (ns): [0, 100)") &&
              independent->text.contains("Candidate window (ns): [0, 80)") &&
              independent->text.contains("| changed | 0.5 | 40000000 | 25000000 | -15000000 |"),
          "independent windows used a shared duration for normalized rates");
    spec.filter.from_ns = 10;
    spec.filter.to_ns = 15;
    spec.baseline_from_ns = 11;
    spec.baseline_to_ns = 14;
    const auto aligned = compare_markdown(baseline, candidate, spec);
    check(aligned && aligned->text.contains("Baseline window (ns): [11, 14) | Duration (ns): 3") &&
              aligned->text.contains("Candidate window (ns): [10, 15) | Duration (ns): 5") &&
              aligned->text.contains("| Timed events | 3 (3/3 observed) | 2 (2/2 observed) | -1 |") &&
              aligned->text.contains("| 1000000000 | 400000000 | -600000000 |"),
          "side-specific bounds lost their precedence or rate denominator");
    spec.window = CompareWindow::common;
    check(!compare_markdown(baseline, candidate, spec), "common window accepted an override for one side");
    spec.window = CompareWindow::independent;
    spec.max_bytes = 100;
    check(!compare_markdown(baseline, candidate, spec),
          "comparison ignored the Markdown budget");

    const auto sync_trace = [](std::array<unsigned, 3> durations) {
        CaptureInput input{};
        input.metadata.duration_ns = 100;
        constexpr std::array<std::uint64_t, 4> starts{8, 18, 36, 39};
        for (std::size_t i = 0; i < starts.size(); ++i) {
            input.files.records.push_back({.time = {starts[i], 0}, .key = i + 1,
                                           .value = 1, .opcode = 73});
            if (i < durations.size()) {
                input.files.records.push_back({.time = {starts[i] + durations[i], 0},
                                               .key = i + 1, .opcode = 76});
            }
        }
        std::ranges::sort(input.files.records, {}, &FileRecord::time);
        std::uint64_t sequence = 0;
        for (auto &record : input.files.records) {
            record.time.sequence = ++sequence;
        }
        input.files.seen = sequence;
        input.files.requests = starts.size();
        return CaptureSnapshot(std::move(input));
    };
    const auto sync_baseline = sync_trace({2, 8, 20});
    const auto sync_candidate = sync_trace({3, 5, 50});
    CompareSpec sync_spec{.metric = TimelineMetric::file_sync_ns, .percentile = GroupSortField::p50,
                          .filter = {.from_ns = 7, .to_ns = 40}};
    const auto p50 = compare_markdown(sync_baseline, sync_candidate, sync_spec);
    check(p50 && p50->text.contains("| file.sync.ns p50 (ns) | 8 (3/4 observed) | 5 (3/4 observed) | -3 |") &&
              p50->text.contains("E3, E4"),
          "comparison P50 must use the whole unaligned window and the selected request pair");
    sync_spec.percentile = GroupSortField::p99;
    const auto p99 = compare_markdown(sync_baseline, sync_candidate, sync_spec);
    check(p99 && p99->text.contains("| file.sync.ns p99 (ns) | 20 (3/4 observed) | 50 (3/4 observed) | 30 |"),
          "comparison P99 must include requests whose completion lies outside the window");
    sync_spec.metric = TimelineMetric::events;
    check(!compare_markdown(sync_baseline, sync_candidate, sync_spec),
          "comparison accepted a latency percentile for event counts");
}

void test_gpu_render_timeline() {
    using namespace etl2md;
    constexpr ProviderId dxgkrnl{0x80, 0x2e, 0xc4, 0x5a, 0x1e, 0x99, 0x4b, 0x83,
                                 0x99, 0x20, 0x87, 0xc9, 0x82, 0x77, 0xba, 0x9d};
    PropertyStore props{.names = {"hContext", "SubmitSequence", "ulQueueSubmitSequence",
                                 "PacketType", "hQueuePacketContext", "uliSubmissionId",
                                 "uliCompletionId", "InterruptType"}};
    std::vector<Event> events;
    const auto add = [&](unsigned time, std::uint32_t pid, std::uint16_t id, std::uint8_t opcode,
                         std::initializer_list<Property> values) {
        Event event{.sequence = events.size() + 1, .time_ns = time, .provider = dxgkrnl,
                    .header_pid = pid, .event_id = id, .version = 1, .opcode = opcode};
        event.first_property = static_cast<std::uint32_t>(props.values.size());
        event.property_count = static_cast<std::uint16_t>(values.size());
        props.values.insert(props.values.end(), values);
        events.push_back(event);
    };
    using U = std::uint64_t;
    add(1, 7, 178, 1, {{0, U(100)}, {1, U(9)}, {3, U(0)}});
    add(2, 4, 175, 1, {{0, U(200)}, {2, U(9)}, {3, U(0)}, {4, U(100)}, {5, U(300)}});
    add(5, 4, 177, 0, {{0, U(200)}, {2, U(9)}, {3, U(0)}, {6, U(300)}, {7, U(1)}});
    add(6, 4, 180, 2, {{0, U(100)}, {1, U(9)}, {3, U(0)}});
    add(7, 4, 175, 1, {{0, U(200)}, {2, U(9)}, {3, U(0)}, {4, U(100)}, {5, U(301)}});
    add(8, 4, 177, 0, {{0, U(200)}, {2, U(9)}, {3, U(0)}, {6, U(301)}, {7, U(1)}});
    add(9, 8, 178, 1, {{0, U(100)}, {1, U(10)}, {3, U(0)}});
    add(10, 4, 175, 1, {{0, U(200)}, {2, U(10)}, {3, U(0)}, {4, U(100)}, {5, U(302)}});
    add(12, 4, 177, 0, {{0, U(200)}, {2, U(10)}, {3, U(0)}, {6, U(302)}, {7, U(2)}});
    add(10, 7, 178, 1, {{0, U(100)}, {1, U(20)}, {3, U(0)}});
    add(11, 4, 175, 1, {{0, U(200)}, {2, U(20)}, {3, U(0)}, {4, U(100)}, {5, U(303)}});
    add(18, 4, 177, 0, {{0, U(200)}, {2, U(20)}, {3, U(0)}, {6, U(303)}, {7, U(1)}});
    add(11, 7, 178, 1, {{0, U(101)}, {1, U(21)}, {3, U(0)}});
    add(13, 4, 175, 1, {{0, U(201)}, {2, U(21)}, {3, U(0)}, {4, U(101)}, {5, U(304)}});
    add(19, 4, 177, 0, {{0, U(201)}, {2, U(21)}, {3, U(0)}, {6, U(304)}, {7, U(1)}});
    add(19, 7, 178, 1, {{0, U(101)}, {1, U(22)}, {3, U(0)}});
    add(20, 4, 175, 1, {{0, U(201)}, {2, U(22)}, {3, U(0)}, {4, U(101)}, {5, U(305)}});
    add(22, 4, 177, 0, {{0, U(201)}, {2, U(22)}, {3, U(0)}, {6, U(305)}, {7, U(1)}});
    const CaptureSnapshot capture({.duration_ns = 24}, std::move(events), std::move(props));
    const auto &coverage = capture.gpu_render().coverage();
    check(coverage.completions == 5 && coverage.paired == 5 && coverage.unattributed == 1,
          "GPU packet coverage mixed preemption with completion or reused a retired submission");
    QuerySpec spec{.view = View::timeline, .filter = {.from_ns = 5, .to_ns = 6, .header_pid = 7},
                   .limit = 4, .bucket_ns = 20, .metric = TimelineMetric::dxgkrnl_render_dma_ns};
    spec.group_by = {{GroupDimension::property, "hContext"}};
    spec.metrics = {QueryMeasure::observed, QueryMeasure::p99};
    spec.sort_keys = {{GroupSortField::p99, SortOrder::desc}};
    const auto result = execute_query(capture, spec);
    check(result && result->items.size() == 1, "GPU rendering was attributed to the wrong header PID");
    const auto &row = std::get<TimelineRow>(result->items[0]);
    check(row.observed == 1 && row.sum == 3 && row.rank_submission == 1 &&
          row.rank_request == 2 && row.rank_evidence == 3 && row.group_gpu_context == 100,
          "GPU packet duration or evidence used the queue timestamp or interrupt context");

    CompareSpec dma{};
    dma.metric = TimelineMetric::dxgkrnl_render_dma_ns;
    dma.percentile = GroupSortField::p99;
    dma.window = CompareWindow::independent;
    dma.baseline_to_ns = 20;
    dma.candidate_from_ns = 12;
    dma.baseline_header_pid = dma.candidate_header_pid = 7;
    dma.baseline_gpu_context = 100;
    dma.candidate_gpu_context = 101;
    const auto compared = compare_markdown(capture, capture, dma);
    check(compared && compared->text.contains("| dxgkrnl.dma.render.ns p99 (ns) | 7 (2/2 observed) | 6 (2/2 observed) | -1 |") &&
          compared->text.contains("| E10, E11, E12 | E13, E14, E15 |"),
          "GPU comparison did not preserve the submission scope or all three evidence events");
    auto active = dma;
    active.metric = TimelineMetric::dxgkrnl_render_active_ns;
    check(!compare_markdown(capture, capture, active), "GPU active time accepted a packet percentile");
    active.percentile.reset();
    active.candidate_gpu_context = 100;
    active.candidate_from_ns = 13;
    active.candidate_to_ns = 18;
    const auto active_comparison = compare_markdown(capture, capture, active);
    check(active_comparison.has_value(), "GPU activity comparison failed to build a report");
    check(active_comparison->text.contains("| Observed DXGK render active time (ns) | 10 (2/2 observed) | 5 (1/1 observed) | -5 |") &&
          active_comparison->text.contains("| Baseline active (%) | Candidate active (%) | Active delta (pp) |") &&
          active_comparison->text.contains("| 50 | 100 | 50 | E2, E12 | E11, E12 |"),
          active_comparison->text.c_str());
    active.candidate_header_pid = 8;
    const auto no_activity = compare_markdown(capture, capture, active);
    check(no_activity && no_activity->text.contains("| 50 | N/A | N/A | E2, E12 | N/A |"),
          "GPU activity comparison treated missing attributed intervals as measured zero");
    dma.candidate_header_pid = 8;
    const auto no_measurements = compare_markdown(capture, capture, dma);
    check(no_measurements && no_measurements->text.contains("| 7 (2/2 observed) | N/A | N/A |"),
          "GPU comparison invented a value for an unmatched submission PID");
    dma.candidate_gpu_context.reset();
    check(!compare_markdown(capture, capture, dma), "GPU comparison accepted an unscoped candidate");

    spec.metric = TimelineMetric::dxgkrnl_render_active_ns;
    spec.filter.from_ns = 12;
    spec.filter.to_ns = 24;
    spec.bucket_ns = 10;
    spec.group_by.clear();
    spec.metrics = {QueryMeasure::sum, QueryMeasure::active_percent};
    spec.sort_keys = {{GroupSortField::active_percent, SortOrder::desc}};
    const auto occupied = query_markdown(capture, spec);
    check(occupied && occupied->text.contains("| 12 | 20 | 7 | 87.5 | E11 |") &&
          occupied->text.contains("| 20 | 24 | 2 | 50 | E17 |"),
          "GPU active percentages double-counted overlap or used unclipped bucket widths");

    spec.metrics = {QueryMeasure::active_percent};
    const auto active_only = query_markdown(capture, spec);
    check(active_only && active_only->text.contains("| Observed active (%) | sum (ns) | Evidence |") &&
          active_only->text.contains("| 12 | 20 | 87.5 | 7 | E11 |"),
          "GPU active percentage must include the observed active time");

    spec.filter.from_ns = 12;
    spec.filter.to_ns = 15;
    const auto crossing = execute_query(capture, spec);
    check(crossing && std::get<TimelineRow>(crossing->items.front()).sum == 3,
          "GPU active time lost packets whose completions are later than the window");
}

void test_present_timeline() {
    using namespace etl2md;
    constexpr ProviderId dxgi{0xca, 0x11, 0xc0, 0x36, 0x01, 0x02, 0x4a, 0x2d,
                              0xa6, 0xad, 0xf0, 0x3c, 0xfe, 0xd5, 0xd3, 0xc9};
    std::vector<Event> events;
    PropertyStore properties{.names = {"pIDXGISwapChain", "Flags"}};
    const auto present = [&](std::uint64_t time, std::uint32_t pid,
                             std::uint64_t chain, std::uint64_t flags = 0) {
        const auto first = static_cast<std::uint32_t>(properties.values.size());
        if (chain) {
            properties.values.push_back({0, chain});
            properties.values.push_back({1, flags});
        }
        Event event{.sequence = events.size() + 1, .time_ns = time, .provider = dxgi,
                    .header_pid = pid, .event_id = 42, .opcode = 1};
        event.first_property = first;
        event.property_count = chain ? 2 : 0;
        events.push_back(event);
    };
    present(1, 7, 100);
    present(2, 7, 101);
    present(3, 8, 100);
    present(4, 7, 100, 1);
    present(5, 7, 100);
    present(6, 7, 101);
    present(7, 8, 100);
    present(10, 8, 100);
    present(11, 7, 0);
    present(12, 7, 100);
    present(13, 8, 100);
    present(14, 7, 100);
    present(15, 8, 100);
    const CaptureSnapshot capture({.duration_ns = 20}, std::move(events), std::move(properties), {
        {.time = {0, 100}, .process_key = 1, .pid = 8, .transition = Transition::start},
        {.time = {8, 101}, .process_key = 1, .pid = 8, .transition = Transition::end},
        {.time = {9, 102}, .process_key = 2, .pid = 8, .transition = Transition::start},
    });
    const auto &coverage = capture.presents().coverage();
    check(coverage.starts == 13 && coverage.intervals == 6 && coverage.tests == 1 &&
          coverage.unusable == 1 && coverage.unverified_intervals == 3,
          "DXGI coverage did not isolate tests, missing properties or process lifetimes");
    QuerySpec spec{.view = View::timeline, .filter = {.from_ns = 5, .to_ns = 15, .header_pid = 7},
                   .limit = 6, .bucket_ns = 20, .metric = TimelineMetric::dxgi_present_interval_ns};
    spec.group_by = {{GroupDimension::property, "pIDXGISwapChain"}};
    spec.metrics = {QueryMeasure::count, QueryMeasure::observed, QueryMeasure::p99};
    spec.sort_keys = {{GroupSortField::p99, SortOrder::desc}, {GroupSortField::count, SortOrder::desc}};
    const auto page = query_markdown(capture, spec);
    check(page && page->text.contains("| 5 | 15 | u64:100 | 3 | 2 | 4 | E1 | E5 |"),
          "DXGI pairs mixed swap chains, crossed a missing record or lost the previous event across the window");
    spec.filter.header_pid = 8;
    const auto other = query_markdown(capture, spec);
    check(other && other->text.contains("| 5 | 15 | u64:100 | 3 | 2 | 4 | E3 | E7 |"),
          "DXGI pairs crossed a PID reuse or included the right window boundary");

    CompareSpec compare;
    compare.metric = TimelineMetric::dxgi_present_interval_ns;
    compare.percentile = GroupSortField::p99;
    compare.filter.from_ns = 5;
    compare.filter.to_ns = 15;
    compare.baseline_header_pid = 7;
    compare.candidate_header_pid = 8;
    compare.baseline_swap_chain = 101;
    compare.candidate_swap_chain = 100;
    const auto comparison = prepare_compare(capture, capture, compare, {});
    check(comparison && comparison->rows.size() == 1, "DXGI comparison could not scope both selections");
    const auto &row = comparison->rows.front();
    check(row.baseline.number == 4 && row.baseline.observations == 1 && row.baseline.measured == 1 &&
          row.baseline.first == 2 && row.baseline.last == 6 &&
          row.candidate.number == 4 && row.candidate.observations == 3 && row.candidate.measured == 2 &&
          row.candidate.first == 3 && row.candidate.last == 7,
          "DXGI comparison combined swap chains, mixed lifetimes or lost evidence outside the left boundary");
    compare.candidate_header_pid.reset();
    check(!prepare_compare(capture, capture, compare, {}), "DXGI comparison accepted a missing PID");

    QuerySpec finding{.view = View::findings, .filter = {.from_ns = 5, .to_ns = 15, .header_pid = 7},
                      .limit = 5};
    finding.rule = FindingRule::dxgi_present_spike;
    finding.threshold = 4;
    finding.min_samples = 2;
    const auto spikes = execute_query(capture, finding);
    check(spikes && spikes->matched_items == 1 && spikes->findings &&
          spikes->findings->observations == 3 && spikes->findings->below_minimum == 1,
          "DXGI spike minimum used all chains instead of the selected swap-chain denominator");
    const auto &spike = std::get<PresentFinding>(spikes->items.front());
    check(spike.first == EventTime{1, 1} && spike.last == EventTime{5, 5} &&
          spike.observations == 2 && spike.swap_chain == 100 && spike.pid == 7,
          "DXGI spike finding lost cross-window evidence or the inclusive threshold");
    finding.min_samples = 3;
    const auto insufficient = execute_query(capture, finding);
    check(insufficient && insufficient->matched_items == 0 && insufficient->findings->below_minimum == 2,
          "DXGI spike finding reported an interval below its observation minimum");

    finding.rule = FindingRule::dxgi_relative_spike;
    finding.threshold = 20'000;
    finding.min_samples = 2;
    const auto relative = execute_query(capture, finding);
    check(relative && relative->matched_items == 1 && relative->findings->observations == 3 &&
          relative->findings->below_minimum == 1, "DXGI relative spike changed pairing or used a shared median");
    const auto &relative_spike = std::get<PresentFinding>(relative->items.front());
    check(relative_spike.median_ns == 2 && relative_spike.relative_threshold_ns == 4 &&
          relative_spike.first == EventTime{1, 1} && relative_spike.last == EventTime{5, 5},
          "DXGI relative spike lost the inclusive threshold or cross-window evidence");
    finding.threshold = 20'001;
    const auto rounded = execute_query(capture, finding);
    check(rounded && rounded->matched_items == 0 && rounded->relative_present_peak &&
          rounded->relative_present_peak->relative_threshold_ns == 5 &&
          rounded->relative_present_peak->last == EventTime{5, 5},
          "DXGI relative spike rounded the required interval down or lost the measured peak");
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
    input.scheduler.seen = 5;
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
    auto aligned = spec;
    aligned.bucket_alignment = TimelineAlignment::selection;
    check(!execute_query(capture, aligned), "timeline alignment changed without invalidating its cursor");
    aligned.cursor.clear();
    const auto selected = query_markdown(capture, aligned);
    check(selected && selected->text.contains("Bucket origin (ns): 7") &&
              selected->text.contains("| 7 | 17 | 1 |") && selected->text.contains("| 17 | 27 | 2 |") &&
              !selected->next_cursor.empty(), "selection alignment did not start at the requested time");
    aligned.cursor = selected->next_cursor;
    const auto selected_next = query_markdown(capture, aligned);
    check(selected_next && selected_next->text.contains("| 27 | 37 | 0 |") &&
              selected_next->text.contains("| 37 | 41 | 1 |") && selected_next->next_cursor.empty(),
          "selection-aligned timeline changed boundaries between pages");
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
    spec.bucket_ns = 10;
    spec.limit = 1;
    spec.sort_keys = {{GroupSortField::rate, SortOrder::desc},
                      {GroupSortField::count, SortOrder::desc}};
    const auto top_rate = query_markdown(capture, spec);
    check(top_rate && top_rate->text.contains("| 40 | 41 | 1 | 1 | 1 |") &&
              !top_rate->next_cursor.empty(),
          "rate did not rank using the actual width of a clipped bucket");
    spec.cursor = top_rate->next_cursor;
    const auto next_rate = query_markdown(capture, spec);
    check(next_rate && next_rate->text.contains("| 10 | 20 | 2 | 2 | 2 |"),
          "ranked timeline cursor lost the next bucket");
    spec.sort_keys.front().order = SortOrder::asc;
    check(!execute_query(capture, spec), "timeline direction changed without invalidating cursor");
    spec.sort_keys.clear();
    spec.cursor.clear();
    spec.limit = 10;
    spec.group_by = {{GroupDimension::cpu, {}}};
    const auto by_cpu = execute_query(capture, spec);
    check(by_cpu && by_cpu->matched_items == 4 && by_cpu->items.size() == 4 &&
              std::get<TimelineRow>(by_cpu->items[0]).start == 10 &&
              std::get<TimelineRow>(by_cpu->items[0]).group_cpu == 0 &&
              std::get<TimelineRow>(by_cpu->items[1]).start == 10 &&
              std::get<TimelineRow>(by_cpu->items[1]).group_cpu == 1 &&
              std::get<TimelineRow>(by_cpu->items[0]).records == 1,
          "grouped timeline lost populated CPU groups or fabricated empty groups");
    spec.group_by = {{GroupDimension::time_bucket, {}}};
    check(!execute_query(capture, spec), "timeline accepted its implicit time bucket twice");
    spec.group_by.clear();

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
    spec.group_by = {{GroupDimension::cpu, {}}};
    const auto intersections = execute_query(capture, spec);
    check(intersections && intersections->matched_items == 5 &&
              std::get<TimelineRow>(intersections->items[3]).group_cpu == 0 &&
              std::get<TimelineRow>(intersections->items[3]).sum == 10,
          "grouped scheduler timeline missed a bucket crossed by a running interval");
    spec.group_by.clear();
    spec.metric = TimelineMetric::ready_ns;
    plan = execute_query(capture, spec);
    check(plan && std::get<TimelineRow>(plan->items[1]).observed == 0 &&
              std::get<TimelineRow>(plan->items[2]).sum == 9 &&
              std::get<TimelineRow>(plan->items[2]).first_evidence == 2,
          "ready interval used the wrong timestamp or duration");
    spec.sort = QuerySort::p99_desc;
    spec.limit = 1;
    plan = execute_query(capture, spec);
    const auto p99_index =
        std::ranges::find(timeline_quantile_ranks, 990) -
        timeline_quantile_ranks.begin();
    check(plan && std::get<TimelineRow>(plan->items.front()).start == 20 &&
              std::get<TimelineRow>(plan->items.front()).quantiles[p99_index] == 9 &&
              std::get<TimelineRow>(plan->items.front()).rank_evidence == 4,
          "ready timeline rank must choose the P99 over the whole window");
    spec.sort = QuerySort::native;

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

    QuerySpec retention{.view = View::timeline,
                        .filter = {.from_ns = 44, .to_ns = 49, .tid = 11},
                        .bucket_ns = 1, .metric = TimelineMetric::scheduled_ns,
                        .sort_keys = {{GroupSortField::count, SortOrder::asc}},
                        .metrics = {QueryMeasure::count, QueryMeasure::observed, QueryMeasure::sum}};
    const auto retained = query_markdown(capture, retention);
    check(retained && retained->text.contains("Scheduler retention limit (ns): 45") &&
              retained->text.contains("| 45 | 46 | 0 | 0 | N/A |") &&
              retained->text.contains("| 44 | 45 | 1 | 1 | 1 |") &&
              retained->text.contains("| 46 | 47 | N/A | N/A | N/A |") &&
              retained->text.find("| 44 | 45 |") < retained->text.find("| 46 | 47 |"),
          "Unretained timeline windows must remain unknown and rank after measured counts");
    retention.histogram_bounds = {0, 1, UINT64_MAX};
    const auto histogram = query_markdown(capture, retention);
    check(histogram && histogram->text.contains("| 44 | 45 | 1 | 1 | 1 | 0 / 1 / 0 / 0 |") &&
              histogram->text.contains("| 45 | 46 | 0 | 0 | N/A | 0 / 0 / 0 / 0 |") &&
              histogram->text.contains("| 46 | 47 | N/A | N/A | N/A | N/A |"),
          "histogram must distinguish inclusive bounds, empty buckets and unavailable observations");
    retention.limit = 1;
    const auto histogram_page = query_markdown(capture, retention);
    check(histogram_page && !histogram_page->next_cursor.empty(), "histogram pagination must return a cursor");
    retention.cursor = histogram_page->next_cursor;
    check(execute_query(capture, retention).has_value(), "histogram cursor must resume with its original bounds");
    retention.histogram_bounds[1] = 2;
    check(!execute_query(capture, retention), "histogram bounds changed without invalidating the cursor");
    bounded.filter.from_ns.reset();
    bounded.bucket_ns = 1;
    check(!execute_query(edge, bounded),
          "unbounded number of timeline buckets accepted");
}

void test_windows_memory_timeline() {
    using namespace etl2md;
    constexpr ProviderId provider{0xd1, 0xd9, 0x3e, 0xf7, 0xe1, 0xf2, 0x4f, 0x45,
                                  0x99, 0x43, 0x03, 0xd2, 0x45, 0xfe, 0x6c, 0x00};
    PropertyStore properties{
        .names = {process_memory_property(7, "WorkingSetPageCount"),
                  process_memory_property(8, "WorkingSetPageCount")},
        .values = {{0, std::uint64_t{8}}, {0, std::uint64_t{0}},
                   {1, std::uint64_t{999}}, {0, std::uint64_t{40}}}};
    std::vector<Event> events;
    for (std::uint32_t i = 0; i < properties.values.size(); ++i) {
        events.push_back({.sequence = i + 1, .time_ns = 30 - i * 10,
                          .provider = provider, .header_pid = 4, .event_id = 2, .version = 2,
                          .first_property = i, .property_count = 1,
                          .payload_state = PayloadState::decoded});
    }
    const CaptureSnapshot capture({}, std::move(events), std::move(properties));
    check(capture.process_memory_event_indices().size() == 4,
          "capture omitted ETW process memory snapshots");
    QuerySpec spec{.view = View::timeline, .filter = {.pid = 7}, .bucket_ns = 100,
                   .metric = TimelineMetric::windows_working_set_pages,
                   .sort_keys = {{GroupSortField::p99, SortOrder::desc}},
                   .metrics = {QueryMeasure::observed, QueryMeasure::p1, QueryMeasure::p99}};
    const auto plan = execute_query(capture, spec);
    check(plan && plan->items.size() == 1, "Windows memory timeline lost its only bucket");
    const auto &row = std::get<TimelineRow>(plan->items.front());
    check(row.observed == 3 && row.minimum == 0 && row.maximum == 40 && row.rank_evidence == 4,
          "Windows memory timeline used the emitter, included another PID or lost peak evidence");
    const auto report = render_markdown(capture, spec, *plan);
    check(report && report->text.find("p99 (pages)") != std::string::npos,
          "Windows memory percentiles lack page units");
    spec.filter.pid.reset();
    check(!execute_query(capture, spec), "Windows memory timeline accepted a missing measured PID");
    spec.filter.pid = 7;
    spec.metrics = {QueryMeasure::sum};
    check(!execute_query(capture, spec), "Windows memory timeline summed snapshots");

    CompareSpec comparison{.metric = TimelineMetric::windows_working_set_pages,
                           .percentile = GroupSortField::p99, .window = CompareWindow::independent,
                           .baseline_from_ns = 0, .baseline_to_ns = 21,
                           .candidate_from_ns = 5, .candidate_to_ns = 15,
                           .baseline_pid = 7, .candidate_pid = 8};
    const auto compared = compare_markdown(capture, capture, comparison);
    check(compared && compared->text.find("| 40 (2/2 observed) | 999 (1/1 observed) | 959 |") != std::string::npos &&
              compared->text.find("| E4 | E3 |") != std::string::npos &&
              compared->text.find("Baseline/s") == std::string::npos,
          "Windows memory comparison mixed selectors, lost evidence or emitted rates");
    comparison.histogram_bounds = {0, 40};
    const auto distributed = compare_markdown(capture, capture, comparison);
    check(distributed && distributed->text.contains("Baseline histogram | Candidate histogram") &&
              distributed->text.contains("| 1 / 1 / 0 | 0 / 0 / 1 | E4 | E3 |"),
          "comparison must use separate PID and window filters with inclusive histogram bounds");
    comparison.candidate_from_ns = 15;
    comparison.candidate_to_ns = 21;
    const auto empty = compare_markdown(capture, capture, comparison);
    check(empty && empty->text.find("| 40 (2/2 observed) | N/A | N/A |") != std::string::npos &&
              empty->text.contains("| 1 / 1 / 0 | 0 / 0 / 0 |"),
          "Windows memory comparison treated a missing observation as zero");
    auto invalid_histogram = comparison;
    invalid_histogram.percentile.reset();
    check(!compare_markdown(capture, capture, invalid_histogram),
          "comparison accepted histogram bounds without a percentile");
    comparison.candidate_pid.reset();
    check(!compare_markdown(capture, capture, comparison),
          "Windows memory comparison accepted a missing measured PID");
}

void test_event_page_cache() {
    using namespace etl2md;
    const std::vector<std::uint64_t> ids{2, 3, 64, 65, 8193, 8194, 12'377};
    std::vector<Event> events;
    for (std::uint64_t id = 1; id <= 13'000; ++id) {
        const auto match = std::ranges::find(ids, id) != ids.end();
        events.push_back(
            {.sequence = id,
             .time_ns = id == 8194 || id == 12'377 ? unknown_time : id / 2,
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

    auto descending = spec;
    descending.sort = QuerySort::time_desc;
    actual.clear();
    do {
        const auto cached = execute_query(capture, descending, {}, &cache);
        const auto reference = execute_query(capture, descending);
        check(cached && reference && cached->matched_items == ids.size(),
              "descending selection changed the total");
        const auto page = render_markdown(capture, descending, *cached);
        const auto expected = render_markdown(capture, descending, *reference);
        check(page && expected && page->text == expected->text &&
                  page->next_cursor == expected->next_cursor,
              "descending cache changed a page or cursor");
        for (std::size_t index = 0; index < page->returned; ++index) {
            actual.push_back(std::get<Event>(cached->items[index]).sequence);
        }
        if (actual.size() == page->returned && !page->next_cursor.empty()) {
            auto ascending = spec;
            ascending.cursor = page->next_cursor;
            check(!execute_query(capture, ascending, {}, &cache),
                  "descending cursor was accepted by an ascending query");
        }
        descending.cursor = page->next_cursor;
    } while (!descending.cursor.empty());
    check(actual == std::vector<std::uint64_t>{8193, 65, 64, 3, 2, 8194, 12'377},
          "descending pages must reverse timed matches and keep untimed matches last");

    const auto range = execute_query(capture,
        QuerySpec{.filter = {.from_ns = 32, .to_ns = 33}, .limit = 2, .sort = QuerySort::time_desc});
    check(range && range->matched_items == 2 &&
              std::get<Event>(range->items[0]).sequence == 65 &&
              std::get<Event>(range->items[1]).sequence == 64,
          "descending indexed time range lost the tie-break or included untimed matches");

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
void test_process_memory_payload() {
    using namespace etl2md;
    constexpr GUID provider{0xd1d93ef7,
                            0xe1f2,
                            0x4f45,
                            {0x99, 0x43, 0x03, 0xd2, 0x45, 0xfe, 0x6c, 0x00}};
    for (const bool x86 : {false, true}) {
        const auto wide_count = x86 ? 0 : (1ULL << 32) + 7;
        std::vector<std::byte> bytes;
        const auto append = [&](auto value) {
            const auto data = std::as_bytes(std::span{&value, 1});
            bytes.insert(bytes.end(), data.begin(), data.end());
        };
        append(std::uint32_t{2});
        for (std::uint32_t pid : {42u, 43u}) {
            append(pid);
            for (unsigned field = 0; field < (x86 ? 4u : 8u); ++field) {
                if (x86) {
                    append(static_cast<std::uint32_t>(field));
                } else {
                    append(static_cast<std::uint64_t>(wide_count + field));
                }
            }
        }
        EVENT_RECORD record{};
        record.EventHeader.ProviderId = provider;
        record.EventHeader.EventDescriptor.Id = 2;
        record.EventHeader.EventDescriptor.Version = x86 ? 1 : 2;
        record.EventHeader.Flags = x86 ? EVENT_HEADER_FLAG_32_BIT_HEADER
                                       : EVENT_HEADER_FLAG_64_BIT_HEADER;
        record.UserData = bytes.data();
        record.UserDataLength = static_cast<USHORT>(bytes.size());
        Event event{.provider = normalize_guid(provider),
                    .event_id = 2,
                    .version = record.EventHeader.EventDescriptor.Version};
        auto limited_event = event;
        TdhDecoder decoder(default_store_bytes / 4, SchemaCache::reuse);
        decoder.decode(record, event);
        check(event.payload_state == PayloadState::decoded &&
                  event.property_count == (x86 ? 11 : 19),
              "working-set snapshot lost rows or fields");
        auto properties = decoder.take_properties();
        const auto value = [&](std::string_view name) {
            const auto field = std::ranges::find_if(
                properties.values, [&](const Property &item) {
                    return properties.names[item.name] == name;
                });
            check(field != properties.values.end(),
                  "missing working-set property");
            return std::get<std::uint64_t>(field->value);
        };
        check(value("Count") == 2 &&
                  value("WSCommitInfo[pid=42].ProcessID") == 42 &&
                  value("WSCommitInfo[pid=43].ProcessID") == 43 &&
                  value("WSCommitInfo[pid=43].WorkingSetPageCount") ==
                      wide_count,
              "working-set decoder lost PID or pointer-sized value");
        TdhDecoder limited(256, SchemaCache::reuse);
        limited.decode(record, limited_event);
        check(limited_event.payload_state == PayloadState::budget_exceeded &&
                  limited_event.property_count == 0 &&
                  limited.take_properties().values.empty(),
              "working-set array exceeded the decode budget");
        Event truncated{.provider = event.provider, .event_id = 2, .version = event.version};
        --record.UserDataLength;
        TdhDecoder malformed(default_store_bytes / 4, SchemaCache::reuse);
        malformed.decode(record, truncated);
        check(truncated.property_count <= 1,
              "truncated working-set array exposed process measurements");
    }
}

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
    emit(70, 0x300, 64, 0xc0000002U);
    emit(27, 0x400, 1024, 0);
    emit(72, 0x400, 256, 0);
    auto properties = decoder.take_properties();
    const CaptureSnapshot dispatch_only({}, {events.front()}, properties);
    const CaptureSnapshot capture({}, std::move(events),
                                  std::move(properties));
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
              !usb[2].transferred_bytes && !usb[2].requested_bytes,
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
    QuerySpec finding{.view = View::findings,
                      .rule = FindingRule::usb_latency,
                      .threshold = 100,
                      .min_samples = 3};
    const auto slow = execute_query(capture, finding);
    check(slow && slow->matched_items == 3 &&
              slow->findings->observations == 3 && slow->findings->candidates == 4 &&
              std::get<UsbOperation>(slow->items.front()).completed.sequence == 2,
          "USB latency detector lost exact-threshold pairs or counted an orphan");
    finding.min_samples = 4;
    const auto insufficient = execute_query(capture, finding);
    check(insufficient && insufficient->matched_items == 0,
          "USB latency detector ignored the observation minimum");

    const auto failed = execute_query(capture, {.view = View::findings, .rule = FindingRule::usb_failures,
                                                 .threshold = 2, .min_samples = 4});
    check(failed && failed->matched_items == 2 && failed->findings->observations == 4 &&
              failed->findings->usb_failed_completions == 2 &&
              std::get<UsbOperation>(failed->items.back()).completed.sequence == 6 &&
              std::get<UsbOperation>(failed->items.back()).started.sequence == 0,
          "USB failure detection lost an orphan or counted an isochronous packet error as a completion failure");

    const auto diagnosed = execute_query(dispatch_only, {.view = View::diagnose});
    check(diagnosed && std::ranges::any_of(diagnosed->items, [](const auto &item) {
              const auto &row = std::get<DiagnosisRow>(item);
              return row.rule == FindingRule::usb_failures && row.state == DiagnosisState::missing && !row.evidence;
          }), "USB dispatches without completions must report missing evidence for the failure rule");
}

#endif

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

} // namespace

int main() {
    try {
        etl2md::Digest explicit_provider, zero_provider;
        explicit_provider.add("preceding event");
        zero_provider.add("preceding event");
        explicit_provider.add(std::string(etl2md::ProviderId{}.size(), '\0'));
        zero_provider.add_zero_bytes<etl2md::ProviderId{}.size()>();
        check(explicit_provider.value() == zero_provider.value(),
              "zero provider shortcut must retain the capture digest");
        test_token_budget();
        test_event_groups();
        test_query();
        test_capture_order();
        test_profile();
        test_lifetimes();
        test_stacks();
        test_cached_stacks();
        test_modules();
        test_scheduler();
        test_ready_queue();
        test_disk_io();
        test_file_io();
        test_group_sort_keys();
        test_compare();
        test_gpu_render_timeline();
        test_present_timeline();
        test_timeline();
        test_windows_memory_timeline();
        test_event_page_cache();
#ifdef _WIN32
        test_process_memory_payload();
        test_usbport();
#endif
        test_disk_events();
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
