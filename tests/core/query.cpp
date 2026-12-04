#include "test_support.hpp"
#include "etl2md/query.hpp"

#include <algorithm>

namespace etl2md::test {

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
            for (const auto tid : {0U, 9U, 42U}) {
                filter.header_tid = tid ? std::optional{tid} : std::nullopt;
                std::vector<std::uint64_t> reference;
                for (const auto &event : capture.events()) {
                    if (matches(event, filter)) {
                        reference.push_back(event.sequence);
                    }
                }
                const QuerySpec comparison{.view = View::events,
                                           .filter = filter,
                                           .limit = events.size()};
                EventPageCache cache;
                for (auto *pages :
                     {static_cast<EventPageCache *>(nullptr), &cache, &cache}) {
                    const auto selected =
                        execute_query(capture, comparison, {}, pages);
                    check(selected &&
                              selected->matched_events == reference.size(),
                          "indexed selection count differs from full scan");
                    std::vector<std::uint64_t> indexed;
                    for (const auto &item : selected->items) {
                        indexed.push_back(std::get<Event>(item).sequence);
                    }
                    check(reference == indexed,
                          "indexed selection differs from full scan");
                }
            }
        }
    }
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
            // An inspection must leave the cursor of the listing usable.
            const auto inspect = execute_query(
                capture, QuerySpec{.filter = {.sequence = 2}}, {}, &cache);
            check(inspect && inspect->matched_items == 1,
                  "inspection reused the listing filter");
        }
        // Keep alternating the active selection while traversing the original
        // cursor.
        const QuerySpec other{
            .filter = {.from_ns = 32, .to_ns = 34, .event_id = 4}};
        const auto other_cached = execute_query(capture, other, {}, &cache);
        const auto other_reference = query_markdown(capture, other);
        check(other_cached && other_reference, "alternate selection failed");
        const auto other_page = render_markdown(capture, other, *other_cached);
        check(other_page && other_page->text == other_reference->text,
              "alternate cached selection differs from a full scan");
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

} // namespace etl2md::test
