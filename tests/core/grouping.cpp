#include "test_support.hpp"
#include "etl2md/query.hpp"
#include "../../src/query/grouping.hpp"
#include <limits>

namespace etl2md::test {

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

} // namespace etl2md::test
