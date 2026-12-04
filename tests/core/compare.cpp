#include "test_support.hpp"
#include "etl2md/query.hpp"
#include "etl2md/compare.hpp"
#include "../../src/query/compare_plan.hpp"

#include <algorithm>

namespace etl2md::test {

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

} // namespace etl2md::test
