#include "test_support.hpp"
#include "etl2md/query.hpp"
#include "../../src/query/ready_statistics.hpp"
#include <limits>

namespace etl2md::test {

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

} // namespace etl2md::test
