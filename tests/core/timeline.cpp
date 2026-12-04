#include "test_support.hpp"
#include "etl2md/query.hpp"
#include "etl2md/compare.hpp"
#include "../../src/core/process_memory.hpp"
#include "../../src/query/compare_plan.hpp"

#include <algorithm>

namespace etl2md::test {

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

} // namespace etl2md::test
