#include "test_support.hpp"
#include "etl2md/query.hpp"

namespace etl2md::test {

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

} // namespace etl2md::test
