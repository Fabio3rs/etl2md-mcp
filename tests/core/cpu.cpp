#include "test_support.hpp"
#include "etl2md/query.hpp"

#include <algorithm>

namespace etl2md::test {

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

} // namespace etl2md::test
