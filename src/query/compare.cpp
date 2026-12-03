#include "compare_plan.hpp"

#include "../core/digest.hpp"
#include "selection.hpp"
#include "timeline.hpp"

#include <algorithm>
#include <charconv>
#include <map>

namespace etl2md {
namespace {

constexpr std::size_t max_groups = 65'536;

struct Build {
    std::string module;
    std::uint64_t size{};
    std::uint32_t checksum{}, timestamp{};
    auto operator<=>(const Build &) const = default;
};

struct HotspotKey {
    Build build;
    std::uint32_t rva{};
    std::string symbol;
    auto operator<=>(const HotspotKey &) const = default;
};

struct Group {
    std::uint64_t count{};
    std::uint64_t evidence{};
    std::uint32_t stack{};
    Build build;
    std::uint32_t rva{};
    bool ambiguous{};
};

using Groups = std::map<HotspotKey, Group>;

struct Hotspots {
    Groups groups;
    CompareCoverage coverage;
};

struct OverviewMetric {
    std::string_view label;
    TimelineMetric metric;
};

constexpr std::array overview_metrics{
    OverviewMetric{"Timed events", TimelineMetric::events},
    OverviewMetric{"CPU samples", TimelineMetric::cpu_samples},
    OverviewMetric{"Scheduled time including idle (ns)",
                   TimelineMetric::scheduled_ns},
    OverviewMetric{"Ready latency P99 (ns)", TimelineMetric::ready_ns},
    OverviewMetric{"Disk read bytes", TimelineMetric::disk_read_bytes},
    OverviewMetric{"Disk write bytes", TimelineMetric::disk_write_bytes},
    OverviewMetric{"File read transferred bytes",
                   TimelineMetric::file_read_bytes},
    OverviewMetric{"File write transferred bytes",
                   TimelineMetric::file_write_bytes}};

std::string module_name(std::string_view path) {
    std::string name(path.substr(path.find_last_of("/\\") + 1));
    std::ranges::transform(name, name.begin(), [](unsigned char ch) {
        return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch + ('a' - 'A'))
                                      : static_cast<char>(ch);
    });
    return name;
}

std::string hex(std::uint64_t value) {
    char buffer[16];
    const auto result =
        std::to_chars(buffer, buffer + sizeof(buffer), value, 16);
    return "0x" + std::string(buffer, result.ptr);
}

std::string build_text(const Build &build) {
    return "size " + hex(build.size) + ", timestamp " + hex(build.timestamp) +
           ", checksum " + hex(build.checksum);
}

Result<Hotspots> collect_hotspots(const CaptureSnapshot &capture,
                                  const EventFilter &filter, bool match_symbols,
                                  std::stop_token stop) {
    Hotspots result;
    std::map<std::uint32_t, Build> images;
    std::map<std::string, std::pair<Build, bool>> sampled_builds;
    const auto selected = visit_samples(
        capture, filter,
        [&](const Event &sample) -> Result<void> {
            const auto location = capture.symbol_address(
                sample, sample.sample.instruction_pointer);
            const auto *module = capture.modules().by_id(location.module);
            if (!module || module->image.size == 0 ||
                (module->image.timestamp == 0 && module->image.checksum == 0)) {
                return {};
            }
            auto image = images.find(location.module);
            if (image == images.end()) {
                image = images
                            .emplace(location.module,
                                     Build{module_name(module->image.path),
                                           module->image.size,
                                           module->image.checksum,
                                           module->image.timestamp})
                            .first;
            }
            const auto &build = image->second;
            if (build.module.empty()) {
                return {};
            }
            HotspotKey key{build, location.rva, {}};
            auto rva = location.rva;
            if (match_symbols) {
                const auto [entry, inserted] =
                    sampled_builds.try_emplace(build.module, build, false);
                entry->second.second |=
                    !inserted && entry->second.first != build;
                const auto *symbol = capture.symbols()->at(location);
                if (!symbol || symbol->name.empty()) {
                    return {};
                }
                rva = symbol->function_rva;
                key = {Build{.module = build.module}, 0, symbol->name};
            }
            auto [group, inserted] = result.groups.try_emplace(std::move(key));
            if (result.groups.size() > max_groups) {
                return std::unexpected(
                    "BUDGET_EXCEEDED: too many comparison groups");
            }
            auto &value = group->second;
            if (inserted) {
                value.build = build;
                value.rva = rva;
                value.evidence = sample.sequence;
            } else {
                value.ambiguous |= value.build != build || value.rva != rva;
            }
            if (value.stack == 0) {
                if (const auto *link =
                        capture.stacks().for_sample(sample.sequence)) {
                    value.stack = link->stack;
                    value.evidence = sample.sequence;
                }
            }
            ++value.count;
            ++result.coverage.mapped;
            return {};
        },
        stop);
    if (!selected) {
        return std::unexpected(selected.error());
    }
    result.coverage.samples = selected->matched_samples;
    result.coverage.unresolved = selected->unresolved_context_events;
    result.coverage.undecidable = selected->undecidable_events;
    if (match_symbols) {
        for (auto &[key, group] : result.groups) {
            group.ambiguous |= sampled_builds.at(key.build.module).second;
        }
    }
    return result;
}

CompareValue group_value(const Group *group, bool symbol) {
    return group ? CompareValue{group->count,
                                group->evidence,
                                0,
                                group->stack,
                                group->count,
                                group->count,
                                symbol ? build_text(group->build) : ""}
                 : CompareValue{0};
}

void join_hotspots(ComparePlan &plan, const Hotspots &baseline,
                   const Hotspots &candidate, bool symbol) {
    const auto emit = [&](const HotspotKey &key, const Group *left,
                          const Group *right) {
        if ((left && left->ambiguous) || (right && right->ambiguous)) {
            plan.baseline.ambiguous += left ? left->count : 0;
            plan.candidate.ambiguous += right ? right->count : 0;
            return;
        }
        auto name = symbol ? key.build.module + "!" + key.symbol
                           : key.build.module + "+" + hex(key.rva) + " (" +
                                 build_text(key.build) + ")";
        plan.rows.push_back({std::move(name), group_value(left, symbol),
                             group_value(right, symbol)});
    };
    auto left = baseline.groups.begin();
    auto right = candidate.groups.begin();
    while (left != baseline.groups.end() && right != candidate.groups.end()) {
        if (left->first < right->first) {
            emit(left->first, &left->second, nullptr);
            ++left;
        } else if (right->first < left->first) {
            emit(right->first, nullptr, &right->second);
            ++right;
        } else {
            emit(left->first, &left->second, &right->second);
            ++left;
            ++right;
        }
    }
    for (; left != baseline.groups.end(); ++left) {
        emit(left->first, &left->second, nullptr);
    }
    for (; right != candidate.groups.end(); ++right) {
        emit(right->first, nullptr, &right->second);
    }
    std::ranges::stable_sort(
        plan.rows, std::ranges::greater{}, [](const CompareRow &row) {
            const auto first = *row.baseline.number;
            const auto last = *row.candidate.number;
            const auto peak = std::max(first, last);
            return std::pair{peak - std::min(first, last), peak};
        });
}

Result<CompareValue> overview_value(const CaptureSnapshot &capture,
                                    const EventFilter &filter,
                                    TimelineMetric metric,
                                    std::stop_token stop) {
    if (!timeline_metric_available(capture, metric)) {
        return CompareValue{};
    }
    QuerySpec query{};
    query.filter = filter;
    query.limit = 2;
    if (metric == TimelineMetric::ready_ns) {
        query.view = View::scheduler_ready;
        const auto ready = execute_query(capture, query, stop);
        if (!ready) {
            return std::unexpected(ready.error());
        }
        if (!ready->ready_summary) {
            return CompareValue{};
        }
        const auto &stats = *ready->ready_summary;
        return CompareValue{stats.p99_ns,
                            stats.p99_first_evidence,
                            stats.p99_last_evidence,
                            0,
                            ready->matched_items,
                            ready->matched_items};
    }
    query.view = View::timeline;
    query.metric = metric;
    query.bucket_ns = *filter.to_ns - *filter.from_ns;
    QueryResult result;
    if (auto populated = populate_timeline(capture, query, result, stop);
        !populated) {
        return std::unexpected(populated.error());
    }
    CompareValue value;
    std::uint64_t sum = 0;
    bool overflow = false;
    for (const auto &item : result.items) {
        const auto &row = std::get<TimelineRow>(item);
        value.observations += row.records;
        value.measured += row.observed;
        if (row.first_evidence != 0 && value.first == 0) {
            value.first = row.first_evidence;
        }
        if (row.last_evidence != 0) {
            value.last = row.last_evidence;
        }
        if (row.overflow || row.sum > UINT64_MAX - sum) {
            overflow = true;
        } else {
            sum += row.sum;
        }
    }
    if (!overflow &&
        (value.measured != 0 ||
         (value.observations == 0 && metric != TimelineMetric::scheduled_ns))) {
        value.number = sum;
    }
    return value;
}

} // namespace

Result<ComparePlan> prepare_compare(const CaptureSnapshot &baseline,
                                    const CaptureSnapshot &candidate,
                                    const CompareSpec &spec,
                                    std::stop_token stop) {
    const bool cpu = spec.view == View::cpu_hotspots;
    if (!cpu && spec.view != View::overview) {
        return std::unexpected(
            "INVALID_ARGUMENT: compare supports overview and cpu.hotspots");
    }
    const bool scope = spec.baseline_process || spec.candidate_process ||
                       spec.baseline_thread || spec.candidate_thread;
    if (spec.filter.path || spec.filter.file_write || spec.filter.usb_device ||
        spec.filter.usb_pipe || spec.filter.usb_transfer ||
        spec.filter.usb_failed) {
        return std::unexpected("INVALID_FILTER: I/O filters require a file.io "
                               "or usb.io query");
    }
    if (!cpu && (!time_only(spec.filter) || scope || spec.match_symbols)) {
        return std::unexpected(
            "INVALID_FILTER: overview comparison accepts a common time window");
    }
    if (spec.filter.process || spec.filter.thread || spec.filter.pid ||
        spec.filter.tid || spec.filter.sample_tid || spec.filter.header_pid ||
        spec.filter.header_tid || spec.filter.stack || spec.filter.module ||
        spec.filter.sequence || spec.filter.symbol) {
        return std::unexpected(
            "INVALID_FILTER: capture-local selectors require a baseline or "
            "candidate instance option");
    }
    if ((spec.baseline_process.has_value() !=
         spec.candidate_process.has_value()) ||
        (spec.baseline_thread.has_value() !=
         spec.candidate_thread.has_value())) {
        return std::unexpected("INVALID_FILTER: supply the corresponding "
                               "instance selector for both captures");
    }
    if (spec.baseline_work.has_value() != spec.candidate_work.has_value() ||
        spec.baseline_work == 0 || spec.candidate_work == 0) {
        return std::unexpected("INVALID_ARGUMENT: work normalization requires "
                               "positive units for both captures");
    }
    if (spec.workload.size() > 512 ||
        spec.workload.find('\0') != std::string::npos) {
        return std::unexpected(
            "INVALID_ARGUMENT: workload label exceeds bounds");
    }
    if (spec.limit == 0 || spec.limit > 500 || spec.max_bytes == 0 ||
        spec.max_bytes > max_page_bytes || spec.max_tokens == 0 ||
        spec.max_tokens > max_page_tokens) {
        return std::unexpected("INVALID_BUDGET: limit 1..500, max_bytes "
                               "1..65536, max_tokens 1..8000");
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: comparison cancelled");
    }
    ComparePlan plan;
    plan.baseline_end = capture_end(baseline);
    plan.candidate_end = capture_end(candidate);
    plan.to = std::min({plan.baseline_end, plan.candidate_end,
                        spec.filter.to_ns.value_or(unknown_time)});
    plan.from = spec.filter.from_ns.value_or(0);
    if (plan.to == unknown_time || plan.from >= plan.to) {
        return std::unexpected("INVALID_FILTER: comparison requires a nonempty "
                               "common time window");
    }
    auto left_filter = spec.filter;
    left_filter.from_ns = plan.from;
    left_filter.to_ns = plan.to;
    auto right_filter = left_filter;
    left_filter.process = spec.baseline_process;
    left_filter.thread = spec.baseline_thread;
    right_filter.process = spec.candidate_process;
    right_filter.thread = spec.candidate_thread;
    Digest digest;
    digest.add("compare-v1");
    QuerySpec source{};
    source.view = spec.view;
    source.filter = left_filter;
    digest.add(query_cursor_prefix(baseline, source));
    source.filter = right_filter;
    digest.add(query_cursor_prefix(candidate, source));
    digest.add(spec.match_symbols);
    digest.add(spec.baseline_work.value_or(0));
    digest.add(spec.candidate_work.value_or(0));
    digest.add(spec.workload);
    if (spec.match_symbols) {
        for (const auto *capture : {&baseline, &candidate}) {
            const auto &index = capture->symbols();
            if (index) {
                digest.add(index->resolved.size());
                for (const auto &symbol : index->resolved) {
                    digest.add(symbol.lookup.module);
                    digest.add(symbol.lookup.rva);
                    digest.add(symbol.function_rva);
                    digest.add(symbol.name);
                }
            }
        }
    }
    plan.cursor_prefix = "d1-" + digest.hex() + "-";
    if (!spec.cursor.empty()) {
        if (!spec.cursor.starts_with(plan.cursor_prefix)) {
            return std::unexpected(
                "INVALID_CURSOR: comparison inputs or selection changed");
        }
        const auto number =
            std::string_view(spec.cursor).substr(plan.cursor_prefix.size());
        const auto parsed = std::from_chars(
            number.data(), number.data() + number.size(), plan.offset);
        if (parsed.ec != std::errc{} ||
            parsed.ptr != number.data() + number.size() || !plan.offset) {
            return std::unexpected(
                "INVALID_CURSOR: invalid comparison position");
        }
    }
    const bool same = &baseline == &candidate && left_filter == right_filter;
    if (cpu) {
        if (spec.match_symbols &&
            (!baseline.symbols() || !candidate.symbols())) {
            return std::unexpected("VIEW_UNAVAILABLE: symbol matching requires "
                                   "local symbols for both captures");
        }
        const auto left =
            collect_hotspots(baseline, left_filter, spec.match_symbols, stop);
        if (!left) {
            return std::unexpected(left.error());
        }
        Result<Hotspots> right;
        if (!same) {
            right = collect_hotspots(candidate, right_filter,
                                     spec.match_symbols, stop);
            if (!right) {
                return std::unexpected(right.error());
            }
        }
        const auto &other = same ? *left : *right;
        plan.baseline = left->coverage;
        plan.candidate = other.coverage;
        join_hotspots(plan, *left, other, spec.match_symbols);
    } else {
        for (const auto &entry : overview_metrics) {
            const auto left =
                overview_value(baseline, left_filter, entry.metric, stop);
            if (!left) {
                return std::unexpected(left.error());
            }
            const auto right = same ? left
                                    : overview_value(candidate, right_filter,
                                                     entry.metric, stop);
            if (!right) {
                return std::unexpected(right.error());
            }
            plan.rows.push_back({std::string(entry.label), *left, *right,
                                 entry.metric != TimelineMetric::ready_ns});
        }
    }
    if (stop.stop_requested()) {
        return std::unexpected("CANCELLED: comparison cancelled");
    }
    if (plan.offset != 0 && plan.offset >= plan.rows.size()) {
        return std::unexpected("INVALID_CURSOR: position outside comparison");
    }
    return plan;
}

} // namespace etl2md
