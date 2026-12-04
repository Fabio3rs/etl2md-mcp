#include "../query/projection.hpp"
#include "etl2md/compare.hpp"
#include "etl2md/index.hpp"
#include "etl2md/version.hpp"
#include "options.hpp"

#include <algorithm>
#include <exception>
#include <iostream>
#include <ranges>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <fcntl.h>
#include <io.h>
#endif

namespace {
using namespace etl2md;

Result<std::vector<std::uint64_t>> parse_histogram_bounds(std::string_view remaining) {
    std::vector<std::uint64_t> bounds;
    while (bounds.size() < max_histogram_bounds) {
        const auto comma = remaining.find(',');
        const auto bound = decimal<std::uint64_t>(remaining.substr(0, comma));
        if (!bound) {
            return std::unexpected(bound.error());
        }
        bounds.push_back(*bound);
        if (comma == std::string_view::npos) {
            return bounds;
        }
        remaining.remove_prefix(comma + 1);
    }
    return std::unexpected("INVALID_ARGUMENT: histogram accepts up to eight bounds");
}

Result<void> query_command(std::string_view command,
                           std::span<const std::string> args) {
    if (args.empty() || args.size() % 2 == 0) {
        return std::unexpected(
            "INVALID_ARGUMENT: supply a capture path and option/value pairs");
    }
    const auto input = utf8_path(args.front());
    const bool exporting = command == "export";
    bool headers_only = false;
    const bool inspecting = command == "inspect";
    bool request_stack = false;
    std::string_view inspection;
    std::filesystem::path output;
    std::filesystem::path symbol_root;
    std::filesystem::path index_file;
    std::optional<bool> local_symbols;
    auto backing = EventBacking::memory;
    auto query = QuerySpec{};
    if (exporting) {
        query.limit = 500;
        query.max_bytes = max_page_bytes;
    } else if (command == "report" || command == "describe") {
        query.view = View::overview;
    }
    for (std::size_t index = 1; index < args.size(); index += 2) {
        const auto &option = args[index];
        const auto &value = args[index + 1];
        if (option == "--view") {
            const auto view = parse_view(value);
            if (!view) {
                return std::unexpected(view.error());
            }
            query.view = *view;
        } else if (option == "--out") {
            output = utf8_path(value);
        } else if (inspecting && option == "--request-stack") {
            if (value != "true" && value != "false") {
                return std::unexpected("INVALID_ARGUMENT: --request-stack accepts true or false");
            }
            request_stack = value == "true";
        } else if (exporting && option == "--headers-only") {
            if (value != "true" && value != "false") {
                return std::unexpected(
                    "INVALID_ARGUMENT: --headers-only accepts true or false");
            }
            headers_only = value == "true";
        } else if (option == "--symbol-root") {
            symbol_root = utf8_path(value);
        } else if (option == "--index") {
            index_file = utf8_path(value);
        } else if (option == "--storage") {
            if (value != "disk" && value != "memory") {
                return std::unexpected(
                    "INVALID_ARGUMENT: --storage accepts disk or memory");
            }
            backing =
                value == "disk" ? EventBacking::disk : EventBacking::memory;
        } else if (option == "--symbols") {
            if (value != "local" && value != "none") {
                return std::unexpected(
                    "INVALID_ARGUMENT: --symbols accepts none or local");
            }
            local_symbols = value == "local";
        } else if (option == "--cursor") {
            query.cursor = value;
        } else if (option == "--sort") {
            if (value.contains(':')) {
                auto keys = parse_group_sort(value);
                if (!keys) {
                    return std::unexpected(keys.error());
                }
                query.sort_keys = std::move(*keys);
                query.sort = QuerySort::native;
            } else {
                const auto sort = parse_query_sort(value);
                if (!sort) {
                    return std::unexpected(sort.error());
                }
                query.sort = *sort;
                query.sort_keys.clear();
            }
        } else if (option == "--group-by") {
            auto group = parse_group_by(value);
            if (!group) {
                return std::unexpected(group.error());
            }
            query.group_by = std::move(*group);
        } else if (option == "--distinct-by") {
            if (command != "query") {
                return std::unexpected("INVALID_ARGUMENT: --distinct-by requires query");
            }
            auto field = parse_group_field(value);
            if (!field) {
                return std::unexpected(field.error());
            }
            query.distinct_by = std::move(*field);
        } else if (option == "--metrics") {
            if (command != "query") {
                return std::unexpected("INVALID_ARGUMENT: --metrics requires query");
            }
            auto metrics = parse_query_measures(value);
            if (!metrics) {
                return std::unexpected(metrics.error());
            }
            query.metrics = std::move(*metrics);
        } else if (option == "--duration-stats") {
            if (value != "true" && value != "false") {
                return std::unexpected("INVALID_ARGUMENT: --duration-stats accepts true or false");
            }
            query.duration_stats = value == "true";
        } else if (option == "--coverage-by") {
            const auto measure = parse_coverage_measure(value);
            if (!measure) {
                return std::unexpected(measure.error());
            }
            query.coverage.by = *measure;
        } else if (option == "--min-percent" || option == "--target-coverage") {
            const auto percent = parse_coverage_percent(value);
            if (!percent) {
                return std::unexpected(percent.error());
            }
            (option == "--min-percent" ? query.coverage.min_percent_bps
                                       : query.coverage.target_bps) = *percent;
        } else if (option == "--from" || option == "--to" ||
                   option == "--bucket") {
            const auto time = duration_ns(value);
            if (!time) {
                return std::unexpected(time.error());
            }
            if (option == "--bucket") {
                query.bucket_ns = *time;
            } else {
                (option == "--from" ? query.filter.from_ns
                                    : query.filter.to_ns) = *time;
            }
        } else if (option == "--bucket-ns") {
            const auto time = decimal<std::uint64_t>(value);
            if (!time) {
                return std::unexpected(time.error());
            }
            query.bucket_ns = *time;
        } else if (option == "--bucket-alignment") {
            const auto alignment = parse_timeline_alignment(value);
            if (!alignment) {
                return std::unexpected(alignment.error());
            }
            query.bucket_alignment = *alignment;
        } else if (option == "--histogram-bounds") {
            if (command != "query") {
                return std::unexpected("INVALID_ARGUMENT: --histogram-bounds requires query");
            }
            auto bounds = parse_histogram_bounds(value);
            if (!bounds) {
                return std::unexpected(bounds.error());
            }
            query.histogram_bounds = std::move(*bounds);
        } else if (option == "--metric") {
            const auto metric = parse_timeline_metric(value);
            if (!metric) {
                return std::unexpected(metric.error());
            }
            query.metric = *metric;
        } else if (option == "--rule") {
            const auto rule = parse_finding_rule(value);
            if (!rule) {
                return std::unexpected(rule.error());
            }
            query.rule = *rule;
        } else if (option == "--threshold" || option == "--min-samples") {
            const auto number = decimal<std::uint64_t>(value);
            if (!number) {
                return std::unexpected(number.error());
            }
            (option == "--threshold" ? query.threshold : query.min_samples) =
                *number;
        } else if (option == "--field") {
            query.fields.push_back(value);
        } else if (option == "--search-field") {
            query.filter.search_fields.push_back(value);
        } else if (option == "--where") {
            auto predicate = property_predicate(value);
            if (!predicate) {
                return std::unexpected(std::move(predicate.error()));
            }
            query.filter.where.push_back(std::move(*predicate));
        } else if (inspecting && option == "--id") {
            inspection = value;
        } else if (option == "--max-depth") {
            const auto depth = decimal<std::size_t>(value);
            if (!depth) {
                return std::unexpected(depth.error());
            }
            query.max_depth = *depth;
        } else if (option == "--limit" || option == "--max-bytes") {
            const auto parsed = decimal<std::size_t>(value);
            if (!parsed) {
                return std::unexpected(parsed.error());
            }
            (option == "--limit" ? query.limit : query.max_bytes) = *parsed;
        } else if (option.starts_with("--")) {
            auto name = option.substr(2);
            std::ranges::replace(name, '-', '_');
            if (const auto filter = set_filter(query.filter, name, value);
                !filter) {
                return filter;
            }
        } else {
            return std::unexpected("INVALID_ARGUMENT: expected a named option");
        }
    }
    if (exporting && output.empty()) {
        return std::unexpected(
            "INVALID_ARGUMENT: export requires --out DIRECTORY");
    }
    if (inspecting) {
        if (const auto selected = select_inspection(query, inspection);
            !selected) {
            return std::unexpected(selected.error());
        }
    }
    auto capture = index_file.empty()
                       ? open_capture_file(input, backing)
                       : open_index(index_file, input, {}, backing);
    if (!capture) {
        return std::unexpected(std::move(capture.error()));
    }
    const bool describe_rule = command == "describe" && query.rule.has_value();
    if (describe_rule && (query.view != View::findings || query.metric)) {
        return std::unexpected("INVALID_ARGUMENT: describe --rule requires --view findings and no timeline metric");
    }
    const bool describe_hotspot = command == "describe" && query.view == View::cpu_hotspots &&
                                  query.filter.perf_event && !query.metric;
    if (command == "describe" && query.filter.perf_event && !query.metric && !describe_hotspot && !describe_rule) {
        return std::unexpected("INVALID_ARGUMENT: describe --perf-event requires a timeline metric, finding rule or --view cpu.hotspots");
    }
    const bool describe_subview = command == "describe" && (query.view != View::overview || query.metric);
    const bool describe_symbol_rules = command == "describe" &&
        (query.view == View::diagnose || (query.view == View::findings &&
         (!query.rule || query.rule == FindingRule::cpu_function_share)));
    if ((!describe_subview || describe_hotspot || describe_symbol_rules) &&
        local_symbols.value_or(!symbol_root.empty())) {
        if (symbol_root.empty()) {
            return std::unexpected(
                "INVALID_ARGUMENT: local symbols require --symbol-root");
        }
        if (const auto loaded = capture->load_local_symbols(symbol_root);
            !loaded) {
            return std::unexpected(loaded.error());
        }
    }
    if (command == "describe" && (query.metric || describe_hotspot || describe_rule)) {
        if (query.metric && query.view != View::timeline) {
            return std::unexpected("INVALID_ARGUMENT: describe --metric requires --view timeline");
        }
        const auto starter = describe_rule
            ? finding_starter(*capture, *query.rule, query.filter.perf_event, query.filter.pid)
            : describe_hotspot
            ? perf_hotspot_starter(*capture, *query.filter.perf_event)
            : timeline_starter(*capture, *query.metric, query.filter.perf_event, query.filter.pid);
        if (!starter) {
            return std::unexpected(starter.error());
        }
        const auto description = describe_query_starter(*capture, *starter);
        if (!output.empty()) {
            return write_markdown(output, description);
        }
        std::cout << description;
        return {};
    }
    if (command == "describe" && query.view != View::overview) {
        const auto description = describe_query_view(*capture, query.view);
        if (!output.empty()) {
            return write_markdown(output, description);
        }
        std::cout << description;
        return {};
    }
    if (exporting) {
        const auto bundle =
            export_events(*capture, query, output, headers_only);
        if (!bundle) {
            return std::unexpected(bundle.error());
        }
        std::cout << bundle->index;
        return {};
    }
    if (command == "report" && !output.empty() &&
        query.view == View::overview) {
        auto extension = output.extension().u8string();
        for (auto &letter : extension) {
            if (letter >= 'A' && letter <= 'Z') {
                letter += 'a' - 'A';
            }
        }
        std::error_code error;
        if (extension != u8".md" &&
            !std::filesystem::is_regular_file(output, error)) {
            if (!query.cursor.empty()) {
                return std::unexpected(
                    "INVALID_ARGUMENT: report directories start at the first "
                    "page");
            }
            if (!query.rule && (query.threshold || query.min_samples)) {
                return std::unexpected("INVALID_ARGUMENT: report finding "
                                       "thresholds require --rule");
            }
            auto directory = output;
            if (!directory.has_filename()) {
                directory = directory.parent_path();
            }
            const auto report = write_report(*capture, query, directory);
            if (!report) {
                return std::unexpected(report.error());
            }
            std::cout << *report;
            if (!std::cout) {
                return std::unexpected(
                    "OUTPUT_WRITE_FAILED: could not write stdout");
            }
            return {};
        }
    }
    auto page = [&]() -> Result<MarkdownPage> {
        if (!request_stack) {
            return query_markdown(*capture, query);
        }
        const auto root = local_symbols.value_or(!symbol_root.empty()) ? symbol_root : std::filesystem::path{};
        auto stack = inspect_request_stack(*capture, input, query, {}, {}, root);
        if (!stack) {
            return std::unexpected(std::move(stack.error()));
        }
        return MarkdownPage{.text = std::move(stack->text), .returned = stack->returned, .next_cursor = {}};
    }();
    if (!page) {
        return std::unexpected(std::move(page.error()));
    }
    if (inspecting && page->returned == 0) {
        return std::unexpected(
            query.view == View::events
                ? "EVENT_NOT_FOUND: evidence ID is absent from the selection"
                : "ENTITY_NOT_FOUND: instance is absent from the selection");
    }
    if (!output.empty()) {
        std::error_code error;
        if (std::filesystem::equivalent(input, output, error) ||
            (!index_file.empty() &&
             std::filesystem::equivalent(index_file, output, error))) {
            return std::unexpected(
                "OUTPUT_WRITE_FAILED: output points to the input capture");
        }
        return write_markdown(output, page->text);
    }
    std::cout << page->text;
    if (!std::cout) {
        return std::unexpected("OUTPUT_WRITE_FAILED: could not write stdout");
    }
    return {};
}

Result<void> compare_command(std::span<const std::string> args) {
    if (args.size() < 2 || args.size() % 2 != 0) {
        return std::unexpected("INVALID_ARGUMENT: compare needs two capture "
                               "paths and option/value pairs");
    }
    const auto baseline_path = utf8_path(args[0]);
    const auto candidate_path = utf8_path(args[1]);
    std::filesystem::path output, common_root, baseline_root, candidate_root;
    auto backing = EventBacking::memory;
    CompareSpec spec;
    for (std::size_t i = 2; i < args.size(); i += 2) {
        const auto &option = args[i];
        const auto &value = args[i + 1];
        if (option == "--view") {
            const auto view = parse_view(value);
            if (!view) {
                return std::unexpected(view.error());
            }
            spec.view = *view;
        } else if (option == "--metric") {
            const auto metric = parse_timeline_metric(value);
            if (!metric) {
                return std::unexpected(metric.error());
            }
            spec.metric = *metric;
        } else if (option == "--percentile") {
            const auto percentile = parse_compare_percentile(value);
            if (!percentile) {
                return std::unexpected(percentile.error());
            }
            spec.percentile = *percentile;
        } else if (option == "--sort") {
            const auto sort = parse_compare_sort(value);
            if (!sort) {
                return std::unexpected(sort.error());
            }
            spec.sort = *sort;
        } else if (option == "--histogram-bounds") {
            auto bounds = parse_histogram_bounds(value);
            if (!bounds) {
                return std::unexpected(bounds.error());
            }
            spec.histogram_bounds = std::move(*bounds);
        } else if (option == "--window") {
            if (value != "common" && value != "independent") {
                return std::unexpected("INVALID_ARGUMENT: --window accepts common or independent");
            }
            spec.window = value == "common" ? CompareWindow::common : CompareWindow::independent;
        } else if (option == "--weight") {
            if (value != "samples" && value != "period") {
                return std::unexpected("INVALID_ARGUMENT: --weight accepts samples or period");
            }
            spec.weight_by_period = value == "period";
        } else if (option == "--match") {
            if (value != "build-rva" && value != "symbol") {
                return std::unexpected(
                    "INVALID_ARGUMENT: --match accepts build-rva or symbol");
            }
            spec.match_symbols = value == "symbol";
        } else if (option == "--symbol-root") {
            common_root = utf8_path(value);
        } else if (option == "--baseline-symbol-root") {
            baseline_root = utf8_path(value);
        } else if (option == "--candidate-symbol-root") {
            candidate_root = utf8_path(value);
        } else if (option == "--out") {
            output = utf8_path(value);
        } else if (option == "--cursor") {
            spec.cursor = value;
        } else if (option == "--workload") {
            spec.workload = value;
        } else if (option == "--storage") {
            if (value != "memory" && value != "disk") {
                return std::unexpected(
                    "INVALID_ARGUMENT: --storage accepts memory or disk");
            }
            backing =
                value == "disk" ? EventBacking::disk : EventBacking::memory;
        } else if (option == "--baseline-work" ||
                   option == "--candidate-work") {
            const auto units = decimal<std::uint64_t>(value);
            if (!units) {
                return std::unexpected(units.error());
            }
            (option == "--baseline-work" ? spec.baseline_work
                                         : spec.candidate_work) = *units;
        } else if (option == "--limit" || option == "--max-bytes") {
            const auto limit = decimal<std::size_t>(value);
            if (!limit) {
                return std::unexpected(limit.error());
            }
            (option == "--limit" ? spec.limit : spec.max_bytes) = *limit;
        } else if (option == "--from" || option == "--to") {
            const auto time = duration_ns(value);
            if (!time) {
                return std::unexpected(time.error());
            }
            (option == "--from" ? spec.filter.from_ns : spec.filter.to_ns) =
                *time;
        } else if (option == "--baseline-from" || option == "--baseline-to" ||
                   option == "--candidate-from" || option == "--candidate-to") {
            const auto time = duration_ns(value);
            if (!time) {
                return std::unexpected(time.error());
            }
            const bool baseline = option.starts_with("--baseline");
            auto &destination = option.ends_with("-from")
                ? (baseline ? spec.baseline_from_ns : spec.candidate_from_ns)
                : (baseline ? spec.baseline_to_ns : spec.candidate_to_ns);
            destination = *time;
        } else if (option == "--field" || option == "--search-field") {
            if (option == "--field") {
                return std::unexpected("INVALID_ARGUMENT: compare accepts "
                                       "--search-field for text filters");
            }
            spec.filter.search_fields.push_back(value);
        } else if (option == "--where") {
            auto clause = property_predicate(value);
            if (!clause) {
                return std::unexpected(clause.error());
            }
            spec.filter.where.push_back(std::move(*clause));
        } else if (option == "--baseline-path-exact" || option == "--candidate-path-exact") {
            (option == "--baseline-path-exact" ? spec.baseline_path_exact : spec.candidate_path_exact) = value;
        } else if (option == "--baseline-fd" || option == "--candidate-fd") {
            const auto descriptor = decimal<std::uint32_t>(value);
            if (!descriptor) {
                return std::unexpected(descriptor.error());
            }
            (option == "--baseline-fd" ? spec.baseline_fd : spec.candidate_fd) = *descriptor;
        } else if (option == "--baseline-disk-device" || option == "--candidate-disk-device") {
            const auto device = decimal<std::uint32_t>(value);
            if (!device) {
                return std::unexpected(device.error());
            }
            (option == "--baseline-disk-device" ? spec.baseline_disk_device : spec.candidate_disk_device) = *device;
        } else if (option == "--baseline-pid" || option == "--candidate-pid") {
            const auto number = decimal<std::uint32_t>(value);
            if (!number) {
                return std::unexpected(number.error());
            }
            (option == "--baseline-pid" ? spec.baseline_pid : spec.candidate_pid) = *number;
        } else if (option == "--baseline-tid" || option == "--candidate-tid" ||
                   option == "--baseline-header-pid" || option == "--candidate-header-pid") {
            const auto number = decimal<std::uint32_t>(value);
            if (!number) {
                return std::unexpected(number.error());
            }
            const bool baseline = option.starts_with("--baseline");
            auto &destination = option.ends_with("-tid")
                ? (baseline ? spec.baseline_tid : spec.candidate_tid)
                : (baseline ? spec.baseline_header_pid : spec.candidate_header_pid);
            destination = *number;
        } else if (option == "--baseline-swap-chain" || option == "--candidate-swap-chain") {
            const auto number = decimal<std::uint64_t>(value);
            if (!number) {
                return std::unexpected(number.error());
            }
            (option == "--baseline-swap-chain" ? spec.baseline_swap_chain : spec.candidate_swap_chain) = *number;
        } else if (option == "--baseline-gpu-context" || option == "--candidate-gpu-context") {
            const auto number = decimal<std::uint64_t>(value);
            if (!number) {
                return std::unexpected(number.error());
            }
            (option == "--baseline-gpu-context" ? spec.baseline_gpu_context : spec.candidate_gpu_context) = *number;
        } else if (option == "--baseline-usb-device" || option == "--candidate-usb-device" ||
                   option == "--baseline-usb-pipe" || option == "--candidate-usb-pipe") {
            const auto number = decimal<std::uint64_t>(value);
            if (!number) {
                return std::unexpected(number.error());
            }
            const bool baseline = option.starts_with("--baseline");
            auto &destination = option.ends_with("device")
                ? (baseline ? spec.baseline_usb_device : spec.candidate_usb_device)
                : (baseline ? spec.baseline_usb_pipe : spec.candidate_usb_pipe);
            destination = *number;
        } else if (option == "--baseline-mm-id" || option == "--candidate-mm-id" ||
                   option == "--baseline-perf-event" || option == "--candidate-perf-event") {
            const auto number = decimal<std::uint32_t>(value);
            if (!number) {
                return std::unexpected(number.error());
            }
            const bool baseline = option.starts_with("--baseline");
            auto &destination = option.ends_with("mm-id")
                ? (baseline ? spec.baseline_mm_id : spec.candidate_mm_id)
                : (baseline ? spec.baseline_perf_event : spec.candidate_perf_event);
            destination = *number;
        } else if (option == "--baseline-process" ||
                   option == "--candidate-process" ||
                   option == "--baseline-thread" ||
                   option == "--candidate-thread") {
            const bool process = option.ends_with("process");
            const bool baseline = option.starts_with("--baseline");
            EventFilter side;
            const auto parsed =
                set_filter(side, process ? "process" : "thread", value);
            if (!parsed) {
                return std::unexpected(parsed.error());
            }
            auto &destination = process ? (baseline ? spec.baseline_process
                                                    : spec.candidate_process)
                                        : (baseline ? spec.baseline_thread
                                                    : spec.candidate_thread);
            destination = process ? side.process : side.thread;
        } else if (option.starts_with("--")) {
            auto name = option.substr(2);
            std::ranges::replace(name, '-', '_');
            if (const auto parsed = set_filter(spec.filter, name, value);
                !parsed) {
                return parsed;
            }
        } else {
            return std::unexpected(
                "INVALID_ARGUMENT: expected a named comparison option");
        }
    }
    if (baseline_root.empty()) {
        baseline_root = common_root;
    }
    if (candidate_root.empty()) {
        candidate_root = std::move(common_root);
    }
    if (spec.match_symbols &&
        (baseline_root.empty() || candidate_root.empty())) {
        return std::unexpected("INVALID_ARGUMENT: symbol comparison requires a "
                               "symbol root for each capture");
    }
    const auto open =
        [&](const std::filesystem::path &path,
            const std::filesystem::path &root) -> Result<CaptureSnapshot> {
        auto capture = open_capture_file(path, backing);
        if (capture && spec.match_symbols) {
            if (const auto loaded = capture->load_local_symbols(root);
                !loaded) {
                return std::unexpected(loaded.error());
            }
        }
        return capture;
    };
    auto baseline = open(baseline_path, baseline_root);
    if (!baseline) {
        return std::unexpected(baseline.error());
    }
    std::error_code error;
    const bool same =
        std::filesystem::equivalent(baseline_path, candidate_path, error) &&
        (!spec.match_symbols || baseline_root == candidate_root);
    std::optional<CaptureSnapshot> candidate;
    if (!same) {
        auto opened = open(candidate_path, candidate_root);
        if (!opened) {
            return std::unexpected(opened.error());
        }
        candidate.emplace(std::move(*opened));
    }
    const auto page =
        compare_markdown(*baseline, same ? *baseline : *candidate, spec);
    if (!page) {
        return std::unexpected(page.error());
    }
    if (!output.empty()) {
        if (std::filesystem::equivalent(baseline_path, output, error) ||
            std::filesystem::equivalent(candidate_path, output, error)) {
            return std::unexpected(
                "OUTPUT_WRITE_FAILED: output points to an input capture");
        }
        return write_markdown(output, page->text);
    }
    std::cout << page->text;
    if (!std::cout) {
        return std::unexpected("OUTPUT_WRITE_FAILED: could not write stdout");
    }
    return {};
}

int cli(std::span<const std::string> args) {
    if (args.empty() || (args.size() == 1 &&
                         (args.front() == "--help" || args.front() == "-h"))) {
        std::cout
            << "Usage: etl2md [--help | --version]\n"
               "       etl2md index RAW_CAPTURE --out NEW_FILE.etli [--storage "
               "memory|disk]\n"
               "       etl2md describe CAPTURE [--view VIEW] [--metric TIMELINE_METRIC | --rule RULE] [--perf-event ID] "
               "[--storage memory|disk]\n"
               "       etl2md query CAPTURE [--view "
               "overview|providers|processes|threads|modules|events|cpu."
               "hotspots|cpu.functions|cpu.calltree|scheduler.running|"
               "scheduler.ready|disk.io|file.io|usb.io|timeline|findings|diagnose|stack]"
               "\n"
               "         [--from TIME --to TIME] [--bucket TIME] [--metric "
               "METRIC]\n"
               "         [--rule RULE] [--threshold N] [--min-samples N]\n"
               "         [--from-ns N] [--to-ns N] [--provider GUID] "
               "[--header-pid N]\n"
               "         [--header-tid N] [--sample-tid N] [--cpu N] "
               "[--event-id N] [--opcode "
               "N] [--level N]\n"
               "         [--process P12] [--thread T9] [--pid N] [--tid N] "
               "[--stack S3] [--module M4]\n"
               "         [--max-depth N] (call tree)\n"
               "         [--symbols none|local] [--symbol-root DIR] [--symbol "
               "NAME] [--function-rva N] (exact function with --module)\n"
               "         [--text TEXT] [--search-field NAME] [--field NAME] "
               "[--where FIELD:OP:JSON]\n"
               "         [--limit N] [--max-bytes N] [--cursor CURSOR] [--out "
               "FILE.md]\n"
               "         [--index FILE.etli] (verify against original capture)\n"
               "         [--sort SORT] [--group-by FIELD[,FIELD...]] "
               "[--distinct-by FIELD] "
               "(see describe for supported dimensions)\n"
               "         [--sort FIELD:asc,FIELD:desc] (groups or timeline)\n"
               "         [--sort inclusive_desc|self_desc] (call trees)\n"
               "         [--sort period_desc|self_period_desc] (perf CPU call trees)\n"
               "         [--metrics NAME[,NAME...]] (groups or timeline)\n"
               "         [--bucket-alignment capture|selection] (timeline)\n"
               "         [--histogram-bounds N[,N...]] (timeline; inclusive upper bounds in metric units)\n"
               "         [--duration-stats true] (grouped I/O with durations)\n"
               "         [--coverage-by records|bytes|period] [--min-percent P]"
               " [--target-coverage P] (grouped queries)\n"
               "         [--perf-event N] (event ID from describe for Linux perf)\n"
               "         [--usb-device N] [--usb-pipe N] [--usb-provider NAME] [--usb-transfer KIND] "
               "[--usb-status success|failed] [--path TEXT] [--fd N] [--operation "
               "read|write|sync]\n"
               "         [--path-exact PATH] (ETW files)\n"
               "         [--disk-device N] [--disk-operation read|write|flush]\n"
               "         [--file-status success|failed|unknown] [--disk-status success|failed|unknown]\n"
               "         [--storage memory|disk]\n"
               "       etl2md report CAPTURE [--out DIRECTORY|FILE.md]\n"
               "       etl2md compare BASELINE CANDIDATE [--view "
               "overview|cpu.hotspots]\n"
               "         [--metric METRIC] [--percentile FIELD] [--window common|independent]\n"
               "         [--histogram-bounds N[,N...]] (I/O bytes or metric with percentile)\n"
               "         [--baseline-from TIME --baseline-to TIME] [--candidate-from TIME --candidate-to TIME]\n"
               "         [--baseline-tid N --candidate-tid N] (scheduler metrics)\n"
               "         [--baseline-pid N --candidate-pid N] (Windows memory)\n"
               "         [--baseline-usb-device N --candidate-usb-device N]\n"
               "         [--baseline-usb-pipe N --candidate-usb-pipe N] (USB latency, with both devices)\n"
               "         [--baseline-disk-device N --candidate-disk-device N] (disk metrics)\n"
               "         [--baseline-swap-chain N --candidate-swap-chain N] (DXGI Present intervals)\n"
               "         [--baseline-header-pid N --candidate-header-pid N] (futex waits, DXGI or DXGK DMA)\n"
               "         [--baseline-gpu-context N --candidate-gpu-context N] (DXGK render submission contexts)\n"
               "         [--baseline-path-exact PATH | --baseline-fd N] [--candidate-path-exact PATH | --candidate-fd N]\n"
               "         [--file-status success|failed|unknown | --disk-status success|failed|unknown]\n"
               "         [--baseline-mm-id N --candidate-mm-id N] (RSS, with both process selectors)\n"
               "         [--baseline-perf-event N --candidate-perf-event N] (RSS or stat counter selection)\n"
               "         [--cpu N] (common CPU for perf stat counter comparison)\n"
               "         [--from TIME --to TIME] [--baseline-work N "
               "--candidate-work N]\n"
               "         [--match build-rva|symbol] [--symbol-root DIR]\n"
               "         [--sort delta:asc|delta:desc|absolute_delta:asc|absolute_delta:desc] (cpu.hotspots)\n"
               "         [--weight samples|period (perf cpu.hotspots)]\n"
               "       etl2md inspect CAPTURE --id E42|P12|T9|M4|S3 [--field "
               "NAME] [--request-stack true]\n"
               "       etl2md export CAPTURE --out NEW_DIR [event filters] "
               "[--max-bytes N] [--headers-only true]\n"
               "       etl2md mcp --stdio --input-root DIR --output-root DIR "
               "[--symbol-root DIR]\n"
               "CAPTURE is an ETL, ETLI, or finalized Linux perf.data file.\n";
        return 0;
    }
    if (args.size() == 1 && args.front() == "--version") {
        std::cout << "etl2md " << version() << '\n';
        return 0;
    }
    if ((args.size() == 4 || (args.size() == 6 && args[4] == "--storage")) &&
        args.front() == "index" && args[2] == "--out") {
        const auto mode = args.size() == 6 ? args[5] : "memory";
        if (mode != "disk" && mode != "memory") {
            std::cerr << "etl2md: --storage accepts disk or memory\n";
            return 2;
        }
        const auto destination = utf8_path(args[3]);
        const auto backing =
            mode == "disk" ? EventBacking::disk : EventBacking::memory;
        if (const auto result =
                index_capture(utf8_path(args[1]), destination, {}, backing);
            !result) {
            std::cerr << "etl2md: " << result.error() << '\n';
            return 1;
        }
        std::cout << "Indexed capture: " << args[3] << '\n';
        return std::cout ? 0 : 1;
    }
    if (args.front() == "query" || args.front() == "report" ||
        args.front() == "describe" || args.front() == "inspect" ||
        args.front() == "export") {
        const auto result = query_command(args.front(), args.subspan(1));
        if (!result) {
            std::cerr << "etl2md: " << result.error() << '\n';
            return 1;
        }
        return 0;
    }
    if (args.front() == "compare") {
        const auto result = compare_command(args.subspan(1));
        if (!result) {
            std::cerr << "etl2md: " << result.error() << '\n';
            return 1;
        }
        return 0;
    }
    if ((args.size() == 6 ||
         (args.size() == 8 && args[6] == "--symbol-root")) &&
        args[0] == "mcp" && args[1] == "--stdio" && args[2] == "--input-root" &&
        args[4] == "--output-root") {
        return run_mcp(utf8_path(args[3]), utf8_path(args[5]),
                       args.size() == 8 ? utf8_path(args[7])
                                        : std::filesystem::path{});
    }
    std::cerr << "etl2md: invalid arguments. Run etl2md --help for usage.\n";
    return 2;
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t **argv) {
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
    // TDH can expand provider manifest paths through %windir%. Some stdio
    // clients forward SystemRoot but omit this alias.
    if (GetEnvironmentVariableW(L"windir", nullptr, 0) == 0 &&
        GetLastError() == ERROR_ENVVAR_NOT_FOUND) {
        wchar_t windows[MAX_PATH]{};
        const auto length = GetSystemWindowsDirectoryW(windows, MAX_PATH);
        if (length != 0 && length < MAX_PATH) {
            SetEnvironmentVariableW(L"windir", windows);
        }
    }
#else
int main(int argc, char **argv) {
#endif
    try {
        std::vector<std::string> args;
        for (int index = 1; index < argc; ++index) {
#ifdef _WIN32
            const auto value = std::filesystem::path(argv[index]).u8string();
            args.emplace_back(value.begin(), value.end());
#else
            args.emplace_back(argv[index]);
#endif
        }
        return cli(args);
    } catch (const std::exception &error) {
        std::cerr << "etl2md: " << error.what() << '\n';
        return 1;
    }
}
