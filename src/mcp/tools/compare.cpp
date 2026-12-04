#include "../session.hpp"
#include "../request_control.hpp"
#include "../responses/compare.hpp"
#include "../validation.hpp"

#include "../../cli/options.hpp"
#include "../../query/capabilities.hpp"
#include "../../query/compare_plan.hpp"
#include "../../query/timeline.hpp"

namespace etl2md::mcp {

Result<std::string> Session::compare(const Json &args, RequestControl &request, Json &structured) {
    const auto &baseline =
        args.at("baseline").get_ref<const std::string &>();
    const auto &candidate =
        args.at("candidate").get_ref<const std::string &>();
    const auto first = captures_.find(baseline);
    const auto last = captures_.find(candidate);
    if (first == captures_.end() || last == captures_.end()) {
        return std::unexpected("CAPTURE_NOT_FOUND: comparison requires two "
                               "open capture handles");
    }
    CompareSpec spec;
    const auto view =
        parse_view(args.at("view").get_ref<const std::string &>());
    if (!view) {
        return std::unexpected(view.error());
    }
    spec.view = *view;
    spec.match_symbols = args.value("match", std::string{}) == "symbol";
    spec.weight_by_period = args.value("weight", std::string{}) == "period";
    if (const auto metric = args.find("metric"); metric != args.end()) {
        const auto parsed = parse_timeline_metric(metric->get_ref<const std::string &>());
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        spec.metric = *parsed;
    }
    if (const auto field = args.find("percentile"); field != args.end()) {
        const auto percentile = parse_compare_percentile(field->get_ref<const std::string &>());
        if (!percentile) {
            return std::unexpected(percentile.error());
        }
        spec.percentile = *percentile;
    }
    if (const auto field = args.find("sort"); field != args.end()) {
        const auto sort = parse_compare_sort(field->get_ref<const std::string &>());
        if (!sort) {
            return std::unexpected(sort.error());
        }
        spec.sort = *sort;
    }
    if (const auto bounds = args.find("histogram_bounds"); bounds != args.end()) {
        auto parsed = parse_histogram_bounds(*bounds);
        if (!parsed) {
            return std::unexpected(parsed.error());
        }
        spec.histogram_bounds = std::move(*parsed);
    }
    if (args.value("window", std::string{}) == "independent") {
        spec.window = CompareWindow::independent;
    }
    spec.workload = args.value("workload", std::string{});
    spec.limit = args.value("limit", spec.limit);
    spec.max_bytes = args.value("max_bytes", spec.max_bytes);
    if (args.contains("max_tokens")) {
        spec.max_tokens = args.at("max_tokens").get<std::size_t>();
    }
    if (args.contains("filter")) {
        if (const auto parsed =
                parse_rpc_filter(spec.filter, args.at("filter"));
            !parsed) {
            return std::unexpected(parsed.error());
        }
    }
    const std::pair<const char *, std::optional<std::uint64_t> *> decimal_selectors[] = {
        {"baseline_from_ns", &spec.baseline_from_ns}, {"baseline_to_ns", &spec.baseline_to_ns},
        {"candidate_from_ns", &spec.candidate_from_ns}, {"candidate_to_ns", &spec.candidate_to_ns},
        {"baseline_work", &spec.baseline_work},
        {"candidate_work", &spec.candidate_work},
        {"baseline_usb_device", &spec.baseline_usb_device}, {"candidate_usb_device", &spec.candidate_usb_device},
        {"baseline_usb_pipe", &spec.baseline_usb_pipe}, {"candidate_usb_pipe", &spec.candidate_usb_pipe},
        {"baseline_swap_chain", &spec.baseline_swap_chain}, {"candidate_swap_chain", &spec.candidate_swap_chain},
        {"baseline_gpu_context", &spec.baseline_gpu_context}, {"candidate_gpu_context", &spec.candidate_gpu_context}};
    for (const auto &[name, destination] : decimal_selectors) {
        if (args.contains(name)) {
            const auto value = decimal<std::uint64_t>(
                args.at(name).get_ref<const std::string &>());
            if (!value) {
                return std::unexpected(value.error());
            }
            *destination = *value;
        }
    }
    const std::pair<const char *, std::optional<std::uint32_t> *> scopes[] =
        {{"baseline_process", &spec.baseline_process},
         {"candidate_process", &spec.candidate_process},
         {"baseline_thread", &spec.baseline_thread},
         {"candidate_thread", &spec.candidate_thread}};
    for (const auto &[name, destination] : scopes) {
        if (args.contains(name)) {
            const bool process =
                std::string_view(name).ends_with("process");
            EventFilter parsed;
            const auto accepted =
                set_filter(parsed, process ? "process" : "thread",
                           args.at(name).get_ref<const std::string &>());
            if (!accepted) {
                return std::unexpected(accepted.error());
            }
            *destination = process ? parsed.process : parsed.thread;
        }
    }
    const std::pair<const char *, std::optional<std::string> *> path_selectors[] = {
        {"baseline_path_exact", &spec.baseline_path_exact}, {"candidate_path_exact", &spec.candidate_path_exact}};
    for (const auto &[name, destination] : path_selectors) {
        if (const auto field = args.find(name); field != args.end()) {
            *destination = field->get<std::string>();
        }
    }
    const std::pair<const char *, std::optional<std::uint32_t> *> numeric_selectors[] = {
        {"baseline_tid", &spec.baseline_tid}, {"candidate_tid", &spec.candidate_tid},
        {"baseline_pid", &spec.baseline_pid}, {"candidate_pid", &spec.candidate_pid},
        {"baseline_fd", &spec.baseline_fd}, {"candidate_fd", &spec.candidate_fd},
        {"baseline_disk_device", &spec.baseline_disk_device}, {"candidate_disk_device", &spec.candidate_disk_device},
        {"baseline_header_pid", &spec.baseline_header_pid}, {"candidate_header_pid", &spec.candidate_header_pid},
        {"baseline_mm_id", &spec.baseline_mm_id}, {"candidate_mm_id", &spec.candidate_mm_id},
        {"baseline_perf_event", &spec.baseline_perf_event},
        {"candidate_perf_event", &spec.candidate_perf_event}};
    for (const auto &[name, destination] : numeric_selectors) {
        if (const auto field = args.find(name); field != args.end()) {
            *destination = field->get<std::uint32_t>();
        }
    }
    const auto scope =
        baseline + "." + candidate + "." + artifacts_.folder + ":";
    spec.cursor = args.value("cursor", std::string{});
    if (!spec.cursor.empty()) {
        if (!spec.cursor.starts_with(scope)) {
            return std::unexpected(
                "INVALID_CURSOR: cursor belongs to another capture pair");
        }
        spec.cursor.erase(0, scope.size());
    }
    const auto path = artifacts_.next();
    const auto &left = first->second.snapshot;
    const auto &right = last->second.snapshot;
    const auto plan = prepare_compare(left, right, spec, request.token());
    if (!plan) {
        return std::unexpected(plan.error());
    }
    auto page = render_compare_markdown(left, right, spec, *plan, path, request.token(), scope);
    if (!page) {
        return std::unexpected(page.error());
    }
    const auto response = populate_compare_response(left, right, path, args, spec, *plan, *page,
                                                    request.token(), structured);
    if (!response) {
        return std::unexpected(response.error());
    }
    return publish(path, std::move(page->text), request);
}

} // namespace etl2md::mcp
