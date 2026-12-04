#include "inspect.hpp"
#include "../session.hpp"
#include "../request_control.hpp"

#include <algorithm>

namespace etl2md::mcp {

namespace {

void append_inspected_symbol(Json &value, const ResolvedSymbol &symbol) {
    value["function"] = symbol.name;
    if (!symbol.file.empty() && symbol.line != 0) {
        value["source"] = {{"file", symbol.file}, {"line", symbol.line}};
    }
}

} // namespace

Json inspected_event(const CaptureSnapshot &capture, const Event &event, std::size_t depth) {
    Json result = {{"id", "E" + std::to_string(event.sequence)},
                   {"event_id", event.event_id},
                   {"time_ns", event.time_ns == unknown_time ? Json(nullptr) : Json(std::to_string(event.time_ns))}};
    const auto context = capture.context(event);
    if (context.process != 0) {
        result["process"] = "P" + std::to_string(context.process);
    }
    if (context.thread != 0) {
        result["thread"] = "T" + std::to_string(context.thread);
    }
    if (const auto *link = capture.stacks().for_sample(event.sequence); link && link->stack != 0) {
        result["stack"] = "S" + std::to_string(link->stack);
    }
    if (capture.perf_metric(event.source_event)) {
        result["perf_event"] = event.source_event;
    }
    if (const auto *path = capture.switch_out_path(event.sequence)) {
        auto frames = Json::array();
        auto resolved = Json::array();
        const auto shown = std::min(depth, path->frames.size());
        for (std::size_t index = 0; index < shown; ++index) {
            const auto address = path->frames[index];
            frames.push_back(std::to_string(address));
            if (const auto &symbols = capture.symbols(); symbols && path->first_sample_ns != unknown_time) {
                const auto key = capture.symbol_address(*path, address);
                if (const auto *symbol = symbols->at(key)) {
                    Json value = {{"index", index}, {"module", "M" + std::to_string(key.module)},
                                  {"mapping_offset", std::to_string(key.rva)}};
                    append_inspected_symbol(value, *symbol);
                    if (!symbol->outer_file.empty() && symbol->outer_line != 0) {
                        if (value.contains("source")) {
                            value["inline_source"] = value.at("source");
                        }
                        value["source"] = {{"file", symbol->outer_file}, {"line", symbol->outer_line}};
                    }
                    resolved.push_back(std::move(value));
                }
            }
        }
        result["switch_out_callchain"] = {{"frames", std::move(frames)},
                                         {"total_frames", path->frames.size()}};
        if (!resolved.empty()) {
            result["switch_out_callchain"]["resolved_frames"] = std::move(resolved);
        }
    }
    if (event.profile_state != ProfileState::decoded) {
        return result;
    }

    const auto ip = event.sample.instruction_pointer;
    Json sample = {{"instruction_pointer", std::to_string(ip)}};
    if (const auto period = capture.perf_period(event)) {
        sample["period"] = std::to_string(*period);
    }
    const auto module_id = capture.module_for(event, ip);
    if (const auto *module = capture.modules().by_id(module_id)) {
        const auto &image = module->image;
        sample["module"] = {{"id", "M" + std::to_string(module_id)}, {"path", image.path},
                            {"mapping_offset", std::to_string(ip - image.base)}};
        if (!image.build_id.empty()) {
            sample["module"]["build_id"] = image.build_id;
        }
    }
    if (const auto &symbols = capture.symbols()) {
        const auto key = capture.symbol_address(event, ip);
        if (const auto *symbol = symbols->at(key)) {
            append_inspected_symbol(sample, *symbol);
        }
    }
    result["sample"] = std::move(sample);
    return result;
}

Result<std::string> Session::inspect_stack(const OpenCapture &opened, const std::string &handle,
                                      const std::string &path, const Json &args, const QuerySpec &spec,
                                      RequestControl &request, Json &structured) {
    const auto &snapshot = opened.snapshot;
    const auto stop = request.token();
    const auto source = resolve_input(input_, opened.source);
    if (!source) {
        return std::unexpected(source.error());
    }
    std::error_code ec;
    const auto unchanged = [&] {
        return fs::file_size(*source, ec) == opened.source_size && !ec &&
               fs::last_write_time(*source, ec) == opened.source_modified && !ec;
    };
    if (!unchanged()) {
        return std::unexpected("INPUT_CHANGED: reopen the source capture before inspecting stacks");
    }
    auto stack = inspect_request_stack(snapshot, *source, spec, path, stop, opened.local_symbols);
    if (!stack) {
        return std::unexpected(std::move(stack.error()));
    }
    if (!unchanged()) {
        return std::unexpected("INPUT_CHANGED: source changed during stack lookup");
    }
    auto followups = Json::array();
    const auto inspect = [&](std::string id) {
        followups.push_back({{"tool", "inspect"},
                             {"arguments", {{"capture", handle}, {"id", std::move(id)}}}});
    };
    if (stack->suggested_module) {
        inspect("M" + std::to_string(stack->suggested_module));
    }
    const auto evidence = "E" + std::to_string(stack->stackwalk);
    inspect(evidence);
    structured = {{"artifact", path}, {"revision", snapshot.revision()}, {"id", args["id"]},
                  {"stackwalk", evidence}, {"frames", stack->frames}, {"returned_frames", stack->returned},
                  {"resolved_frames", stack->resolved}, {"source_frames", stack->source_frames}};
    for (const auto &[field, event] : {std::pair{"cache_definition", stack->definition},
                                      {"user_stackwalk", stack->user_stackwalk},
                                      {"user_cache_definition", stack->user_definition}}) {
        if (event) {
            auto id = "E" + std::to_string(event);
            inspect(id);
            structured[field] = std::move(id);
        }
    }
    if (stack->fragment) {
        structured["fragment"] = true;
    }
    if (stack->switch_in) {
        structured["switch_in"] = args["id"];
    }
    structured["followups"] = std::move(followups);
    if (args.value("include_event", false)) {
        structured["event"] = inspected_event(snapshot, stack->event, spec.max_depth);
    }
    return publish(path, std::move(stack->text), request);
}

} // namespace etl2md::mcp
