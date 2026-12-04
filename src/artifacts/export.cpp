#include "../cli/options.hpp"
#include "etl2md/version.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <random>
#include <set>

namespace etl2md {
namespace {

namespace fs = std::filesystem;
using Json = nlohmann::json;

struct StagingDirectory {
    fs::path path;
    fs::path destination;
    std::vector<fs::path> files;
    std::vector<fs::path> subdirs;
    std::size_t bytes{};
    std::size_t budget{};
    bool committed{};

    Result<void> begin(const fs::path &directory, std::string_view kind,
                       std::size_t total_budget) {
        const auto filename = directory.filename();
        std::error_code error;
        if (filename.empty() || filename == "." || filename == ".." ||
            fs::symlink_status(directory, error).type() !=
                fs::file_type::not_found) {
            return std::unexpected("OUTPUT_WRITE_FAILED: " + std::string(kind) +
                                   " requires a new output directory");
        }
        std::random_device random;
        const auto temp =
            directory.parent_path() /
            (".etl2md-" + std::string(kind) + "-" + std::to_string(random()) +
             "-" + std::to_string(random()));
        if (!fs::create_directory(temp, error)) {
            return std::unexpected(
                "OUTPUT_WRITE_FAILED: could not create the " +
                std::string(kind) + " staging directory");
        }
        path = temp;
        destination = directory;
        budget = total_budget;
        return {};
    }

    Result<void> save(const fs::path &name, std::string_view text) {
        if (text.size() > budget - bytes) {
            return std::unexpected(
                "BUDGET_EXCEEDED: artifact exceeds its disk budget");
        }
        auto parent = path;
        for (const auto &component : name.parent_path()) {
            parent /= component;
            std::error_code error;
            if (fs::create_directory(parent, error)) {
                subdirs.push_back(parent);
            } else if (error) {
                return std::unexpected("OUTPUT_WRITE_FAILED: could not create "
                                       "a section directory");
            }
        }
        const auto &file = files.emplace_back(path / name);
        if (const auto written = write_markdown(file, text); !written) {
            return written;
        }
        bytes += text.size();
        return {};
    }

    Result<void> publish() {
        std::error_code error;
        if (fs::symlink_status(destination, error).type() !=
            fs::file_type::not_found) {
            return std::unexpected(
                "OUTPUT_WRITE_FAILED: output directory already exists");
        }
        fs::rename(path, destination, error);
        if (error) {
            return std::unexpected(
                "OUTPUT_WRITE_FAILED: could not publish directory");
        }
        committed = true;
        return {};
    }

    ~StagingDirectory() {
        if (!committed && !path.empty()) {
            std::error_code error;
            for (const auto &file : files) {
                fs::remove(file, error);
            }
            for (auto it = subdirs.rbegin(); it != subdirs.rend(); ++it) {
                fs::remove(*it, error);
            }
            fs::remove(path, error);
        }
    }
};

} // namespace

Result<ExportBundle>
export_events(const CaptureSnapshot &capture, QuerySpec spec,
              const std::filesystem::path &directory, bool headers_only,
              std::string_view artifact_prefix, std::size_t total_budget,
              EventPageCache *cache, std::stop_token stop,
              const std::function<bool()> &can_publish) {
    if (spec.view != View::events || !spec.cursor.empty()) {
        return std::unexpected("INVALID_ARGUMENT: export requires the events "
                               "view without a cursor");
    }
    if (headers_only && !spec.fields.empty()) {
        return std::unexpected(
            "INVALID_ARGUMENT: headers-only export cannot project fields");
    }
    spec.all_properties = !headers_only && spec.fields.empty();
    StagingDirectory stage;
    if (const auto started = stage.begin(directory, "export", total_budget);
        !started) {
        return std::unexpected(started.error());
    }
    EventPageCache local;
    cache = cache ? cache : &local;
    auto plan = execute_query(capture, spec, stop, cache);
    if (!plan) {
        return std::unexpected(std::move(plan.error()));
    }
    ExportBundle bundle;
    const auto save = [&](std::string_view name,
                          std::string_view text) -> Result<void> {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: export cancelled");
        }
        return stage.save(name, text);
    };

    auto parts = Json::array();
    const auto matched_items = plan->matched_items;
    std::size_t part = 0;
    do {
        if (part == 4096) {
            return std::unexpected(
                "BUDGET_EXCEEDED: export exceeds the 4096 part limit");
        }
        const auto name = "events-" + std::to_string(++part) + ".md";
        const auto artifact = artifact_prefix.empty()
                                  ? name
                                  : std::string(artifact_prefix) + "/" + name;
        const auto page = render_markdown(capture, spec, *plan, artifact, stop);
        if (!page) {
            return std::unexpected(page.error());
        }
        if (const auto written = save(name, page->text); !written) {
            return std::unexpected(written.error());
        }
        const auto time_at = [&](std::size_t position) -> Json {
            const auto time = std::get<Event>(plan->items[position]).time_ns;
            return time == unknown_time ? Json(nullptr)
                                        : Json(std::to_string(time));
        };
        parts.push_back({
            {"file", name},
            {"items", page->returned},
            {"bytes", page->text.size()},
            {"first_time_ns", page->returned == 0 ? Json(nullptr) : time_at(0)},
            {"last_time_ns",
             page->returned == 0 ? Json(nullptr) : time_at(page->returned - 1)},
        });
        if (page->next_cursor.empty()) {
            break;
        }
        spec.cursor = page->next_cursor;
        plan = execute_query(capture, spec, stop, cache);
        if (!plan) {
            return std::unexpected(std::move(plan.error()));
        }
    } while (true);

    const auto index_artifact =
        artifact_prefix.empty() ? "INDEX.md"
                                : std::string(artifact_prefix) + "/INDEX.md";
    const std::string_view properties = headers_only          ? "none"
                                        : spec.all_properties ? "all"
                                                              : "projected";
    const auto &metadata = capture.metadata();
    const auto loss =
        metadata.source == CaptureSource::perf
            ? "perf reported losses=" +
                  std::to_string(metadata.source_lost_samples)
            : "ETL events lost=" + std::to_string(metadata.events_lost) +
                  ", buffers lost=" + std::to_string(metadata.buffers_lost);
    bundle.index =
        "# Event export\nArtifact: " + index_artifact +
        "\nCapture revision: " + std::string(capture.revision()) +
        "\nMatched: " + std::to_string(matched_items) +
        " | Parts: " + std::to_string(part) +
        "\nCoverage: complete for the selected retained events. " + loss +
        ".\nScalar properties: " + std::string(properties) +
        ".\n"
        "\n[Manifest](manifest.json) | [First part](events-1.md) | [Last "
        "part](events-" +
        std::to_string(part) + ".md)\n";
    if (const auto written = save("INDEX.md", bundle.index); !written) {
        return std::unexpected(written.error());
    }
    Json manifest{{"format", 1},
                  {"capture_revision", capture.revision()},
                  {"view", "events"},
                  {"complete", true},
                  {"filters", describe_event_filters(spec.filter)},
                  {"properties", properties},
                  {"fields", spec.fields},
                  {"items", matched_items},
                  {"parts", std::move(parts)}};
    if (metadata.source == CaptureSource::perf) {
        manifest["source"] = "perf";
        manifest["reported_losses"] =
            std::to_string(metadata.source_lost_samples);
        manifest["clock_origin_ns"] = std::to_string(metadata.clock_origin_ns);
    } else {
        manifest["events_lost"] = metadata.events_lost;
        manifest["buffers_lost"] = metadata.buffers_lost;
    }
    if (const auto written = save("manifest.json", manifest.dump(2) + "\n");
        !written) {
        return std::unexpected(written.error());
    }
    if (stop.stop_requested() || (can_publish && !can_publish())) {
        return std::unexpected("CANCELLED: export cancelled");
    }
    if (const auto published = stage.publish(); !published) {
        return std::unexpected(published.error());
    }
    bundle.bytes = stage.bytes;
    return bundle;
}

Result<std::string> write_report(const CaptureSnapshot &capture,
                                 const QuerySpec &spec,
                                 const fs::path &directory) {
    StagingDirectory stage;
    if (auto started = stage.begin(directory, "report", 2U * 1024U * 1024U);
        !started) {
        return std::unexpected(started.error());
    }
    struct Section {
        View view;
        std::string_view file;
    };
    constexpr std::array sections{
        Section{View::overview, "METADATA.md"},
        Section{View::providers, "providers.md"},
        Section{View::processes, "threads/processes.md"},
        Section{View::threads, "threads/threads.md"},
        Section{View::modules, "modules.md"},
        Section{View::events, "events.md"},
        Section{View::cpu_hotspots, "cpu/hotspots.md"},
        Section{View::cpu_functions, "cpu/functions.md"},
        Section{View::cpu_calltree, "cpu/calltree.md"},
        Section{View::scheduler_running, "threads/running.md"},
        Section{View::scheduler_ready, "threads/ready.md"},
        Section{View::disk_io, "io/disk.md"},
        Section{View::file_io, "io/file.md"},
        Section{View::usb_io, "io/usb.md"},
        Section{View::timeline, "timeline/overview.md"},
    };

    const auto &metadata = capture.metadata();
    const auto source_info =
        metadata.source == CaptureSource::perf
            ? "\nSource: Linux perf\nTimestamp origin (source ns): " +
                  std::to_string(metadata.clock_origin_ns) +
                  "\nPerf reported losses: " +
                  std::to_string(metadata.source_lost_samples)
            : "\nTimestamp origin (ETL FILETIME): " +
                  (metadata.start_filetime == 0
                       ? "N/A"
                       : std::to_string(metadata.start_filetime)) +
                  "\nETL events lost: " + std::to_string(metadata.events_lost) +
                  " | Buffers lost: " + std::to_string(metadata.buffers_lost);
    std::string index =
        "# Capture report\n\nETL2MD " + std::string(version()) +
        " | Revision " + std::string(capture.revision()) +
        "\n\nRetained event headers: " +
        std::to_string(capture.events().size()) + " | Duration (ns): " +
        (metadata.duration_ns == unknown_time
             ? "N/A"
             : std::to_string(metadata.duration_ns)) +
        source_info + "\nLocal symbol lookup: " +
        (capture.symbols() ? "enabled" : "disabled") +
        "\nDecoded CPU samples: " + std::to_string(capture.profile_samples()) +
        " | Samples linked to stacks: " +
        std::to_string(capture.stacks().linked()) + "\n";
    auto documents = Json::array();
    std::string unavailable;
    std::set<std::string> evidence;
    const auto remember = [&](char prefix, std::uint64_t id) {
        if (id != 0) {
            evidence.insert(prefix + std::to_string(id));
        }
    };
    const auto remember_first = [&](const QueryItem &item) {
        if (const auto *event = std::get_if<Event>(&item)) {
            remember('E', event->sequence);
        } else if (const auto *hotspot = std::get_if<HotspotRow>(&item)) {
            remember('E', hotspot->evidence);
            remember('S', hotspot->stack);
        } else if (const auto *function = std::get_if<FunctionRow>(&item)) {
            remember('E', function->evidence);
            remember('S', function->stack);
        } else if (const auto *ready = std::get_if<ReadyInterval>(&item)) {
            remember('E', ready->latency.first.sequence);
            remember('E', ready->latency.last.sequence);
        } else if (const auto *disk = std::get_if<DiskOperation>(&item)) {
            remember('E', disk->started.sequence);
            remember('E', disk->completed.sequence);
        } else if (const auto *file = std::get_if<FileOperation>(&item)) {
            remember('E', file->started.sequence);
            remember('E', file->completed.sequence);
        } else if (const auto *usb = std::get_if<UsbOperation>(&item)) {
            remember('E', usb->started.sequence);
            remember('E', usb->completed.sequence);
        }
    };
    const auto document = [&](const QuerySpec &query, std::string_view name,
                              std::string_view label, std::string &navigation,
                              bool inspect) -> Result<void> {
        const auto omit = [&](std::string_view reason) -> Result<void> {
            unavailable += "- ";
            unavailable += label;
            unavailable += " — ";
            unavailable += reason;
            unavailable += '\n';
            return {};
        };
        const auto result = execute_query(capture, query);
        if (!result) {
            const auto &reason = result.error();
            if (query.view != View::overview &&
                (reason.starts_with("VIEW_UNAVAILABLE:") ||
                 reason.starts_with("INVALID_FILTER:") ||
                 reason.starts_with("BUDGET_EXCEEDED:"))) {
                return omit(reason);
            }
            return std::unexpected(reason);
        }
        const auto page = render_markdown(capture, query, *result);
        if (!page) {
            if (query.view != View::overview &&
                page.error().starts_with("BUDGET_EXCEEDED:")) {
                return omit(page.error());
            }
            return std::unexpected(page.error());
        }
        if (inspect && page->returned == 0) {
            return omit("evidence unavailable in this capture");
        }
        if (auto written = stage.save(name, page->text); !written) {
            return written;
        }
        documents.push_back({{"file", name},
                             {"view", view_name(query.view)},
                             {"items", page->returned},
                             {"matched", result->matched_items},
                             {"has_more", !page->next_cursor.empty()},
                             {"bytes", page->text.size()}});
        if (query.view == View::overview) {
            index += "Selected event headers: " +
                     std::to_string(result->matched_events) +
                     "\n\n## Sections\n\n";
        }
        navigation +=
            "- [" + std::string(label) + "](" + std::string(name) + ")\n";
        if (!inspect && page->returned != 0 && !result->items.empty()) {
            remember_first(result->items.front());
            if (query.view == View::cpu_functions) {
                const auto displayed =
                    std::span(result->items).first(page->returned);
                const auto resolved =
                    std::ranges::find_if(displayed, [](const auto &item) {
                        const auto *function = std::get_if<FunctionRow>(&item);
                        return function && function->resolved;
                    });
                if (resolved != displayed.end()) {
                    remember_first(*resolved);
                }
            }
        }
        return {};
    };

    QuerySpec query = spec;
    query.rule.reset();
    query.threshold.reset();
    query.min_samples.reset();
    query.metric.reset();
    query.bucket_ns.reset();
    query.bucket_alignment.reset();
    query.fields.clear();
    for (const auto &section : sections) {
        query.view = section.view;
        if (section.view == View::events) {
            query.fields = spec.fields;
        } else if (section.view == View::timeline) {
            query.metric = spec.metric;
            query.bucket_ns = spec.bucket_ns;
            query.bucket_alignment = spec.bucket_alignment;
        }
        const auto label = section.view == View::overview
                               ? "Metadata and coverage"
                               : view_name(section.view);
        if (auto written = document(query, section.file, label, index, false);
            !written) {
            return std::unexpected(written.error());
        }
        query.fields.clear();
    }
    query = spec;
    query.view = View::findings;
    query.bucket_alignment.reset();
    query.fields.clear();
    query.metric.reset();
    std::string findings;
    for (const auto rule : finding_rules) {
        if (spec.rule && rule != *spec.rule) {
            continue;
        }
        query.rule = rule;
        query.bucket_ns = rule == FindingRule::disk_write_rate ? spec.bucket_ns
                                                               : std::nullopt;
        const auto label = finding_rule_name(rule);
        const auto file = "findings/" + std::string(label) + ".md";
        if (auto written = document(query, file, label, findings, false);
            !written) {
            return std::unexpected(written.error());
        }
    }
    if (!findings.empty()) {
        const auto page =
            "# Findings\n\n[Capture report](INDEX.md)\n\n" + findings;
        if (auto written = stage.save("FINDINGS.md", page); !written) {
            return std::unexpected(written.error());
        }
        documents.push_back({{"file", "FINDINGS.md"}, {"bytes", page.size()}});
        index += "- [Findings](FINDINGS.md)\n";
    }
    std::string evidence_links;
    for (const auto &id : evidence) {
        QuerySpec inspect;
        inspect.limit = spec.limit;
        inspect.max_bytes = spec.max_bytes;
        if (auto selected = select_inspection(inspect, id); !selected) {
            return std::unexpected(selected.error());
        }
        const auto file = "evidence/" + id + ".md";
        if (auto written = document(inspect, file, id, evidence_links, true);
            !written) {
            return std::unexpected(written.error());
        }
    }
    if (!evidence_links.empty()) {
        index += "\n## Evidence from the displayed rows\n\n" + evidence_links;
    }
    if (!unavailable.empty()) {
        index += "\n## Sections unavailable for this report\n\n" + unavailable;
    }
    index += "\n[Manifest](manifest.json)\n\n"
             "Each section shows its selection and page coverage. Use `etl2md "
             "query` with the same view and filters to continue a section "
             "or `etl2md inspect` with an evidence ID from this revision.\n";
    const Json manifest{{"format", 1},
                        {"capture_revision", capture.revision()},
                        {"index", "INDEX.md"},
                        {"documents", std::move(documents)}};
    if (auto written = stage.save("manifest.json", manifest.dump(2) + "\n");
        !written) {
        return std::unexpected(written.error());
    }
    if (auto written = stage.save("INDEX.md", index); !written) {
        return std::unexpected(written.error());
    }
    if (auto published = stage.publish(); !published) {
        return std::unexpected(published.error());
    }
    return index;
}

} // namespace etl2md
