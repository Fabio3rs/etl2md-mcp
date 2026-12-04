#include "capabilities.hpp"
#include "findings.hpp"
#include "grouping.hpp"
#include "projection.hpp"
#include "timeline.hpp"
#include "../format/markdown_parts.hpp"

#include <algorithm>

namespace etl2md {

std::string describe_query_view(const CaptureSnapshot &capture, View view) {
    return describe_query_capabilities(capture, view, query_view_capabilities(capture, view));
}

Result<QuerySpec> timeline_starter(const CaptureSnapshot &capture, TimelineMetric metric,
                                   std::optional<std::uint32_t> perf_event,
                                   std::optional<std::uint32_t> pid) {
    if (!timeline_metric_available(capture, metric)) {
        return std::unexpected("VIEW_UNAVAILABLE: no captured evidence for timeline metric " +
                               std::string(timeline_metric_name(metric)));
    }
    QuerySpec starter{};
    starter.view = View::timeline;
    starter.limit = 5;
    starter.metric = metric;
    const auto rss = timeline_rss_member(metric);
    const bool windows_memory = !timeline_process_memory_field(metric).empty();
    if (windows_memory) {
        if (!pid || *pid == 0 || *pid == unknown_os_id) {
            return std::unexpected("INVALID_FILTER: select a measured PID for the Windows memory timeline");
        }
        starter.filter.pid = pid;
    } else if (metric == TimelineMetric::futex_wait_ns) {
        starter.filter.header_pid = pid;
    } else if (pid) {
        return std::unexpected("INVALID_FILTER: this timeline starter does not select a PID");
    }
    const bool stat = metric == TimelineMetric::perf_stat_delta;
    const bool perf_cpu = metric == TimelineMetric::cpu_samples &&
                          capture.metadata().source == CaptureSource::perf;
    if (perf_event && !rss && !stat && !perf_cpu) {
        return std::unexpected("INVALID_FILTER: this timeline starter does not select a perf event");
    }
    if (rss || stat || perf_cpu) {
        const auto eligible = [&](const auto &entry) {
            return rss ? entry.has_rss(*rss) : stat ? entry.timed_stat_deltas != 0
                                                   : entry.samples != 0;
        };
        if (perf_event) {
            const auto *selected = capture.perf_metric(*perf_event);
            if (!selected || !eligible(*selected)) {
                return std::unexpected("INVALID_FILTER: perf event has no evidence for this timeline metric");
            }
        } else {
            const auto &catalog = capture.metadata().perf_metrics;
            const auto event = std::ranges::find_if(catalog, eligible);
            if (event == catalog.end()) {
                return std::unexpected("VIEW_UNAVAILABLE: timeline metric has no eligible perf event");
            }
            perf_event = static_cast<std::uint32_t>(event - catalog.begin() + 1);
        }
        starter.filter.perf_event = perf_event;
    }
    if (rss) {
        starter.group_by = {{GroupDimension::process, {}},
                            {GroupDimension::property, "mm_id"}};
    } else if (timeline_is_usb(metric)) {
        starter.group_by = {{GroupDimension::pipe, {}}};
    } else if (metric == TimelineMetric::futex_wait_ns) {
        starter.group_by = {{GroupDimension::process, {}}, {GroupDimension::property, "uaddr"}};
    }
    auto rank = GroupSortField::sum;
    starter.metrics = {QueryMeasure::count, QueryMeasure::observed, QueryMeasure::sum};
    if (metric == TimelineMetric::scheduled_ns) {
        starter.group_by = {{GroupDimension::cpu, {}}};
        rank = GroupSortField::busy_percent;
        starter.metrics = {QueryMeasure::busy_percent, QueryMeasure::coverage_percent};
    } else if (metric == TimelineMetric::scheduler_busy_ns) {
        starter.group_by = {{GroupDimension::tid, {}}};
        starter.metrics = {QueryMeasure::observed, QueryMeasure::sum};
    } else if (metric == TimelineMetric::dxgkrnl_render_active_ns) {
        rank = GroupSortField::active_percent;
        starter.metrics.push_back(QueryMeasure::active_percent);
    } else if (timeline_is_memory_gauge(metric) || timeline_is_duration(metric)) {
        rank = GroupSortField::p99;
        starter.metrics = {QueryMeasure::count, QueryMeasure::observed,
                           QueryMeasure::p50, QueryMeasure::p95, QueryMeasure::p99};
    }
    if (timeline_is_usb(metric) || metric == TimelineMetric::futex_wait_ns) {
        starter.metrics.push_back(QueryMeasure::max);
    }
    starter.sort_keys = {{rank, SortOrder::desc}};
    return starter;
}

Result<QuerySpec> perf_hotspot_starter(const CaptureSnapshot &capture, std::uint32_t perf_event) {
    const auto *event = capture.perf_metric(perf_event);
    if (!event || event->samples == 0) {
        return std::unexpected("INVALID_FILTER: perf event has no decoded CPU samples");
    }
    QuerySpec starter{};
    starter.view = View::cpu_hotspots;
    starter.limit = 5;
    starter.filter.perf_event = perf_event;
    if (capture.symbols() && !capture.symbols()->resolved.empty()) {
        starter.group_by = {{GroupDimension::symbol, {}}};
        starter.metrics = {QueryMeasure::samples};
        const auto sort = event->has_period() ? GroupSortField::period : GroupSortField::count;
        starter.sort_keys = {{sort, SortOrder::desc}};
        if (event->has_period()) {
            starter.metrics.push_back(QueryMeasure::period);
        }
    } else if (event->has_period()) {
        starter.sort = QuerySort::period_desc;
    }
    return starter;
}

std::string describe_query_starter(const CaptureSnapshot &capture, const QuerySpec &starter) {
    const auto view = view_name(starter.view);
    const auto metric = starter.metric ? timeline_metric_name(*starter.metric) : std::string_view{};
    std::string text = "# ";
    text += view;
    if (!metric.empty()) {
        text += ' ';
        text += metric;
    }
    if (starter.rule) {
        text += ' ';
        text += finding_rule_name(*starter.rule);
    }
    text += "\nAvailability: available\n";
    if (const auto id = starter.filter.perf_event) {
        text += "Selected perf event: " + std::to_string(*id) + " ";
        const auto *event = capture.perf_metric(*id);
        markdown::append_escaped(text, event->name);
        text += '\n';
    }
    if (starter.metric) {
        const auto measurement = timeline_measurement(*starter.metric);
        text += "Unit: ";
        markdown::append_escaped(text, timeline_unit(capture, *starter.metric, starter.filter.perf_event));
        text += " | Kind: ";
        text += measurement.kind;
        text += " | Time anchor: ";
        text += measurement.time_anchor;
        text += "\nObserved: ";
        text += measurement.observed;
        text += ".\n";
        const auto filters = io_filter_fields(timeline_source_view(*starter.metric), capture.metadata().source, true);
        if (!filters.empty()) {
            text += "Filters: ";
            for (const auto filter : filters) {
                text += filter;
                text += ", ";
            }
            text.resize(text.size() - 2);
            text += '\n';
        }
    }
    text += "Example: etl2md query CAPTURE --view ";
    text += view;
    if (!metric.empty()) {
        text += " --metric ";
        text += metric;
    }
    if (starter.rule) {
        text += " --rule ";
        text += finding_rule_name(*starter.rule);
        if (*starter.rule == FindingRule::cpu_function_share) {
            text += " --symbols local --symbol-root SYMBOL_ROOT";
        }
    }
    if (const auto pid = starter.filter.pid) {
        text += " --pid " + std::to_string(*pid);
    }
    if (const auto pid = starter.filter.header_pid) {
        text += " --header-pid " + std::to_string(*pid);
    }
    if (const auto id = starter.filter.perf_event) {
        text += " --perf-event " + std::to_string(*id);
    }
    if (!starter.group_by.empty()) {
        text += " --group-by ";
        for (const auto &group : starter.group_by) {
            text += group_field_name(group);
            text += ',';
        }
        text.pop_back();
        if (starter.view == View::cpu_hotspots) {
            text += " --symbols local --symbol-root SYMBOL_ROOT";
        }
    }
    if (!starter.metrics.empty()) {
        text += " --metrics ";
        for (const auto measure : starter.metrics) {
            text += query_measure_name(measure);
            text += ',';
        }
        text.pop_back();
    }
    if (!starter.sort_keys.empty()) {
        text += " --sort ";
        text += group_sort_field_name(starter.sort_keys.front().field);
        text += ":desc";
    } else if (starter.sort != QuerySort::native) {
        text += " --sort ";
        text += query_sort_name(starter.sort);
    }
    text += " --limit " + std::to_string(starter.limit) + "\n";
    return text;
}

std::string describe_query_capabilities(const CaptureSnapshot &capture, View view,
                                        const ViewCapabilities &capabilities) {
    std::string result = "# " + std::string(view_name(view)) + "\n";
    result += capabilities.available ? "Availability: available\n"
                                     : "Availability: unavailable in this capture\n";
    if (!capabilities.time_anchor.empty()) {
        result += "Time anchor: ";
        result += capabilities.time_anchor;
        result += '\n';
    }
    const auto list = [&](std::string_view label, std::span<const std::string_view> values) {
        if (values.empty()) {
            return;
        }
        result += label;
        for (auto i = values.begin(); i != values.end(); ++i) {
            if (i != values.begin()) {
                result += ", ";
            }
            result += *i;
        }
        result += '\n';
    };
    list("Filters: ", capabilities.filters);
    list("Measurements: ", capabilities.metrics);
    list("Ungrouped sort: ", capabilities.sorts);
    if (!capabilities.coverage.empty()) {
        result += "Coverage: ";
        for (auto i = capabilities.coverage.begin(); i != capabilities.coverage.end(); ++i) {
            if (i != capabilities.coverage.begin()) {
                result += " | ";
            }
            result += i->first;
            result += '=';
            result += std::to_string(i->second);
        }
        result += '\n';
    }
    const auto fields = query_group_dimensions(capture, view);
    if (!fields.empty()) {
        result += "Group by up to four dimensions: ";
        for (auto i = fields.begin(); i != fields.end(); ++i) {
            if (i != fields.begin()) {
                result += ", ";
            }
            result += *i;
        }
        result += ". Sort groups by count_asc or count_desc. For time_bucket, set bucket_ns.\n";
        result += "With time_bucket, use time_asc or time_desc to order by bucket start.\n";
        result += "Ordered sort keys (asc or desc, up to four): ";
        const auto sort_fields = query_group_sort_fields(capture, view);
        for (auto i = sort_fields.begin(); i != sort_fields.end(); ++i) {
            if (i != sort_fields.begin()) {
                result += ", ";
            }
            result += *i;
        }
        result += ". Unknown values sort last. Use time with time_bucket.\n";
        result += "Projected metrics (--metrics): ";
        const auto projected = group_projection_fields(capture, view);
        for (auto i = projected.begin(); i != projected.end(); ++i) {
            if (i != projected.begin()) {
                result += ", ";
            }
            result += query_measure_name(*i);
        }
        result += ".\n";
        result += "Coverage basis: records";
        if (view == View::usb_io || view == View::file_io || view == View::disk_io) {
            result += ", bytes";
        } else if (view == View::cpu_hotspots &&
                   capture.metadata().source == CaptureSource::perf) {
            result += ", period for one perf event";
        }
        result += ". min_percent uses the full selection. target_coverage keeps the smallest descending prefix.\n";
        if (view == View::usb_io || view == View::file_io || view == View::disk_io) {
            result += "I/O groups also support bytes_desc";
            if (view != View::disk_io || capture.metadata().source != CaptureSource::perf) {
                result += ", duration_desc, p99_asc and p99_desc";
                result += ". duration_stats adds exact duration ranks, checked sum and population moments";
            }
            result += ".\n";
        }
    }
    if (view == View::usb_io) {
        result +=
            "Transfers: control, control_ex, bulk_or_interrupt, isochronous. "
            "Status: success or failed.\n"
            "Handles are capture-local decimal strings. For a PID, first use "
            "events with header_pid and inspect a dispatch for device and "
            "pipe.\n"
            "Example: etl2md query usb.etl --view usb.io --sort duration_desc "
            "--limit 5\n";
    } else if (view == View::file_io || view == View::disk_io) {
        const bool file = view == View::file_io;
        if (!file && capture.metadata().source == CaptureSource::perf) {
            result += "Use inspect for the raw sector and "
                      "operation flags. Request lifetime correlation is unavailable.\n";
            return result;
        }
        if (file && capture.metadata().source == CaptureSource::perf) {
            result += "Operations: read, write or sync. Use inspect to see raw "
                      "arguments and return values. File paths need separate "
                      "descriptor lifetime evidence. To select one syscall, "
                      "use a perf_event marked file.io entry. Scope fd by "
                      "process and time when investigating one file.\n";
            return result + describe_perf_catalog(capture);
        }
        result +=
            file ? "Path uses substring matching. path_exact matches the recorded path verbatim. Operations: read, write or sync.\n"
                 : "Identity refers to the issuer.\n";
        if (file) {
            result +=
                "Example: etl2md query system.etli --storage disk --view "
                "file.io "
                "--path physical_part --operation write --sort duration_desc\n";
        }
    } else if (view == View::perf_metrics) {
        result += "Perf event attributes in capture order. Filter text by event name. "
                  "Use limit, max_bytes or max_tokens and the returned cursor to page. "
                  "The ID is the perf_event selector in sample and counter queries.\n"
                  "Example: etl2md query CAPTURE --view perf.metrics --text page-faults --limit 5\n";
    } else if (view == View::events) {
        result += "Grouped events can count distinct values with distinct_by. "
                  "Use tid for header TIDs and thread for resolved thread instances.\n";
        if (capture.metadata().source == CaptureSource::perf) {
            result += "Inspect E IDs for properties. "
                      "Use event_id=9 to restrict the selection to perf sample "
                      "records.\n";
            return result + describe_perf_catalog(capture);
        }
        result += "Use inspect to discover properties.\n";
    } else if (view == View::cpu_hotspots || view == View::cpu_functions ||
               view == View::cpu_calltree) {
        if (capture.metadata().stack_budget_exceeded) {
            result += "Stack correlation exceeded its budget. Use cpu.hotspots "
                      "for addresses or cpu.functions for module offsets.\n";
        }
        if (capture.metadata().source == CaptureSource::perf) {
            if (view == View::cpu_hotspots) {
                result += "Sort: period_desc to rank by the selected event's "
                          "sampled period.\n"
                          "Example: etl2md query cpu.perf.data --view "
                          "cpu.hotspots --perf-event 1 --sort period_desc\n";
            }
            return result + describe_perf_catalog(capture);
        }
        result += "Example: etl2md query system.etli --storage disk --view "
                  "cpu.hotspots --thread T9\n";
    } else if (view == View::offcpu_hotspots || view == View::offcpu_calltree) {
        result += "Uses observed switch-out callchains and complete intervals selected by switch-in time. "
                  "CPU refers to switch-in. Off-CPU time is blocked time plus ready time.\n";
    } else if (view == View::scheduler_wakeups || view == View::scheduler_migrations) {
        result += "Lists observed Linux scheduler tracepoints. CPU and header IDs refer to the emitter; "
                  "PID, TID and instance filters refer to the affected thread.\n";
    } else if (view == View::scheduler_blocked) {
        result += "Selects by the observed wakeup. Duration spans the waiting switch-out and wakeup. "
                  "The CPU filter refers to switch-out.\n";
    } else if (view == View::scheduler_running ||
               view == View::scheduler_ready) {
        result += view == View::scheduler_running ? "Running intervals contribute their overlap.\n"
                                                  : "Completed waits are assigned to switch-in. Use duration_desc for the longest waits.\n";
    } else if (view == View::timeline) {
        result +=
            "Options: metric, bucket_ns, bucket_alignment, threshold and histogram_bounds. "
            "Selection alignment starts buckets at the selected window. Sort accepts ordered field/order keys. "
            "Histograms use up to eight increasing inclusive bounds in the unit of each scalar observation. "
            "Filters and sort fields depend on the metric. "
            "File metrics accept file.io filters except operation, which the metric selects. "
            "usb.transfer.ns accepts usb.io filters. Disk metrics select an operation and accept disk_device. "
            "Time is a half-open window in nanoseconds.\nAvailable metrics:\n";
        for (const auto metric : timeline_metrics) {
            if (timeline_metric_available(capture, metric)) {
                result += "- ";
                result += timeline_metric_name(metric);
                result += " (sort: ";
                const auto fields = timeline_sort_fields(metric);
                for (auto i = fields.begin(); i != fields.end(); ++i) {
                    if (i != fields.begin()) {
                        result += ", ";
                    }
                    result += *i;
                }
                result += "; group by: ";
                const auto groups = timeline_group_fields(capture, metric);
                for (auto i = groups.begin(); i != groups.end(); ++i) {
                    if (i != groups.begin()) {
                        result += ", ";
                    }
                    result += *i;
                }
                result += "; project: ";
                const auto projected = timeline_projection_fields(metric);
                for (auto i = projected.begin(); i != projected.end(); ++i) {
                    if (i != projected.begin()) {
                        result += ", ";
                    }
                    result += query_measure_name(*i);
                }
                const auto measurement = timeline_measurement(metric);
                result += "; unit: ";
                result += measurement.unit;
                result += "; time: ";
                result += measurement.time_anchor;
                if (metric == TimelineMetric::perf_stat_delta) {
                    result += "; requires: perf_event";
                }
                if (timeline_rss_member(metric)) {
                    result += "; requires group_by: process, property:mm_id";
                }
                if (!timeline_process_memory_field(metric).empty()) {
                    result += "; requires: pid";
                }
                result += ')';
                result += '\n';
            }
        }
        if (timeline_metric_available(capture, TimelineMetric::perf_stat_delta)) {
            return result + describe_perf_catalog(capture);
        }
    } else if (view == View::findings || view == View::diagnose) {
        if (view == View::diagnose) {
            result += "Runs rules that can apply the selected time, identity and ETW path filters. "
                      "Use header_pid for DXGI or futex waits and perf_event for CPU samples. ";
        }
        result += "Options: rule, threshold, min_samples and bucket_ns where "
                  "applicable on findings. "
                  "Available rules and threshold units:\n";
        for (const auto rule : finding_rules) {
            if (view == View::diagnose && rule == FindingRule::dxgi_present_spike) {
                continue;
            }
            if (finding_rule_available(capture, rule)) {
                result += "- ";
                result += finding_rule_name(rule);
                result += " (";
                result += finding_rule_unit(rule);
                result += "): ";
                result += finding_rule_basis(rule);
                result += ". ";
                result += finding_rule_limitation(rule);
                if (view == View::diagnose || finding_is_present(rule)) {
                    result += " Filters:";
                    for (const auto field : diagnosis_filters(capture.metadata().source, rule)) {
                        result += ' ';
                        result += field;
                    }
                    result += '.';
                } else if (finding_is_usb(rule)) {
                    result += " Filters: time, cpu, usb_provider, usb_device, usb_pipe, usb_transfer";
                    result += rule == FindingRule::usb_latency ? ", usb_status." : ".";
                } else if (finding_rss_metric(rule)) {
                    result += " Filters:";
                    for (const auto field : rss_growth_filters) {
                        result += ' ';
                        result += field;
                    }
                    result += '.';
                } else if (rule == FindingRule::futex_wait_latency) {
                    result += " Filters:";
                    for (const auto field : futex_wait_filters) {
                        result += ' ';
                        result += field;
                    }
                    result += '.';
                }
                result += '\n';
            }
        }
    } else if (view == View::stack) {
        result += "Provide a capture-local stack instance ID.\n";
    } else if (view == View::overview || view == View::providers) {
        result += "Use query with this view for capture-level event counts and "
                  "coverage.\n";
    }
    return result;
}

} // namespace etl2md
