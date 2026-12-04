#include "../query/compare_plan.hpp"
#include "markdown_parts.hpp"
#include "page_budget.hpp"

#include <algorithm>

namespace etl2md {
using namespace markdown;

namespace {

void compare_side(std::string &text, std::string_view name,
                  const CaptureSnapshot &capture, std::uint64_t end,
                  const CompareCoverage &coverage,
                  const std::optional<std::uint32_t> &process,
                  const std::optional<std::uint32_t> &thread,
                  const std::optional<std::uint32_t> &tid, bool cpu) {
    text += name;
    text += " revision: ";
    text += capture.revision();
    text += capture.metadata().source == CaptureSource::perf
                ? " | Source: Linux perf" : " | Source: Windows ETW";
    text += " | Capture extent (ns): ";
    append_number(text, end);
    text += " | CPUs: ";
    append_number(text, capture.metadata().cpu_count);
    text += " | Pointer bytes: ";
    append_number(text, capture.metadata().pointer_size);
    if (capture.metadata().source == CaptureSource::perf) {
        text += " | Perf reported losses: ";
        append_number(text, capture.metadata().source_lost_samples);
    } else {
        text += " | ETL lost events/buffers: ";
        append_number(text, capture.metadata().events_lost);
        text += '/';
        append_number(text, capture.metadata().buffers_lost);
    }
    text += " | Unknown timestamps: ";
    append_number(text, capture.unknown_timestamps());
    text += " | Decoded CPU samples: ";
    append_number(text, capture.profile_samples());
    text += '/';
    append_number(text, capture.profile_candidates());
    if (process) {
        text += " | Process: ";
        append_identity(text, 'P', *process);
    }
    if (thread) {
        text += " | Thread: ";
        append_identity(text, 'T', *thread);
    }
    if (tid) {
        text += " | TID: ";
        append_number(text, *tid);
    }
    if (cpu) {
        text += " | Selected samples: ";
        append_number(text, coverage.samples);
        text += " | Mapped: ";
        append_number(text, coverage.mapped);
        text += " | Ambiguous exclusions: ";
        append_number(text, coverage.ambiguous);
        text += " | Context unresolved: ";
        append_number(text, coverage.unresolved);
        text += " | Property selection undecidable: ";
        append_number(text, coverage.undecidable);
    } else {
        if (capture.scheduler().has_ready_evidence()) {
            text += " | ReadyThread censored: ";
            append_number(text, capture.scheduler().ready_censored());
        }
        if (capture.disk().undecoded() || capture.disk().omitted() ||
            capture.disk().limited()) {
            text += " | Partial DiskIo coverage";
        }
        if (capture.files().undecoded() || capture.files().omitted() ||
            capture.files().correlation_limited()) {
            text += " | Partial FileIo coverage";
        }
    }
    text += '\n';
}

void compare_evidence(std::string &text, const CompareValue &value) {
    if (value.submission) {
        append_identity(text, 'E', value.submission);
        text += ", ";
    }
    append_identity(text, 'E', value.first ? value.first : value.last);
    if (value.first != 0 && value.last != 0 && value.last != value.first) {
        text += ", ";
        append_identity(text, 'E', value.last);
    }
    if (value.stack != 0) {
        text += ", ";
        append_identity(text, 'S', value.stack);
    }
    if (!value.build.empty()) {
        text += " (";
        append_escaped(text, value.build);
        text += ')';
    }
}

void compare_value(std::string &text, const CompareValue &value,
                   bool show_coverage) {
    if (value.number) {
        append_number(text, *value.number);
    } else {
        text += "N/A";
    }
    if (value.measured != value.observations ||
        (value.number && show_coverage)) {
        text += " (";
        append_number(text, value.measured);
        text += '/';
        append_number(text, value.observations);
        text += " observed)";
    }
    if (value.unresolved != 0 || value.undecidable != 0) {
        text += " (";
        append_number(text, value.unresolved);
        text += " unresolved, ";
        append_number(text, value.undecidable);
        text += " undecidable)";
    }
    if (value.status_undecidable != 0) {
        text += " (";
        append_number(text, value.status_undecidable);
        text += " status undecidable)";
    }
    if (const auto *counter = value.counter ? &value.counter->coverage : nullptr;
        counter && (counter->no_delta || counter->clipped || counter->incomplete_running)) {
        text += " (";
        append_number(text, counter->no_delta);
        text += " without delta, ";
        append_number(text, counter->clipped);
        text += " clipped, ";
        append_number(text, counter->incomplete_running);
        text += " incomplete running)";
    }
    if (value.scheduler_retained_through) {
        text += " (scheduler retained through ";
        append_number(text, *value.scheduler_retained_through);
        text += " ns)";
    }
}

void compare_row(std::string &text, const CompareRow &row,
                 const CompareSpec &spec, const ComparePlan &plan) {
    text = "| ";
    append_escaped(text, row.name);
    text += " | ";
    compare_value(text, row.baseline, spec.metric.has_value() || !row.additive);
    text += " | ";
    compare_value(text, row.candidate, spec.metric.has_value() || !row.additive);
    text += " | ";
    const auto numbers = compare_numbers(row, spec, plan);
    if (numbers.delta) {
        if (numbers.delta->negative) {
            text += '-';
        }
        append_number(text, numbers.delta->magnitude);
    } else {
        text += "N/A";
    }
    const auto cell = [&](std::optional<double> value, bool percentage = false) {
        text += " | ";
        if (value) {
            append_statistic(text, *value);
            if (percentage) {
                text += '%';
            }
        } else {
            text += "N/A";
        }
    };
    cell(numbers.delta_percent, true);
    text += " | ";
    text += numbers.delta ? numbers.status : "N/A";
    cell(numbers.ratio);
    const auto normalization = [&](const CompareNormalized &values, bool percentage) {
        cell(values.baseline);
        cell(values.candidate);
        cell(values.delta);
        if (percentage) {
            cell(values.delta_percent, true);
        }
    };
    if (numbers.per_second) {
        normalization(*numbers.per_second, false);
    }
    if (numbers.per_work) {
        normalization(*numbers.per_work, true);
    }
    if (numbers.per_counter_running_second) {
        normalization(*numbers.per_counter_running_second, true);
    }
    if (numbers.period_share) {
        normalization(*numbers.period_share, false);
    }
    if (numbers.gpu_active_share) {
        normalization(*numbers.gpu_active_share, false);
    }
    if (!spec.histogram_bounds.empty()) {
        append_histogram_counts(text, row.baseline.histogram_counts);
        append_histogram_counts(text, row.candidate.histogram_counts);
    }
    text += " | ";
    compare_evidence(text, row.baseline);
    text += " | ";
    compare_evidence(text, row.candidate);
    text += " |\n";
}

} // namespace

Result<MarkdownPage> compare_markdown(const CaptureSnapshot &baseline,
                                      const CaptureSnapshot &candidate,
                                      const CompareSpec &spec,
                                      std::string_view artifact,
                                      std::stop_token stop,
                                      std::string_view cursor_scope) {
    const auto plan = prepare_compare(baseline, candidate, spec, stop);
    if (!plan) {
        return std::unexpected(plan.error());
    }
    return render_compare_markdown(baseline, candidate, spec, *plan, artifact, stop, cursor_scope);
}

Result<MarkdownPage> render_compare_markdown(const CaptureSnapshot &baseline,
                                             const CaptureSnapshot &candidate,
                                             const CompareSpec &spec,
                                             const ComparePlan &plan,
                                             std::string_view artifact,
                                             std::stop_token stop,
                                             std::string_view cursor_scope) {
    MarkdownPage page;
    auto &text = page.text;
    text = "# compare ";
    text += view_name(spec.view);
    text += '\n';
    if (!artifact.empty()) {
        text += "Artifact: ";
        text += artifact;
        text += '\n';
    }
    const bool cpu = spec.view == View::cpu_hotspots;
    const bool rss = spec.baseline_mm_id.has_value();
    const bool memory_gauge = rss || spec.baseline_pid.has_value();
    const bool stat = !plan.stat_unit.empty();
    const bool gpu_active = spec.metric == TimelineMetric::dxgkrnl_render_active_ns;
    compare_side(text, "Baseline", baseline, plan.baseline_end, plan.baseline,
                 spec.baseline_process, spec.baseline_thread, spec.baseline_tid, cpu);
    compare_side(text, "Candidate", candidate, plan.candidate_end,
                 plan.candidate, spec.candidate_process, spec.candidate_thread, spec.candidate_tid,
                 cpu);
    const auto file_scope = [&](std::string_view side, const std::optional<std::string> &path,
                                std::optional<std::uint32_t> fd) {
        if (path) {
            text += side;
            text += " exact file path: ";
            append_escaped(text, *path);
            text += '\n';
        } else if (fd) {
            text += side;
            text += " file descriptor: ";
            append_number(text, *fd);
            text += '\n';
        }
    };
    file_scope("Baseline", spec.baseline_path_exact, spec.baseline_fd);
    file_scope("Candidate", spec.candidate_path_exact, spec.candidate_fd);
    if (spec.baseline_disk_device && spec.candidate_disk_device) {
        text += "Baseline disk device: ";
        append_number(text, *spec.baseline_disk_device);
        text += " | Candidate disk device: ";
        append_number(text, *spec.candidate_disk_device);
        text += '\n';
    }
    if (spec.metric && timeline_is_usb(*spec.metric)) {
        text += spec.metric == TimelineMetric::usb_completion_interval_ns
            ? "USB scope: intervals use consecutive selected completions on the same pipe; the later completion selects the window.\n"
            : spec.metric == TimelineMetric::usb_completion_overlap_ns
            ? "USB scope: intervals between consecutive selected completions on a pipe are clipped to each comparison window.\n"
            : "USB scope: retention and matching are capture-wide; percentiles use paired completions in each window.\n";
        const auto coverage = [&](std::string_view name, const UsbIndex &usb,
                                  std::optional<std::uint64_t> device, std::optional<std::uint64_t> pipe) {
            text += name;
            text += " USB undecoded/omitted/unmatched dispatches: ";
            append_number(text, usb.undecoded());
            text += '/';
            append_number(text, usb.omitted());
            text += '/';
            append_number(text, usb.unmatched_starts());
            if (device) {
                text += " | Device: ";
                append_number(text, *device);
            }
            if (pipe) {
                text += " | Pipe: ";
                append_number(text, *pipe);
            }
            text += '\n';
        };
        coverage("Baseline", baseline.usb(), spec.baseline_usb_device, spec.baseline_usb_pipe);
        coverage("Candidate", candidate.usb(), spec.candidate_usb_device, spec.candidate_usb_pipe);
    }
    if (spec.baseline_swap_chain && spec.candidate_swap_chain) {
        text += "DXGI scope: time between Present calls, assigned to the later call; test calls excluded.\n";
        const auto present_side = [&](std::string_view name, const PresentCoverage &coverage, std::uint64_t chain,
                                      std::optional<std::uint32_t> pid) {
            text += name;
            text += " swap chain: ";
            append_number(text, chain);
            if (pid) {
                text += " | Header PID: ";
                append_number(text, *pid);
            }
            text += " | Capture-wide DXGI starts/tests/unusable/omitted: ";
            append_number(text, coverage.starts);
            text += '/';
            append_number(text, coverage.tests);
            text += '/';
            append_number(text, coverage.unusable);
            text += '/';
            append_number(text, coverage.omitted);
            text += " | Intervals without verified process instance: ";
            append_number(text, coverage.unverified_intervals);
            text += '/';
            append_number(text, coverage.intervals);
            text += '\n';
        };
        present_side("Baseline", baseline.presents().coverage(), *spec.baseline_swap_chain, spec.baseline_header_pid);
        present_side("Candidate", candidate.presents().coverage(), *spec.candidate_swap_chain, spec.candidate_header_pid);
    }
    if (spec.baseline_gpu_context && spec.candidate_gpu_context) {
        text += gpu_active
            ? "Observed DXGK activity merges attributed DMA intervals clipped to each window. "
              "Counts describe merged spans. Percentages divide by the full window duration. "
              "Evidence identifies the first DMA start and last completion.\n"
            : "DXGK render DMA durations are assigned to the completion time. "
              "Evidence is the queue submission, DMA start and completion.\n";
        const auto dma_side = [&](std::string_view name, const GpuRenderCoverage &coverage, std::uint64_t context,
                                   std::uint32_t pid) {
            text += name;
            text += " GPU context: ";
            append_number(text, context);
            text += " | Submission header PID: ";
            append_number(text, pid);
            text += " | Capture-wide completions/paired/unattributed/undecoded/omitted: ";
            append_number(text, coverage.completions);
            text += '/';
            append_number(text, coverage.paired);
            text += '/';
            append_number(text, coverage.unattributed);
            text += '/';
            append_number(text, coverage.undecoded);
            text += '/';
            append_number(text, coverage.omitted);
            text += '\n';
        };
        dma_side("Baseline", baseline.gpu_render().coverage(), *spec.baseline_gpu_context, *spec.baseline_header_pid);
        dma_side("Candidate", candidate.gpu_render().coverage(), *spec.candidate_gpu_context, *spec.candidate_header_pid);
    }
    if (spec.metric == TimelineMetric::futex_wait_ns) {
        text += "Futex waits use entry time and a paired return of zero. Header PIDs (baseline/candidate): ";
        append_number(text, *spec.baseline_header_pid);
        text += " / ";
        append_number(text, *spec.candidate_header_pid);
        text += ".\n";
        const auto futex_side = [&](std::string_view name, const CompareValue &value) {
            text += name;
            if (!value.futex) {
                text += " futex coverage unavailable.\n";
                return;
            }
            const auto &coverage = *value.futex;
            text += " futex attempts/successful pairs/other returns/unpaired/unknown entries/unknown returns: ";
            append_number(text, coverage.attempts);
            text += '/';
            append_number(text, value.measured);
            text += '/';
            append_number(text, coverage.other_returns);
            text += '/';
            append_number(text, coverage.unpaired);
            text += '/';
            append_number(text, coverage.unknown_entries);
            text += '/';
            append_number(text, coverage.unknown_returns);
            text += coverage.pairing_censored ? ". Pairing censored.\n" : ".\n";
        };
        const auto &row = plan.rows.front();
        futex_side("Baseline", row.baseline);
        futex_side("Candidate", row.candidate);
    }
    const auto window = [&](std::string_view name, std::uint64_t from, std::uint64_t to) {
        text += name;
        text += " window (ns): [";
        append_number(text, from);
        text += ", ";
        append_number(text, to);
        text += ") | Duration (ns): ";
        append_number(text, to - from);
    };
    if (spec.window == CompareWindow::common) {
        window("Common", plan.baseline_from, plan.baseline_to);
    } else {
        window("Baseline", plan.baseline_from, plan.baseline_to);
        text += '\n';
        window("Candidate", plan.candidate_from, plan.candidate_to);
    }
    if (!append_filters(text, spec.filter)) {
        text += spec.window == CompareWindow::common ? " common window" : " independent windows";
    }
    if (spec.sort) {
        text += "\nSort: ";
        text += compare_sort_name(*spec.sort);
    }
    text += "\nWorkload: ";
    append_escaped(text, spec.workload.empty() ? "unspecified" : spec.workload);
    if (spec.baseline_work && spec.candidate_work) {
        text += " | Work units (baseline/candidate): ";
        append_number(text, *spec.baseline_work);
        text += " / ";
        append_number(text, *spec.candidate_work);
    }
    text += ".\nProfile, sampling period and hardware model: use capture setup "
            "records. "
            "This report describes one pair of selections.\n";
    if (plan.baseline_end != plan.candidate_end && spec.window == CompareWindow::common) {
        text += "The captures have different extents. Counts use the common "
                "window.\n";
    }
    if (spec.window == CompareWindow::independent) {
        text += "Raw deltas use each effective window.";
        if (!memory_gauge && !stat && !gpu_active) {
            text += " Rate columns divide additive values by the duration of their own window.";
        }
        text += '\n';
    }
    if (spec.percentile) {
        text += "Percentiles use nearest rank over measured observations in each entire window.\n";
    }
    if (!spec.histogram_bounds.empty()) {
        append_histogram_bounds(text, spec.histogram_bounds);
        if (!spec.percentile) {
            text += "Each bin counts operations with measured transferred bytes.\n";
        }
    }
    if (spec.baseline_mm_id && spec.candidate_mm_id) {
        const auto scope = [&](std::string_view side, std::uint32_t mm_id,
                               const std::optional<std::uint32_t> &event) {
            text += side;
            text += " RSS mm_id: ";
            append_number(text, mm_id);
            text += " | Perf event: ";
            if (event) {
                append_number(text, *event);
            } else {
                text += "N/A";
            }
            text += '\n';
        };
        scope("Baseline", *spec.baseline_mm_id, plan.baseline_metric_event);
        scope("Candidate", *spec.candidate_mm_id, plan.candidate_metric_event);
        text += "Each recorded update has equal weight. Percentiles describe observed RSS in bytes.\n";
    }
    if (spec.baseline_pid && spec.candidate_pid) {
        text += "Measured PIDs (baseline/candidate): ";
        append_number(text, *spec.baseline_pid);
        text += " / ";
        append_number(text, *spec.candidate_pid);
        text += ". Each retained snapshot has equal weight. Values use source pages.\n";
    }
    if (baseline.metadata().source != candidate.metadata().source) {
        text += "Logical file bytes use measured transfers attributed to request time. "
                "ETW file requests and perf syscalls can cover different operations. "
                "Physical device bytes are outside this comparison.\n";
    }
    if (baseline.metadata().cpu_count != candidate.metadata().cpu_count ||
        baseline.metadata().pointer_size != candidate.metadata().pointer_size) {
        text +=
            "CPU count or pointer width differs between the capture headers.\n";
    }
    if (cpu) {
        text += spec.match_symbols
                    ? "Alignment: module basename and verified symbol name. "
                      "Ambiguous builds or symbol addresses are excluded.\n"
                    : !plan.perf_event.empty()
                          ? "Alignment: recorded ELF Build ID and mapped file offset.\n"
                          : "Alignment: module basename, PE size, timestamp, checksum and RVA.\n";
        text += "Status describes observed samples in each selection. Evidence "
                "IDs are local to their side.\n";
    }
    if (stat && plan.baseline_metric_event && plan.candidate_metric_event) {
        text += "Perf event IDs (baseline/candidate): ";
        append_number(text, *plan.baseline_metric_event);
        text += " / ";
        append_number(text, *plan.candidate_metric_event);
        text += " | Counter series (baseline/candidate): ";
        append_number(text, plan.baseline_counter_series);
        text += " / ";
        append_number(text, plan.candidate_counter_series);
        if (spec.filter.cpu) {
            text += " | CPU: ";
            append_number(text, *spec.filter.cpu);
        }
        const auto &baseline_measurement = *plan.rows.front().baseline.counter;
        const auto &candidate_measurement = *plan.rows.front().candidate.counter;
        text += "\nCounter running time (ns, baseline/candidate): ";
        append_number(text, baseline_measurement.running_series_ns);
        text += " / ";
        append_number(text, candidate_measurement.running_series_ns);
        text += " | Covered elapsed time across series (ns): ";
        append_number(text, baseline_measurement.elapsed_series_ns);
        text += " / ";
        append_number(text, candidate_measurement.elapsed_series_ns);
        text += "\nTotals use fully running raw deltas with both readings inside each window. "
                "Rates divide by the sum of recorded counter running time across measured series.\n";
    } else if (!plan.perf_event.empty()) {
        text += "Perf event: ";
        append_escaped(text, plan.perf_event);
        if (plan.period_unit.empty()) {
            text += '\n';
        } else {
            text += " | Weight: recorded period (";
            text += plan.period_unit;
            text += ") | Total period (baseline/candidate): ";
            append_number(text, plan.baseline.total_period);
            text += " / ";
            append_number(text, plan.candidate.total_period);
            text += "\nShares divide by the total period of all selected samples, including unmapped samples. "
                    "Share deltas are percentage points. Rows rank by absolute period difference.\n";
        }
        const auto sampling_target = [&](const PerfRecording *recording) {
            if (recording) {
                text += recording->frequency ? "frequency " : "period ";
                append_number(text, recording->target);
                if (recording->frequency) {
                    text += " Hz";
                }
            } else {
                text += "unknown";
            }
        };
        text += "Perf sampling target (baseline/candidate): ";
        sampling_target(plan.baseline_recording);
        text += " / ";
        sampling_target(plan.candidate_recording);
        text += ".\n";
        if (!plan.baseline_recording || !plan.candidate_recording) {
            text += "Perf event scope and extended configuration are unverified. "
                    "Reindex the original perf.data to recover them.\n";
        } else if (plan.baseline_recording->target != plan.candidate_recording->target ||
                   plan.baseline_recording->frequency != plan.candidate_recording->frequency) {
            text += "Perf sampling targets differ. Consider recorded period weighting and sampling precision.\n";
        }
    } else if (!cpu && !memory_gauge) {
        text += "Counts and durations come from the source views. Per-work "
                "values apply to additive metrics.\n";
    }
    if (spec.metric == TimelineMetric::blocked_ns) {
        const auto append_scheduler = [&](std::string_view label, const SchedulerIndex &scheduler) {
            text += label;
            text += " wakeups retained: ";
            append_number(text, scheduler.ready_retained());
            text += '/';
            append_number(text, scheduler.ready_records());
            text += " | Switches retained: ";
            append_number(text, scheduler.retained());
            text += '/';
            append_number(text, scheduler.records());
            text += ".\n";
        };
        append_scheduler("Baseline", baseline.scheduler());
        append_scheduler("Candidate", candidate.scheduler());
    }
    text += "\n| ";
    text += cpu ? "Sampled location" : "Metric";
    text += " | Baseline | Candidate | Delta | Delta (%) | Status | Ratio | ";
    if (spec.window == CompareWindow::independent && !memory_gauge && !stat && !gpu_active) {
        text += "Baseline/s | Candidate/s | Delta/s | ";
    }
    if (spec.baseline_work && spec.candidate_work) {
        text += "Baseline/work | Candidate/work | Delta/work | Delta/work (%) | ";
    }
    if (stat) {
        text += "Baseline/running-s | Candidate/running-s | Delta/running-s | Delta/running-s (%) | ";
    }
    if (!plan.period_unit.empty()) {
        text += "Baseline share (%) | Candidate share (%) | Share delta (pp) | ";
    }
    if (gpu_active) {
        text += "Baseline active (%) | Candidate active (%) | Active delta (pp) | ";
    }
    if (!spec.histogram_bounds.empty()) {
        text += "Baseline histogram | Candidate histogram | ";
    }
    text += "Baseline evidence | Candidate evidence |\n"
            "|---|---:|---:|---:|---:|---|---:|";
    if (spec.window == CompareWindow::independent && !memory_gauge && !stat && !gpu_active) {
        text += "---:|---:|---:|";
    }
    if (spec.baseline_work && spec.candidate_work) {
        text += "---:|---:|---:|---:|";
    }
    if (stat) {
        text += "---:|---:|---:|---:|";
    }
    if (!plan.period_unit.empty()) {
        text += "---:|---:|---:|";
    }
    if (gpu_active) {
        text += "---:|---:|---:|";
    }
    if (!spec.histogram_bounds.empty()) {
        text += "---:|---:|";
    }
    text += "---|---|\n";

    const auto cursor_prefix = std::string(cursor_scope) + plan.cursor_prefix;
    PageBudget budget(spec.max_bytes, spec.max_tokens, text);
    std::string tail;
    std::string next;
    std::string cursor;
    std::string row;
    format_footer(tail, page.next_cursor, plan.rows.size(), plan.offset, 0,
                  cursor_prefix);
    for (std::size_t index = plan.offset;
         index < plan.rows.size() && page.returned < spec.limit; ++index) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: comparison cancelled");
        }
        compare_row(row, plan.rows[index], spec, plan);
        format_footer(next, cursor, plan.rows.size(), plan.offset,
                      page.returned + 1, cursor_prefix);
        if (!budget.try_add(row, next)) {
            break;
        }
        text += row;
        tail.swap(next);
        page.next_cursor.swap(cursor);
        ++page.returned;
    }
    if (!budget.try_add(tail) ||
        (plan.offset < plan.rows.size() && page.returned == 0)) {
        return std::unexpected("BUDGET_EXCEEDED: increase the Markdown budget "
                               "to fit a comparison page");
    }
    text += tail;
    return page;
}

} // namespace etl2md
