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
                  const std::optional<std::uint32_t> &thread, bool cpu) {
    text += name;
    text += " revision: ";
    text += capture.revision();
    text += " | Capture extent (ns): ";
    append_number(text, end);
    text += " | CPUs: ";
    append_number(text, capture.metadata().cpu_count);
    text += " | Pointer bytes: ";
    append_number(text, capture.metadata().pointer_size);
    text += " | ETL lost events/buffers: ";
    append_number(text, capture.metadata().events_lost);
    text += '/';
    append_number(text, capture.metadata().buffers_lost);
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
    append_identity(text, 'E', value.first);
    if (value.last != 0 && value.last != value.first) {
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
}

void compare_row(std::string &text, const CompareRow &row,
                 const CompareSpec &spec) {
    text = "| ";
    append_escaped(text, row.name);
    text += " | ";
    compare_value(text, row.baseline, !row.additive);
    text += " | ";
    compare_value(text, row.candidate, !row.additive);
    text += " | ";
    const auto left = row.baseline.number;
    const auto right = row.candidate.number;
    if (!left || !right) {
        text += "N/A | N/A | N/A";
    } else {
        if (*right < *left) {
            text += '-';
            append_number(text, *left - *right);
        } else {
            append_number(text, *right - *left);
        }
        text += " | ";
        if (*left != 0) {
            const auto magnitude =
                std::max(*left, *right) - std::min(*left, *right);
            append_statistic(text, (*right < *left ? -100.0 : 100.0) *
                                       static_cast<double>(magnitude) /
                                       static_cast<double>(*left));
            text += '%';
        } else {
            text += "N/A";
        }
        text += " | ";
        text += *right == *left ? "equal"
                : *left == 0    ? "new"
                : *right == 0   ? "removed"
                                : "changed";
    }
    if (spec.baseline_work && spec.candidate_work) {
        const auto normalized = [&](const auto &value, std::uint64_t work) {
            text += " | ";
            if (value && row.additive) {
                append_statistic(text, static_cast<double>(*value) /
                                           static_cast<double>(work));
            } else {
                text += "N/A";
            }
        };
        normalized(left, *spec.baseline_work);
        normalized(right, *spec.candidate_work);
        text += " | ";
        if (left && right && *left != 0 && row.additive) {
            const auto first = static_cast<double>(*left) /
                               static_cast<double>(*spec.baseline_work);
            const auto last = static_cast<double>(*right) /
                              static_cast<double>(*spec.candidate_work);
            append_statistic(text, 100.0 * (last - first) / first);
            text += '%';
        } else {
            text += "N/A";
        }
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
    compare_side(text, "Baseline", baseline, plan->baseline_end, plan->baseline,
                 spec.baseline_process, spec.baseline_thread, cpu);
    compare_side(text, "Candidate", candidate, plan->candidate_end,
                 plan->candidate, spec.candidate_process, spec.candidate_thread,
                 cpu);
    text += "Common window (ns): [";
    append_number(text, plan->from);
    text += ", ";
    append_number(text, plan->to);
    text += ") | Duration (ns): ";
    append_number(text, plan->to - plan->from);
    if (!append_filters(text, spec.filter)) {
        text += " common window";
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
    if (plan->baseline_end != plan->candidate_end) {
        text += "The captures have different extents. Counts use the common "
                "window.\n";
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
                    : "Alignment: module basename, PE size, timestamp, "
                      "checksum and RVA.\n";
        text += "Status describes observed samples in each selection. Evidence "
                "IDs are local to their side.\n";
    } else {
        text += "Counts and durations come from the source views. Per-work "
                "values apply to additive metrics.\n";
    }
    text += "\n| ";
    text += cpu ? "Sampled location" : "Metric";
    text += " | Baseline | Candidate | Delta | Delta (%) | Status | ";
    if (spec.baseline_work && spec.candidate_work) {
        text += "Baseline/work | Candidate/work | Delta/work (%) | ";
    }
    text += "Baseline evidence | Candidate evidence |\n"
            "|---|---:|---:|---:|---:|---|";
    if (spec.baseline_work && spec.candidate_work) {
        text += "---:|---:|---:|";
    }
    text += "---|---|\n";

    const auto cursor_prefix = std::string(cursor_scope) + plan->cursor_prefix;
    PageBudget budget(spec.max_bytes, spec.max_tokens, text);
    std::string tail;
    std::string next;
    std::string cursor;
    std::string row;
    format_footer(tail, page.next_cursor, plan->rows.size(), plan->offset, 0,
                  cursor_prefix);
    for (std::size_t index = plan->offset;
         index < plan->rows.size() && page.returned < spec.limit; ++index) {
        if (stop.stop_requested()) {
            return std::unexpected("CANCELLED: comparison cancelled");
        }
        compare_row(row, plan->rows[index], spec);
        format_footer(next, cursor, plan->rows.size(), plan->offset,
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
        (plan->offset < plan->rows.size() && page.returned == 0)) {
        return std::unexpected("BUDGET_EXCEEDED: increase the Markdown budget "
                               "to fit a comparison page");
    }
    text += tail;
    return page;
}

} // namespace etl2md
