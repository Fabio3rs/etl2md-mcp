#include "cursor.hpp"

#include "../core/digest.hpp"
#include "capabilities.hpp"
#include "io_metrics.hpp"
#include "projection.hpp"
#include "timeline.hpp"

#include <charconv>

namespace etl2md {

namespace {

template <typename T>
void hash_filter(Digest &digest, const std::optional<T> &value) {
    digest.add(value.has_value());
    if (value) {
        digest.add(*value);
    }
}

} // namespace

std::string query_cursor_prefix(const CaptureSnapshot &capture,
                          const QuerySpec &spec) {
    const auto &filter = spec.filter;
    Digest digest;
    digest.add(capture.revision());
    digest.add(view_name(spec.view));
    if (spec.view == View::scheduler_blocked || spec.metric == TimelineMetric::blocked_ns) {
        digest.add("complete-blocked-pairs-v1");
    }
    digest.add(filter.provider ? provider_text(*filter.provider) : "");
    hash_filter(digest, filter.from_ns);
    hash_filter(digest, filter.to_ns);
    hash_filter(digest, filter.header_pid);
    hash_filter(digest, filter.header_tid);
    hash_filter(digest, filter.cpu);
    hash_filter(digest, filter.event_id);
    if (filter.perf_event) {
        digest.add("perf-event");
        digest.add(*filter.perf_event);
    }
    if (filter.fd) {
        digest.add("fd");
        digest.add(*filter.fd);
    }
    hash_filter(digest, filter.level);
    hash_filter(digest, filter.opcode);
    hash_filter(digest, filter.sequence);
    hash_filter(digest, filter.sample_tid);
    hash_filter(digest, filter.process);
    hash_filter(digest, filter.thread);
    hash_filter(digest, filter.pid);
    hash_filter(digest, filter.tid);
    hash_filter(digest, filter.stack);
    hash_filter(digest, filter.module);
    digest.add(filter.symbol.value_or(""));
    if (filter.function_rva) {
        digest.add("function-rva");
        digest.add(*filter.function_rva);
    }
    digest.add(spec.max_depth);
    if (spec.view == View::timeline) {
        hash_filter(digest, spec.bucket_ns);
        if (spec.bucket_alignment == TimelineAlignment::selection) {
            digest.add("selection-aligned-buckets");
        }
        digest.add(
            timeline_metric_name(spec.metric.value_or(TimelineMetric::events)));
        if (spec.threshold) {
            digest.add("timeline-threshold");
            digest.add(*spec.threshold);
        }
        if (!spec.histogram_bounds.empty()) {
            digest.add("timeline-histogram");
            digest.add(spec.histogram_bounds.size());
            for (const auto bound : spec.histogram_bounds) {
                digest.add(bound);
            }
        }
    }
    if (spec.view == View::findings) {
        hash_filter(digest, spec.bucket_ns);
        hash_filter(digest, spec.threshold);
        hash_filter(digest, spec.min_samples);
        digest.add(spec.rule ? finding_rule_name(*spec.rule) : "");
    }
    digest.add(filter.text.has_value());
    if (filter.text) {
        digest.add(*filter.text);
    }
    digest.add(filter.search_fields.size());
    for (const auto &field : filter.search_fields) {
        digest.add(field);
    }
    digest.add(filter.where.size());
    for (const auto &predicate : filter.where) {
        digest.add(predicate.field);
        digest.add(property_operator_name(predicate.op));
        if (predicate.value) {
            digest.add_property(*predicate.value);
        }
    }
    digest.add(spec.all_properties);
    digest.add(spec.fields.size());
    for (const auto &name : spec.fields) {
        digest.add(name);
    }
    if (!spec.metrics.empty()) {
        digest.add("projected-metrics");
        digest.add(spec.metrics.size());
        for (const auto measure : spec.metrics) {
            digest.add(query_measure_name(measure));
        }
    }
    if (spec.sort != QuerySort::native || !spec.group_by.empty() || !spec.sort_keys.empty() ||
        filter.usb_device || filter.usb_pipe || filter.usb_transfer ||
        filter.usb_failed || filter.file_operation || filter.path) {
        digest.add("io-options");
        digest.add(query_sort_name(spec.sort));
        digest.add(spec.group_by.size());
        for (const auto &field : spec.group_by) {
            digest.add(group_field_name(field));
            if (field.dimension == GroupDimension::path) {
                digest.add("file-path-text");
            }
        }
        if (!spec.group_by.empty()) {
            hash_filter(digest, spec.bucket_ns);
        }
        if (spec.distinct_by) {
            digest.add("distinct-by");
            digest.add(group_field_name(*spec.distinct_by));
        }
        if (spec.duration_stats) {
            digest.add("duration-stats");
        }
        if (!spec.sort_keys.empty()) {
            digest.add("sort-keys");
            digest.add(spec.sort_keys.size());
            for (const auto key : spec.sort_keys) {
                digest.add(group_sort_field_name(key.field));
                digest.add(key.order == SortOrder::asc);
            }
        }
        if (spec.coverage.enabled()) {
            digest.add("group-coverage");
            digest.add(coverage_measure_name(spec.coverage.measure()));
            hash_filter(digest, spec.coverage.min_percent_bps);
            hash_filter(digest, spec.coverage.target_bps);
        }
        hash_filter(digest, filter.usb_device);
        hash_filter(digest, filter.usb_pipe);
        digest.add(filter.usb_transfer ? usb_transfer_name(*filter.usb_transfer)
                                       : std::string_view{});
        hash_filter(digest, filter.usb_failed);
        digest.add(filter.file_operation ? file_operation_name(*filter.file_operation)
                                         : std::string_view{});
        digest.add(filter.path.value_or(""));
    }
    if (filter.usb_provider) {
        digest.add("usb-provider");
        digest.add(usb_provider_name(*filter.usb_provider));
    }
    if (spec.view == View::timeline) {
        if (const auto retained = scheduler_retained_through(capture, spec)) {
            digest.add("scheduler-retention");
            digest.add(*retained);
        }
    }
    if (filter.path_exact) {
        digest.add("file-path-exact");
        digest.add(*filter.path_exact);
    }
    if (filter.disk_device || filter.disk_operation) {
        digest.add("disk-filters");
        hash_filter(digest, filter.disk_device);
        digest.add(filter.disk_operation ? disk_operation_name(*filter.disk_operation) : std::string_view{});
    }
    if (filter.disk_status) {
        digest.add("disk-status");
        digest.add(io_status_name(*filter.disk_status));
    }
    if (filter.file_status) {
        digest.add("file-status");
        digest.add(io_status_name(*filter.file_status));
    }
    return "q1-" + digest.hex() + "-";
}

Result<std::size_t> query_page_offset(std::string_view cursor,
                                std::string_view prefix) {
    if (cursor.empty()) {
        return 0;
    }
    if (!cursor.starts_with(prefix)) {
        return std::unexpected("INVALID_CURSOR: query or capture changed");
    }
    cursor.remove_prefix(prefix.size());
    std::size_t offset = 0;
    const auto *first = cursor.data();
    const auto *end = first + cursor.size();
    const auto parsed = std::from_chars(first, end, offset);
    if (parsed.ec != std::errc{} || parsed.ptr != end || offset == 0) {
        return std::unexpected("INVALID_CURSOR: invalid position");
    }
    return offset;
}

} // namespace etl2md
