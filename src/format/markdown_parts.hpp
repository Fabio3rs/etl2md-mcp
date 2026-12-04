#pragma once

#include "etl2md/query.hpp"

#include <charconv>

namespace etl2md::markdown {

template <typename Number> void append_number(std::string &text, Number value) {
    char buffer[32];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value);
    text.append(buffer, result.ptr);
}

inline void append_cell(std::string &row, std::uint64_t value) {
    row += " | ";
    append_number(row, value);
}

void append_statistic(std::string &text, double value);
void append_escaped(std::string &text, std::string_view value);
void append_identity(std::string &text, char prefix, std::uint64_t id);
void append_address(std::string &text, std::uint64_t value);

template <typename Row>
void append_schedule_context(std::string &row, const Row &interval) {
    append_cell(row, interval.cpu);
    if (interval.tid == unknown_os_id) {
        row += " | N/A";
    } else {
        append_cell(row, interval.tid);
    }
    if (interval.pid == unknown_os_id) {
        row += " | N/A";
    } else {
        append_cell(row, interval.pid);
    }
    row += " | ";
    append_identity(row, 'T', interval.context.thread);
    row += " | ";
    append_identity(row, 'P', interval.context.process);
}

void append_projection_header(std::string &text, const QuerySpec &spec);
void append_histogram_bounds(std::string &text, std::span<const std::uint64_t> bounds);
void append_histogram_counts(std::string &text, std::span<const std::uint64_t> counts);
bool append_filters(std::string &text, const EventFilter &filter);

void format_footer(std::string &text, std::string &cursor, std::size_t matched,
                   std::size_t offset, std::size_t count,
                   std::string_view cursor_prefix);

} // namespace etl2md::markdown
