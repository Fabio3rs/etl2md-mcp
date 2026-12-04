#pragma once

#include "../markdown_parts.hpp"

namespace etl2md::markdown {

void append_file_io_table(std::string &text, bool perf);
void append_io_group_table(std::string &text, const QuerySpec &spec);

void append_disk_header(std::string &text, const CaptureSnapshot &capture,
                        const QuerySpec &spec, const QueryResult &result);
void append_disk_row(std::string &row, const DiskOperation &disk,
                     const CaptureSnapshot &capture);

void append_file_header(std::string &text, const CaptureSnapshot &capture,
                        const QuerySpec &spec, const QueryResult &result);
void append_file_row(std::string &row, const FileOperation &file,
                     const CaptureSnapshot &capture);

void append_usb_header(std::string &text, const CaptureSnapshot &capture,
                        const QuerySpec &spec, const QueryResult &result);
void append_usb_row(std::string &row, const UsbOperation &usb,
                     const CaptureSnapshot &capture, const QuerySpec &spec);

} // namespace etl2md::markdown
