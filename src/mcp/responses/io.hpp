#pragma once

#include "../protocol.hpp"

#include "etl2md/query.hpp"

namespace etl2md::mcp {

void append_usb_overlap(Json &followups, const CaptureSnapshot &snapshot,
    const std::string &handle, const QuerySpec &spec, const UsbOperation &usb);

void append_file_descriptor_history(Json &followups, const CaptureSnapshot &snapshot,
    const std::string &handle, const QuerySpec &spec, const FileOperation &file);

void append_file_overlap(Json &followups, const CaptureSnapshot &snapshot,
    const std::string &handle, const QuerySpec &spec, const FileOperation &file);

} // namespace etl2md::mcp
