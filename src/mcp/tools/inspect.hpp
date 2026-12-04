#pragma once

#include "../protocol.hpp"

#include "etl2md/capture.hpp"

namespace etl2md::mcp {

Json inspected_event(const CaptureSnapshot &capture, const Event &event, std::size_t depth);

} // namespace etl2md::mcp
