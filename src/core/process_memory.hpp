#pragma once

#include "etl2md/capture.hpp"

namespace etl2md {

inline bool process_memory_snapshot(const Event &event) {
    constexpr ProviderId provider{0xd1, 0xd9, 0x3e, 0xf7, 0xe1, 0xf2, 0x4f, 0x45,
                                  0x99, 0x43, 0x03, 0xd2, 0x45, 0xfe, 0x6c, 0x00};
    return event.event_id == 2 && event.opcode == 0 && event.version <= 2 &&
           event.payload_state == PayloadState::decoded &&
           event.time_ns != unknown_time && event.provider == provider;
}

inline std::string process_memory_property(std::uint32_t pid, std::string_view field) {
    return "WSCommitInfo[pid=" + std::to_string(pid) + "]." + std::string(field);
}

} // namespace etl2md
