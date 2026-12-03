#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace etl2md {

struct ProfileSample {
    std::uint64_t instruction_pointer{};
    std::uint32_t thread_id{};
};

[[nodiscard]] std::optional<ProfileSample>
decode_profile_sample(std::span<const std::byte> payload,
                      unsigned pointer_bytes, unsigned version);

} // namespace etl2md
