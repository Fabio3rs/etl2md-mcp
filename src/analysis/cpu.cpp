#include "etl2md/cpu.hpp"

namespace etl2md {

std::optional<ProfileSample>
decode_profile_sample(std::span<const std::byte> payload,
                      unsigned pointer_bytes, unsigned version) {
    // Kernel PerfInfo SampleProfile v2: pointer, 32-bit ThreadId, 32-bit Count.
    // Count is reserved by the provider and does not weight the sample.
    if (version != 2 || (pointer_bytes != 4 && pointer_bytes != 8) ||
        payload.size() != pointer_bytes + 8) {
        return std::nullopt;
    }
    const auto read = [](std::span<const std::byte> bytes) {
        std::uint64_t value = 0;
        for (std::size_t index = 0; index < bytes.size(); ++index) {
            value |= std::to_integer<std::uint64_t>(bytes[index])
                     << (8 * index);
        }
        return value;
    };
    return ProfileSample{.instruction_pointer =
                             read(payload.first(pointer_bytes)),
                         .thread_id = static_cast<std::uint32_t>(
                             read(payload.subspan(pointer_bytes, 4)))};
}

} // namespace etl2md
