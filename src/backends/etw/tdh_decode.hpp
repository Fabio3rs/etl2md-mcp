#pragma once

#include "etl2md/capture.hpp"

#include <memory>

struct _EVENT_RECORD;
struct _GUID;

namespace etl2md {

[[nodiscard]] ProviderId normalize_guid(const _GUID &guid);
[[nodiscard]] std::string process_image_name(_EVENT_RECORD &record);
[[nodiscard]] std::string
utf16_payload_text(std::span<const std::byte> payload);

class TdhDecoder {
  public:
    explicit TdhDecoder(std::size_t budget, SchemaCache cache);
    ~TdhDecoder();

    void decode(_EVENT_RECORD &record, Event &event);
    [[nodiscard]] PropertyStore take_properties();

  private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace etl2md
