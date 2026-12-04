#include "decoder.hpp"

namespace etl2md::perf {

void Decoder::finish_properties(Event &event, std::size_t property_start,
                       bool partial) {
    event.first_property = static_cast<std::uint32_t>(property_start);
    event.property_count = static_cast<std::uint16_t>(
        input_.properties.values.size() - property_start);
    if (event.payload_state != PayloadState::budget_exceeded) {
        event.payload_state = partial ? PayloadState::partial
                              : event.property_count != 0
                                  ? PayloadState::decoded
                                  : PayloadState::specialized;
    }
    input_.metadata.source_unsupported_records += partial;
}

std::size_t Decoder::property_room(bool futex) const {
    const auto total = budget_ / 8 - property_bytes_;
    const auto reserved = futex_reserve_ - std::min(futex_reserve_, futex_property_bytes_);
    return futex ? total : total - std::min(total, reserved);
}

bool Decoder::retain_property(Event &event, std::string_view field,
                     PropertyValue value, bool futex) {
    auto &properties = input_.properties;
    const auto *text = std::get_if<std::string>(&value);
    const auto cost = 2 * sizeof(Property) + (text ? text->size() + 1 : 0);
    if (cost > property_room(futex) ||
        properties.values.size() == UINT32_MAX) {
        event.payload_state = PayloadState::budget_exceeded;
        return false;
    }
    auto name = property_names_.find(field);
    if (name == property_names_.end()) {
        name = property_names_
                   .emplace(field, static_cast<std::uint32_t>(
                                       properties.names.size()))
                   .first;
        properties.names.emplace_back(field);
    }
    properties.values.push_back({name->second, std::move(value)});
    property_bytes_ += cost;
    if (futex) {
        futex_property_bytes_ += cost;
    }
    return true;
}

} // namespace etl2md::perf
