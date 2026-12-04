#pragma once

#include <algorithm>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string_view>

namespace etl2md::perf_wire {

inline void require(bool valid, const char *message) {
    if (!valid) {
        throw std::runtime_error(message);
    }
}

class Bytes {
  public:
    Bytes(std::span<const char> input, bool big) : input_(input), big_(big) {}

    template <typename T> T get() {
        const auto field = take(sizeof(T));
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < field.size(); ++i) {
            const auto at = big_ ? i : field.size() - 1 - i;
            value = (value << 8) | static_cast<unsigned char>(field[at]);
        }
        return static_cast<T>(value);
    }

    std::span<const char> take(std::size_t size) {
        require(size <= input_.size(), "PERF_INVALID: truncated field");
        const auto prefix = input_.first(size);
        input_ = input_.subspan(size);
        return prefix;
    }

    void skip(std::size_t size) { (void)take(size); }
    std::string_view c_string() {
        const auto end = std::ranges::find(input_, '\0');
        require(end != input_.end(),
                "PERF_INVALID: unterminated metadata string");
        const auto length = static_cast<std::size_t>(end - input_.begin());
        const auto field = take(length + 1);
        return {field.data(), length};
    }

    std::size_t remaining() const { return input_.size(); }

  private:
    std::span<const char> input_;
    bool big_;
};

} // namespace etl2md::perf_wire
