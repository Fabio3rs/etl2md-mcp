#pragma once

#include "token_estimate.hpp"

#include <optional>

namespace etl2md {

class PageBudget {
  public:
    PageBudget(std::size_t max_bytes, std::optional<std::size_t> max_tokens,
               std::string_view header)
        : max_bytes_(max_bytes), max_tokens_(max_tokens), bytes_(header.size()),
          units_(max_tokens && bytes_ <= max_bytes
                     ? estimate_token_units(header)
                     : 0) {}

    // Commit only the row's cost. The footer is replaced when a row is added.
    bool try_add(std::string_view row, std::string_view footer = {}) noexcept {
        if (bytes_ > max_bytes_ || row.size() > max_bytes_ - bytes_ ||
            footer.size() > max_bytes_ - bytes_ - row.size()) {
            return false;
        }
        if (max_tokens_) {
            const auto next = units_ + estimate_token_units(row);
            const auto total = next + estimate_token_units(footer);
            if ((total + token_units - 1) / token_units > *max_tokens_) {
                return false;
            }
            units_ = next;
        }
        bytes_ += row.size();
        return true;
    }

  private:
    std::size_t max_bytes_;
    std::optional<std::size_t> max_tokens_;
    std::size_t bytes_;
    std::size_t units_;
};

} // namespace etl2md
