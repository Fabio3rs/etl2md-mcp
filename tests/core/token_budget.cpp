#include "test_support.hpp"
#include "../../src/format/page_budget.hpp"

namespace etl2md::test {

void test_token_budget() {
    using namespace etl2md;
    static_assert(estimate_token_units("") == 0);
    static_assert(estimate_token_units("a") > 0);
    static_assert(estimate_token_units("12345678901234567890") >
                  estimate_token_units("plain ordinary words"));
    static_assert(estimate_token_units("\xE6\xBC\xA2\xF0\x9F\x93\x88") >
                  estimate_token_units("letters"));
    static_assert(estimate_token_units("QqWrTyAZxPUomLqytKvGDWRtPdroJKda") >
                  estimate_token_units("words separated by some spaces"));

    PageBudget bytes(10, 100, "start");
    check(!bytes.try_add("row", "footer"), "footer exceeded byte budget");
    check(bytes.try_add("row", "..") && bytes.try_add(".."),
          "exact byte budget was rejected");
    PageBudget tokens(100, 4, "hi\n");
    check(!tokens.try_add("123\n", "123456789"),
          "footer exceeded token budget");
    check(tokens.try_add("123\n", "a") && tokens.try_add("a"),
          "token budget lost progress after a rejected row");
}

} // namespace etl2md::test
