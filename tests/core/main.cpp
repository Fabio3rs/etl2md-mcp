#include "test_support.hpp"

#include "etl2md/query.hpp"
#include "../../src/core/digest.hpp"

#include <iostream>

int main() {
    using namespace etl2md::test;
    try {
        etl2md::Digest explicit_provider, zero_provider;
        explicit_provider.add("preceding event");
        zero_provider.add("preceding event");
        explicit_provider.add(std::string(etl2md::ProviderId{}.size(), '\0'));
        zero_provider.add_zero_bytes<etl2md::ProviderId{}.size()>();
        check(explicit_provider.value() == zero_provider.value(),
              "zero provider shortcut must retain the capture digest");
        test_token_budget();
        test_event_groups();
        test_query();
        test_capture_order();
        test_profile();
        test_lifetimes();
        test_stacks();
        test_cached_stacks();
        test_modules();
        test_scheduler();
        test_ready_queue();
        test_disk_io();
        test_file_io();
        test_group_sort_keys();
        test_compare();
        test_gpu_render_timeline();
        test_present_timeline();
        test_timeline();
        test_windows_memory_timeline();
        test_event_page_cache();
#ifdef _WIN32
        test_process_memory_payload();
        test_usbport();
#endif
        test_disk_events();
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
