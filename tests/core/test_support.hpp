#pragma once

#include <stdexcept>

namespace etl2md::test {

inline void check(bool condition, const char *message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void test_token_budget();
void test_event_groups();
void test_query();
void test_capture_order();
void test_profile();
void test_lifetimes();
void test_stacks();
void test_cached_stacks();
void test_modules();
void test_scheduler();
void test_ready_queue();
void test_disk_io();
void test_file_io();
void test_group_sort_keys();
void test_compare();
void test_gpu_render_timeline();
void test_present_timeline();
void test_timeline();
void test_windows_memory_timeline();
void test_event_page_cache();
void test_disk_events();

#ifdef _WIN32
void test_process_memory_payload();
void test_usbport();
#endif

} // namespace etl2md::test
