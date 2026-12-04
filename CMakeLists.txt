cmake_minimum_required(VERSION 3.21)
project(etl2md VERSION 0.1.0 LANGUAGES CXX)

set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_EXTENSIONS OFF)
option(ETL2MD_BUILD_BENCHMARKS "Build etl2md benchmarks" OFF)
option(ETL2MD_BUILD_GUI "Build the Qt Quick capture explorer" OFF)
option(ETL2MD_MINGW_STATIC_RUNTIME "Link the MinGW runtime into etl2md and its test executables" OFF)
option(ETL2MD_RELEASE_IPO "Enable interprocedural optimization for etl2md in Release" OFF)
set(ETL2MD_CPU_TEST_TRACE "" CACHE FILEPATH "Optional classic CPU-sample ETL to compare with xperf")
set(ETL2MD_SCHEDULER_TEST_TRACE "" CACHE FILEPATH
    "Optional slowppt ETL for comparing scheduled intervals with xperf")
set(ETL2MD_DISK_TEST_TRACE "" CACHE FILEPATH
    "Optional classic DiskIo ETL with init and completion records to compare with xperf")
set(ETL2MD_FILE_TEST_TRACE "" CACHE FILEPATH
    "Optional Explorer jumplist ETL for comparing file requests with xperf")
set(ETL2MD_HANTEK_ROTATION_TEST_TRACE "" CACHE FILEPATH
    "Optional merged Hantek recording ETL for comparing USB during rotation with xperf")
set(ETL2MD_CORECLR_TEST_SYMBOLS "" CACHE PATH
    "Optional directory with the CoreCLR 6.0.2 PE and PDB for the PerfView CPU test trace")
set(ETL2MD_PERF_SYMBOL_TEST_LLVM_BIN "" CACHE PATH
    "Optional LLVM bin directory for the offline AArch64 ELF integration test")
set(ETL2MD_PERF_TEST_EXECUTABLE "" CACHE FILEPATH
    "Optional Linux perf executable used by live capture integration tests")
set(ETL2MD_PORTABLE_USB_TEST_INDEX "" CACHE FILEPATH
    "Optional Windows USB fixture ETLI for offline replay")
set(ETL2MD_PORTABLE_PERF_TEST_CORPUS "" CACHE PATH
    "Optional perf.data corpus with reference ETLIs from another host")

if(ETL2MD_RELEASE_IPO)
    if(POLICY CMP0138)
        cmake_policy(SET CMP0138 NEW)
    endif()
    include(CheckIPOSupported)
    check_ipo_supported(LANGUAGES CXX RESULT ipo_supported OUTPUT ipo_log)
    if(NOT ipo_supported)
        message(FATAL_ERROR "ETL2MD_RELEASE_IPO is unavailable for this toolchain:\n${ipo_log}")
    endif()
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
endif()

add_library(etl2md_core STATIC
    src/analysis/cpu.cpp
    src/analysis/lifetime.cpp
    src/analysis/module.cpp
    src/analysis/present.cpp
    src/analysis/gpu.cpp
    src/analysis/scheduler.cpp
    src/analysis/disk.cpp
    src/analysis/file_io.cpp
    src/analysis/usb.cpp
    src/analysis/stack.cpp
    src/backends/perf/read.cpp
    src/backends/perf/counters.cpp
    src/backends/perf/decoder.cpp
    src/backends/perf/elf.cpp
    src/backends/perf/features.cpp
    src/backends/perf/file.cpp
    src/backends/perf/metadata.cpp
    src/backends/perf/properties.cpp
    src/backends/perf/records.cpp
    src/backends/perf/samples.cpp
    src/backends/perf/stat.cpp
    src/backends/perf/symbolizer_process.cpp
    src/backends/perf/symbols.cpp
    src/backends/perf/trace_format.cpp
    src/backends/perf/tracepoints.cpp
    src/core/capture.cpp
    src/core/index.cpp
    src/core/open_capture.cpp
    src/core/record_store.cpp
    src/core/version.cpp
    src/format/compare.cpp
    src/format/markdown.cpp
    src/format/views/disk.cpp
    src/format/views/file.cpp
    src/format/views/io.cpp
    src/format/views/usb.cpp
    src/query/capabilities.cpp
    src/query/calltree.cpp
    src/query/grouping.cpp
    src/query/offcpu.cpp
    src/query/properties.cpp
    src/query/projection.cpp
    src/query/query.cpp
    src/query/cursor.cpp
    src/query/describe.cpp
    src/query/followups.cpp
    src/query/names.cpp
    src/query/validation.cpp
    src/query/timeline.cpp
    src/query/timeline_metrics.cpp
    src/query/findings.cpp
    src/query/compare.cpp
)
if(WIN32)
    target_sources(etl2md_core PRIVATE src/backends/etw/read.cpp src/backends/etw/tdh_decode.cpp
        src/backends/etw/symbols.cpp)
    target_link_libraries(etl2md_core PRIVATE advapi32 tdh dbghelp bcrypt)
else()
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    target_sources(etl2md_core PRIVATE src/backends/unsupported.cpp)
    target_link_libraries(etl2md_core PRIVATE OpenSSL::Crypto)
endif()
target_compile_features(etl2md_core PUBLIC cxx_std_23)
target_include_directories(etl2md_core PUBLIC include)
target_include_directories(etl2md_core SYSTEM PRIVATE third_party)
target_compile_definitions(etl2md_core PRIVATE ETL2MD_VERSION="${PROJECT_VERSION}")
target_link_libraries(etl2md_core PUBLIC Threads::Threads)

add_executable(etl2md
    src/artifacts/export.cpp
    src/cli/main.cpp
    src/cli/options.cpp
    src/mcp/server.cpp
    src/mcp/artifacts.cpp
    src/mcp/paths.cpp
    src/mcp/protocol.cpp
    src/mcp/request_queue.cpp
    src/mcp/responses/common.cpp
    src/mcp/responses/compare.cpp
    src/mcp/responses/coverage.cpp
    src/mcp/responses/followups.cpp
    src/mcp/responses/io.cpp
    src/mcp/responses/query.cpp
    src/mcp/schema.cpp
    src/mcp/session.cpp
    src/mcp/tools/capture.cpp
    src/mcp/tools/compare.cpp
    src/mcp/tools/describe.cpp
    src/mcp/tools/export.cpp
    src/mcp/tools/inspect.cpp
    src/mcp/tools/query.cpp
    src/mcp/transport_stdio.cpp
    src/mcp/validation.cpp
)
target_link_libraries(etl2md PRIVATE etl2md_core)
target_include_directories(etl2md SYSTEM PRIVATE third_party)
if(MINGW)
    target_link_options(etl2md PRIVATE -municode)
endif()

if(ETL2MD_MINGW_STATIC_RUNTIME AND NOT MINGW)
    message(FATAL_ERROR "ETL2MD_MINGW_STATIC_RUNTIME requires a MinGW-w64 toolchain")
endif()

foreach(target IN ITEMS etl2md_core etl2md)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endforeach()

install(TARGETS etl2md RUNTIME DESTINATION bin)
install(FILES docs/agent-guide.md docs/capture-windows.md docs/perf-backend.md DESTINATION docs)
install(FILES third_party/nlohmann/LICENSE.MIT DESTINATION licenses RENAME nlohmann-json.MIT.txt)

if(ETL2MD_BUILD_GUI)
    add_subdirectory(src/gui)
endif()

if(ETL2MD_MINGW_STATIC_RUNTIME)
    install(DIRECTORY third_party/mingw-w64/ DESTINATION licenses)
    set(CPACK_GENERATOR ZIP)
    set(CPACK_PACKAGE_CHECKSUM SHA256)
    set(CPACK_STRIP_FILES ON)
    include(CPack)
endif()

if(ETL2MD_BUILD_BENCHMARKS)
    add_executable(etl2md_token_estimate_bench benchmarks/token_estimate.cpp)
    target_compile_features(etl2md_token_estimate_bench PRIVATE cxx_std_23)
    add_executable(etl2md_time_range_bench benchmarks/time_range.cpp)
    target_link_libraries(etl2md_time_range_bench PRIVATE etl2md_core)
    add_executable(etl2md_index_bench benchmarks/index.cpp)
    target_link_libraries(etl2md_index_bench PRIVATE etl2md_core)
    add_executable(etl2md_query_layers_bench benchmarks/query_layers.cpp)
    target_link_libraries(etl2md_query_layers_bench PRIVATE etl2md_core)
    if(WIN32)
        target_link_libraries(etl2md_query_layers_bench PRIVATE psapi)
        add_executable(etl2md_read_count_bench benchmarks/read_count.cpp)
        target_compile_features(etl2md_read_count_bench PRIVATE cxx_std_23)
        target_link_libraries(etl2md_read_count_bench PRIVATE advapi32)
        if(MINGW)
            target_link_options(etl2md_read_count_bench PRIVATE -municode)
        endif()
        add_executable(etl2md_calltree_bench benchmarks/calltree.cpp)
        target_link_libraries(etl2md_calltree_bench PRIVATE etl2md_core)
        add_executable(etl2md_lifetime_lookup_bench benchmarks/lifetime_lookup.cpp)
        target_link_libraries(etl2md_lifetime_lookup_bench PRIVATE etl2md_core)
        add_executable(etl2md_module_lookup_bench benchmarks/module_lookup.cpp)
        target_link_libraries(etl2md_module_lookup_bench PRIVATE etl2md_core)
        add_executable(etl2md_schema_cache_bench benchmarks/schema_cache.cpp)
        target_link_libraries(etl2md_schema_cache_bench PRIVATE etl2md_core)
        add_executable(etl2md_event_storage_bench benchmarks/event_storage.cpp)
        target_link_libraries(etl2md_event_storage_bench PRIVATE etl2md_core psapi)
        add_executable(etl2md_event_pages_bench benchmarks/event_pages.cpp)
        target_link_libraries(etl2md_event_pages_bench PRIVATE etl2md_core)
    endif()
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(etl2md_query_test
        tests/core/main.cpp
        tests/core/capture.cpp
        tests/core/compare.cpp
        tests/core/cpu.cpp
        tests/core/entities.cpp
        tests/core/grouping.cpp
        tests/core/io.cpp
        tests/core/query.cpp
        tests/core/scheduler.cpp
        tests/core/stacks.cpp
        tests/core/timeline.cpp
        tests/core/token_budget.cpp
    )
    if(WIN32)
        target_sources(etl2md_query_test PRIVATE tests/core/windows_etw.cpp)
    endif()
    target_link_libraries(etl2md_query_test PRIVATE etl2md_core)
    add_test(NAME core.query COMMAND etl2md_query_test)
    find_package(Python3 3.9 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME integration.perf_data
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/perf_data.py"
                    "$<TARGET_FILE:etl2md>")
        set_tests_properties(integration.perf_data PROPERTIES TIMEOUT 45)
        add_test(NAME integration.mcp_boundaries
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/mcp_boundaries.py"
                    "$<TARGET_FILE:etl2md>")
        set_tests_properties(integration.mcp_boundaries PROPERTIES TIMEOUT 45)
        if(ETL2MD_PORTABLE_USB_TEST_INDEX)
            add_test(NAME integration.portable_usb_index
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/package_smoke.py"
                        "$<TARGET_FILE:etl2md>" "${ETL2MD_PORTABLE_USB_TEST_INDEX}" --etli)
            set_tests_properties(integration.portable_usb_index PROPERTIES TIMEOUT 45)
        endif()
        if(ETL2MD_PORTABLE_PERF_TEST_CORPUS)
            add_test(NAME integration.portable_perf_index
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/perf_index_portability.py"
                        "$<TARGET_FILE:etl2md>" "${ETL2MD_PORTABLE_PERF_TEST_CORPUS}")
            set_tests_properties(integration.portable_perf_index PROPERTIES TIMEOUT 180)
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND ETL2MD_PERF_TEST_EXECUTABLE)
            add_executable(etl2md_perf_workload tests/perf_workload.cpp)
            target_link_libraries(etl2md_perf_workload PRIVATE Threads::Threads)
            target_compile_features(etl2md_perf_workload PRIVATE cxx_std_23)
            target_compile_options(etl2md_perf_workload PRIVATE -O2 -g -fno-omit-frame-pointer)
            foreach(scenario IN ITEMS cpu scheduler file_io disk_io memory)
                add_test(NAME integration.perf_live_${scenario}
                    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/perf_live.py"
                            "${scenario}" "${ETL2MD_PERF_TEST_EXECUTABLE}"
                            "$<TARGET_FILE:etl2md>" "$<TARGET_FILE:etl2md_perf_workload>")
                set_tests_properties(integration.perf_live_${scenario} PROPERTIES
                    SKIP_RETURN_CODE 77 TIMEOUT 60 RUN_SERIAL TRUE)
            endforeach()
        endif()
        if(ETL2MD_PERF_SYMBOL_TEST_LLVM_BIN)
            foreach(tool IN ITEMS clang++ ld.lld llvm-symbolizer llvm-objcopy llvm-nm)
                string(MAKE_C_IDENTIFIER "perf_symbol_${tool}" tool_var)
                find_program(${tool_var} NAMES ${tool}
                    PATHS "${ETL2MD_PERF_SYMBOL_TEST_LLVM_BIN}" NO_DEFAULT_PATH REQUIRED)
            endforeach()
            add_test(NAME integration.perf_symbols
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/perf_symbols.py"
                        "$<TARGET_FILE:etl2md>" "${perf_symbol_clang__}" "${perf_symbol_llvm_symbolizer}"
                        "${perf_symbol_llvm_objcopy}" "${perf_symbol_llvm_nm}")
            set_tests_properties(integration.perf_symbols PROPERTIES TIMEOUT 60)
        endif()
    endif()
    if(WIN32)
        find_program(ETL2MD_PDB_CLANG clang++)
        find_program(ETL2MD_PDB_LINKER lld-link)
        if(ETL2MD_PDB_CLANG AND ETL2MD_PDB_LINKER)
            set(symbol_test "${CMAKE_CURRENT_BINARY_DIR}/symbol-fixture")
            set(symbol_source "${CMAKE_CURRENT_SOURCE_DIR}/tests/symbol_fixture.cpp")
            set(symbol_binary "${symbol_test}/matching/etl2md_fixture.exe")
            set(symbol_pdb "${symbol_test}/matching/etl2md_fixture.pdb")
            set(foreign_binary "${symbol_test}/foreign/etl2md_fixture.exe")
            set(foreign_pdb "${symbol_test}/foreign/etl2md_fixture.pdb")
            set(candidate_binary "${symbol_test}/candidate/etl2md_fixture.exe")
            set(candidate_pdb "${symbol_test}/candidate/etl2md_fixture.pdb")
            add_custom_command(OUTPUT "${symbol_binary}" "${symbol_pdb}" "${foreign_binary}" "${foreign_pdb}"
                "${candidate_binary}" "${candidate_pdb}"
                COMMAND "${CMAKE_COMMAND}" -E make_directory "${symbol_test}/matching" "${symbol_test}/foreign" "${symbol_test}/candidate"
                COMMAND "${ETL2MD_PDB_CLANG}" --target=x86_64-pc-windows-msvc -g -gcodeview -O0
                    -DETL2MD_FIXTURE_FACTOR=17 -c "${symbol_source}" -o "${symbol_test}/matching.obj"
                COMMAND "${ETL2MD_PDB_LINKER}" /nodefaultlib /entry:fixture_entry /subsystem:console
                    /debug /timestamp:314159265 "/pdb:${symbol_pdb}" "/out:${symbol_binary}" "${symbol_test}/matching.obj"
                COMMAND "${ETL2MD_PDB_CLANG}" --target=x86_64-pc-windows-msvc -g -gcodeview -O0
                    -DETL2MD_FIXTURE_FACTOR=47 -c "${symbol_source}" -o "${symbol_test}/foreign.obj"
                COMMAND "${ETL2MD_PDB_LINKER}" /nodefaultlib /entry:fixture_entry /subsystem:console
                    /debug /timestamp:271828182 "/pdb:${candidate_pdb}" "/out:${candidate_binary}" "${symbol_test}/foreign.obj"
                COMMAND "${CMAKE_COMMAND}" -E copy "${symbol_binary}" "${foreign_binary}"
                COMMAND "${CMAKE_COMMAND}" -E copy "${candidate_pdb}" "${foreign_pdb}"
                DEPENDS "${symbol_source}"
                VERBATIM
            )
            add_custom_target(etl2md_symbol_fixture DEPENDS "${symbol_binary}" "${symbol_pdb}"
                "${foreign_binary}" "${foreign_pdb}" "${candidate_binary}" "${candidate_pdb}")
            add_executable(etl2md_symbol_test tests/symbols.cpp)
            add_dependencies(etl2md_symbol_test etl2md_symbol_fixture)
            target_link_libraries(etl2md_symbol_test PRIVATE etl2md_core)
            add_test(NAME core.symbols COMMAND etl2md_symbol_test
                "${symbol_test}/matching" "${symbol_test}/foreign" "${symbol_test}/candidate")
        endif()
        add_executable(etl2md_make_etl tests/make_etl.cpp)
        target_compile_features(etl2md_make_etl PRIVATE cxx_std_23)
        target_link_libraries(etl2md_make_etl PRIVATE advapi32)
        if(MINGW)
            target_link_options(etl2md_make_etl PRIVATE -municode)
        endif()
        if(Python3_Interpreter_FOUND)
            add_test(NAME integration.mcp_etl
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/mcp_etl.py"
                        "$<TARGET_FILE:etl2md>" "$<TARGET_FILE:etl2md_make_etl>"
            )
            set_tests_properties(integration.mcp_etl PROPERTIES TIMEOUT 45)
            add_test(NAME integration.mcp_cancel
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/mcp_cancel.py"
                        "$<TARGET_FILE:etl2md>" "$<TARGET_FILE:etl2md_make_etl>"
            )
            set_tests_properties(integration.mcp_cancel PROPERTIES TIMEOUT 120)
            if(ETL2MD_CPU_TEST_TRACE OR ETL2MD_SCHEDULER_TEST_TRACE OR ETL2MD_DISK_TEST_TRACE
                OR ETL2MD_FILE_TEST_TRACE OR ETL2MD_HANTEK_ROTATION_TEST_TRACE)
                find_program(ETL2MD_XPERF xperf REQUIRED)
            endif()
            if(ETL2MD_HANTEK_ROTATION_TEST_TRACE)
                add_test(NAME integration.hantek_rotation_xperf
                    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/hantek_rotation_xperf.py"
                            "$<TARGET_FILE:etl2md>" "${ETL2MD_XPERF}" "${ETL2MD_HANTEK_ROTATION_TEST_TRACE}"
                )
                set_tests_properties(integration.hantek_rotation_xperf PROPERTIES TIMEOUT 180)
            endif()
            if(ETL2MD_FILE_TEST_TRACE)
                add_test(NAME integration.file_xperf
                    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/file_xperf.py"
                            "$<TARGET_FILE:etl2md>" "${ETL2MD_XPERF}" "${ETL2MD_FILE_TEST_TRACE}"
                )
                set_tests_properties(integration.file_xperf PROPERTIES TIMEOUT 160)
            endif()
            if(ETL2MD_DISK_TEST_TRACE)
                add_test(NAME integration.disk_xperf
                    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/disk_xperf.py"
                            "$<TARGET_FILE:etl2md>" "${ETL2MD_XPERF}" "${ETL2MD_DISK_TEST_TRACE}"
                )
                set_tests_properties(integration.disk_xperf PROPERTIES TIMEOUT 120)
            endif()
            if(ETL2MD_SCHEDULER_TEST_TRACE)
                add_test(NAME integration.scheduler_xperf
                    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/scheduler_xperf.py"
                            "$<TARGET_FILE:etl2md>" "${ETL2MD_XPERF}" "${ETL2MD_SCHEDULER_TEST_TRACE}"
                )
                set_tests_properties(integration.scheduler_xperf PROPERTIES TIMEOUT 90)
            endif()
            if(ETL2MD_CPU_TEST_TRACE)
                add_test(NAME integration.cpu_xperf
                    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/cpu_xperf.py"
                            "$<TARGET_FILE:etl2md>" "${ETL2MD_XPERF}" "${ETL2MD_CPU_TEST_TRACE}"
                )
                set_tests_properties(integration.cpu_xperf PROPERTIES TIMEOUT 180)
                if(ETL2MD_CORECLR_TEST_SYMBOLS)
                    add_test(NAME integration.real_symbols
                        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/real_symbols.py"
                                "$<TARGET_FILE:etl2md>" "${ETL2MD_CPU_TEST_TRACE}"
                                "${ETL2MD_CORECLR_TEST_SYMBOLS}"
                    )
                    set_tests_properties(integration.real_symbols PROPERTIES TIMEOUT 90)
                endif()
            endif()
        endif()
    endif()
    add_test(NAME cli.help COMMAND etl2md --help)
    set_tests_properties(cli.help PROPERTIES PASS_REGULAR_EXPRESSION "Usage: etl2md")

    add_test(NAME cli.version COMMAND etl2md --version)
    string(REPLACE "." "[.]" version_pattern "${PROJECT_VERSION}")
    set_tests_properties(cli.version PROPERTIES
        PASS_REGULAR_EXPRESSION "etl2md ${version_pattern}"
    )
endif()

if(ETL2MD_MINGW_STATIC_RUNTIME)
    foreach(target IN ITEMS etl2md etl2md_query_test etl2md_symbol_test etl2md_make_etl)
        if(TARGET ${target})
            target_link_options(${target} PRIVATE -static)
        endif()
    endforeach()
endif()
