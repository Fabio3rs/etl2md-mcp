cmake_minimum_required(VERSION 3.21)
project(etl2md VERSION 0.1.0 LANGUAGES CXX)

set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_EXTENSIONS OFF)
option(ETL2MD_BUILD_BENCHMARKS "Build etl2md benchmarks" OFF)
option(ETL2MD_MINGW_STATIC_RUNTIME "Link the MinGW runtime into etl2md.exe" OFF)
option(ETL2MD_RELEASE_IPO "Enable interprocedural optimization for etl2md in Release" OFF)
set(ETL2MD_CPU_TEST_TRACE "" CACHE FILEPATH "Optional classic CPU-sample ETL to compare with xperf")
set(ETL2MD_SCHEDULER_TEST_TRACE "" CACHE FILEPATH
    "Optional slowppt ETL for comparing scheduled intervals with xperf")
set(ETL2MD_DISK_TEST_TRACE "" CACHE FILEPATH
    "Optional classic DiskIo ETL with init and completion records to compare with xperf")
set(ETL2MD_FILE_TEST_TRACE "" CACHE FILEPATH
    "Optional Explorer jumplist ETL for comparing file requests with xperf")
set(ETL2MD_CORECLR_TEST_SYMBOLS "" CACHE PATH
    "Optional directory with the CoreCLR 6.0.2 PE and PDB for the PerfView CPU test trace")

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
    src/analysis/scheduler.cpp
    src/analysis/disk.cpp
    src/analysis/file_io.cpp
    src/analysis/usb.cpp
    src/analysis/stack.cpp
    src/core/capture.cpp
    src/core/open_capture.cpp
    src/core/record_store.cpp
    src/core/version.cpp
    src/format/compare.cpp
    src/format/markdown.cpp
    src/query/calltree.cpp
    src/query/properties.cpp
    src/query/query.cpp
    src/query/timeline.cpp
    src/query/findings.cpp
    src/query/compare.cpp
)
if(WIN32)
    target_sources(etl2md_core PRIVATE src/backends/etw/read.cpp src/backends/etw/tdh_decode.cpp
        src/backends/etw/symbols.cpp src/backends/etw/index.cpp)
    target_link_libraries(etl2md_core PRIVATE advapi32 tdh dbghelp bcrypt)
else()
    target_sources(etl2md_core PRIVATE src/backends/unsupported.cpp)
endif()
target_compile_features(etl2md_core PUBLIC cxx_std_23)
target_include_directories(etl2md_core PUBLIC include)
target_compile_definitions(etl2md_core PRIVATE ETL2MD_VERSION="${PROJECT_VERSION}")
target_link_libraries(etl2md_core PUBLIC Threads::Threads)

add_executable(etl2md
    src/artifacts/export.cpp
    src/cli/main.cpp
    src/cli/options.cpp
    src/mcp/server.cpp
)
target_link_libraries(etl2md PRIVATE etl2md_core)
target_include_directories(etl2md SYSTEM PRIVATE third_party)
if(MINGW)
    target_link_options(etl2md PRIVATE -municode)
endif()

if(ETL2MD_MINGW_STATIC_RUNTIME)
    if(NOT MINGW)
        message(FATAL_ERROR "ETL2MD_MINGW_STATIC_RUNTIME requires a MinGW-w64 toolchain")
    endif()
    target_link_options(etl2md PRIVATE -static)
endif()

foreach(target IN ITEMS etl2md_core etl2md)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endforeach()

install(TARGETS etl2md RUNTIME DESTINATION bin)
install(FILES docs/agent-guide.md DESTINATION docs)
install(FILES third_party/nlohmann/LICENSE.MIT DESTINATION licenses RENAME nlohmann-json.MIT.txt)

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
    if(WIN32)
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
        add_executable(etl2md_index_bench benchmarks/index.cpp)
        target_link_libraries(etl2md_index_bench PRIVATE etl2md_core)
        add_executable(etl2md_event_storage_bench benchmarks/event_storage.cpp)
        target_link_libraries(etl2md_event_storage_bench PRIVATE etl2md_core psapi)
        add_executable(etl2md_event_pages_bench benchmarks/event_pages.cpp)
        target_link_libraries(etl2md_event_pages_bench PRIVATE etl2md_core)
        add_executable(etl2md_query_layers_bench benchmarks/query_layers.cpp)
        target_link_libraries(etl2md_query_layers_bench PRIVATE etl2md_core)
    endif()
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(etl2md_query_test tests/query.cpp)
    target_link_libraries(etl2md_query_test PRIVATE etl2md_core)
    add_test(NAME core.query COMMAND etl2md_query_test)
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
        find_package(Python3 3.9 QUIET COMPONENTS Interpreter)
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
            if(ETL2MD_CPU_TEST_TRACE OR ETL2MD_SCHEDULER_TEST_TRACE OR ETL2MD_DISK_TEST_TRACE OR ETL2MD_FILE_TEST_TRACE)
                find_program(ETL2MD_XPERF xperf REQUIRED)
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
