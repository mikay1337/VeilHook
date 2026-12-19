cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

#==============================================================================
# VeilHook benchmarks (PRD §13.1, §13.4; ADR-0017).
#
# Report-only executable: no thresholds are enforced. Every report records the
# metadata required by PRD §13.4. CI runs a bounded smoke profile on the
# Release preset and uploads the text/JSON reports.
#==============================================================================

if (NOT TARGET VeilHook)
    message(FATAL_ERROR "benchmarks/CMakeLists.txt requires the VeilHook target")
endif()

set(VEILHOOK_BENCH_BUILD_TYPE "${CMAKE_BUILD_TYPE}")
if (VEILHOOK_BENCH_BUILD_TYPE STREQUAL "")
    set(VEILHOOK_BENCH_BUILD_TYPE "unspecified")
endif()
set(_veilhook_bench_config_upper "${VEILHOOK_BENCH_BUILD_TYPE}")
string(TOUPPER "${_veilhook_bench_config_upper}" _veilhook_bench_config_upper)
set(VEILHOOK_BENCH_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
set(VEILHOOK_BENCH_CONFIG_FLAGS "${CMAKE_CXX_FLAGS_${_veilhook_bench_config_upper}}")

if (VEILHOOK_BUILD_SHARED)
    set(VEILHOOK_BENCH_LIBRARY_KIND "shared")
else()
    set(VEILHOOK_BENCH_LIBRARY_KIND "static")
endif()

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/BenchmarkBuildConfig.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/veilhook_benchmarks/BenchmarkBuildConfig.hpp"
    @ONLY)

add_executable(veilhook_benchmarks benchmark_main.cpp)

target_link_libraries(veilhook_benchmarks
    PRIVATE VeilHook::VeilHook VeilHook::cxx_flags VeilHook::warnings advapi32 ntdll)

target_include_directories(veilhook_benchmarks PRIVATE
    "${PROJECT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_BINARY_DIR}/generated")

if (VEILHOOK_ENABLE_ASAN)
    target_compile_definitions(veilhook_benchmarks PRIVATE VEILHOOK_BENCH_ASAN=1)
else()
    target_compile_definitions(veilhook_benchmarks PRIVATE VEILHOOK_BENCH_ASAN=0)
endif()

set_target_properties(veilhook_benchmarks PROPERTIES FOLDER "benchmarks")
