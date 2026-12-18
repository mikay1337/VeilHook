cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

#==============================================================================
# VeilHook test suite (PRD §13).
#
# One executable per translation unit: a crash or flaky case cannot take down
# the whole suite, and each file gets its own process for the stress work that
# later stages add. Snitch defines main() inside its own library, so there is
# exactly one implementation in the whole build (PRD §11.2).
#==============================================================================

if (NOT TARGET VeilHook)
    message(FATAL_ERROR "tests/CMakeLists.txt requires the VeilHook target")
endif()

set(VEILHOOK_TEST_SOURCES
    test_compile_time.cpp
    test_decoder.cpp
    test_decoder_boundaries.cpp
    test_decoder_fuzz.cpp
    test_decoder_unsupported.cpp
    test_code_hook.cpp
    test_error.cpp
    test_hardware_breakpoint.cpp
    test_hook.cpp
    test_hook_stage6.cpp
    test_hook_stage7.cpp
    test_memory.cpp
    test_memory_fake.cpp
    test_patch_transaction.cpp
    test_platform.cpp
    test_register_hook.cpp
    test_relocation.cpp
    test_relocation_fuzz.cpp
    test_software_breakpoint.cpp
    test_thread_coordination.cpp
    test_trampoline.cpp
    test_version.cpp
)

# The export/import test only means something for a shared build, where a
# missing VEILHOOK_API becomes a link error (PRD §12 Stage 0).
if (VEILHOOK_BUILD_SHARED)
    list(APPEND VEILHOOK_TEST_SOURCES test_export.cpp)
endif()

foreach (test_source IN LISTS VEILHOOK_TEST_SOURCES)
    get_filename_component(test_name "${test_source}" NAME_WE)
    set(exe_name "veilhook_${test_name}")

    add_executable(${exe_name} "${test_source}")

    target_link_libraries(${exe_name}
        PRIVATE VeilHook::VeilHook VeilHook::cxx_flags VeilHook::warnings
                snitch::snitch)

    # Memory interface tests exercise internal Stage 1 headers under src/.
    target_include_directories(${exe_name} PRIVATE ${PROJECT_SOURCE_DIR}/src)

    set_target_properties(${exe_name} PROPERTIES FOLDER "tests")

    add_test(NAME ${test_name} COMMAND ${exe_name})

    set_tests_properties(${test_name} PROPERTIES TIMEOUT 300)

    # Under ASan the runtime DLL sits beside the compiler, not beside the test
    # binary, so the CTest environment has to point at it explicitly.
    if (VEILHOOK_ENABLE_ASAN AND VEILHOOK_ASAN_RUNTIME_DIR)
        set_tests_properties(${test_name} PROPERTIES
            ENVIRONMENT "PATH=${VEILHOOK_ASAN_RUNTIME_DIR};$ENV{PATH}")
    endif()
endforeach()
