cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

#==============================================================================
# VeilHook examples (PRD §14).
#
# One executable per example translation unit. Examples build with the tree
# (option VEILHOOK_BUILD_EXAMPLES, on by default when top-level) and are
# registered with CTest when the test suite is enabled, so CI compiles and
# runs every example. They use the public hooking surface; they reach into
# src/ only for a memory backend to create their self-contained target page
# (see examples/example_support.hpp).
#==============================================================================

if (NOT TARGET VeilHook)
    message(FATAL_ERROR "examples/CMakeLists.txt requires the VeilHook target")
endif()

set(VEILHOOK_EXAMPLE_SOURCES
    basic_hook.cpp
    call_original_bypass.cpp
    function_replacement.cpp
    hook_context.cpp
    lifecycle_batch.cpp
    register_context.cpp
    safe_failure_handling.cpp
    unsafe_code_hook.cpp
)

foreach (example_source IN LISTS VEILHOOK_EXAMPLE_SOURCES)
    get_filename_component(example_name "${example_source}" NAME_WE)
    set(exe_name "veilhook_example_${example_name}")

    add_executable(${exe_name} "${example_source}")

    target_link_libraries(${exe_name}
        PRIVATE VeilHook::VeilHook VeilHook::cxx_flags VeilHook::warnings)

    # Target-page setup uses the internal memory backend headers.
    target_include_directories(${exe_name} PRIVATE ${PROJECT_SOURCE_DIR}/src)

    set_target_properties(${exe_name} PROPERTIES FOLDER "examples")

    if (VEILHOOK_BUILD_TESTS)
        add_test(NAME example_${example_name} COMMAND ${exe_name})
        set_tests_properties(example_${example_name} PROPERTIES TIMEOUT 120)
        if (VEILHOOK_ENABLE_ASAN AND VEILHOOK_ASAN_RUNTIME_DIR)
            set_tests_properties(example_${example_name} PROPERTIES
                ENVIRONMENT "PATH=${VEILHOOK_ASAN_RUNTIME_DIR};$ENV{PATH}")
        endif()
    endif()
endforeach()
