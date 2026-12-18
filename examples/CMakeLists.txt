cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

#==============================================================================
# VeilHook examples.
#
# One executable per example translation unit. Examples build with the rest
# of the tree (option VEILHOOK_BUILD_EXAMPLES) but are not registered with
# CTest: they are demonstrations, and the test suite covers the same API
# under assertions. Both examples use the public hooking surface; they only
# reach into src/ for a memory backend to create their self-contained
# target page (see the comments in basic_hook.cpp).
#
# The clang-tidy CI job lints src/ and tests/ only, so the `printf` output
# below is intentionally not linted: examples demonstrate the API, and
# `std::println` would be noise next to the hook calls.
#==============================================================================

if (NOT TARGET VeilHook)
    message(FATAL_ERROR "examples/CMakeLists.txt requires the VeilHook target")
endif()

set(VEILHOOK_EXAMPLE_SOURCES
    basic_hook.cpp
    hook_context.cpp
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
endforeach()
