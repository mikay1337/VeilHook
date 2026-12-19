cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

#==============================================================================
# Installed-consumer smoke project (PRD §12 Stage 13; ADR-0017).
#
# Configured by tests/consumer/run_consumer_test.cmake against an installed
# VeilHook prefix. It uses only find_package(VeilHook CONFIG) and the public
# headers, links VeilHook::VeilHook, builds a hook, runs it, and exits 0.
#==============================================================================

project(VeilHookConsumer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(VeilHook CONFIG REQUIRED)

add_executable(veilhook_consumer main.cpp)
target_link_libraries(veilhook_consumer PRIVATE VeilHook::VeilHook)

if (WIN32 AND VEILHOOK_CONSUMER_SHARED)
    add_custom_command(TARGET veilhook_consumer POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:VeilHook::VeilHook>"
            "$<TARGET_FILE_DIR:veilhook_consumer>"
        VERBATIM)
endif()
