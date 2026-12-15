#==============================================================================
# Snitch test framework (PRD §10.4).
#
# Snitch is fetched through FetchContent because it is used exclusively by the
# test suite and is therefore not part of the shipped dependency surface. The
# release is pinned so a network fetch cannot silently change test behaviour.
#
# Snitch is third-party code: it is not linked against VeilHook::warnings, and
# its warnings are not promoted to errors.
#==============================================================================

include_guard(GLOBAL)

include(FetchContent)

if (TARGET snitch::snitch)
    return()
endif()

set(SNITCH_DEFINE_MAIN     ON  CACHE BOOL "" FORCE)
set(SNITCH_UNITY_BUILD     ON  CACHE BOOL "" FORCE)
set(SNITCH_DO_TEST         OFF CACHE BOOL "" FORCE)
set(SNITCH_HEADER_ONLY     OFF CACHE BOOL "" FORCE)
set(SNITCH_WITH_TIMINGS    OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    snitch
    GIT_REPOSITORY https://github.com/snitch-org/snitch.git
    GIT_TAG        v1.3.2
    GIT_SHALLOW    TRUE
    # Test-only dependency: it must not appear in the all target or in the
    # install tree. Without this, Snitch headers, its .lib and its own CMake
    # package end up in the VeilHook install prefix, which would make a test
    # framework look like part of the shipped library (PRD §10.4).
    EXCLUDE_FROM_ALL
    SYSTEM)

FetchContent_MakeAvailable(snitch)

# Snitch is a static library linked into every test executable, so it must be
# built with the same sanitizer configuration as the test code. Without this,
# MSVC rejects the link with LNK2038/LNK1319 ABI-fingerprint mismatches
# (annotate_string/annotate_vector/annotate_optional).
#
# The flags are applied directly instead of linking VeilHook::sanitizers:
# Snitch installs its own export set, and adding a project target to its
# interface would make Snitch's export require a target it cannot see.
if (TARGET snitch AND VEILHOOK_SANITIZER_FLAGS)
    target_compile_options(snitch PRIVATE ${VEILHOOK_SANITIZER_FLAGS})
endif()
