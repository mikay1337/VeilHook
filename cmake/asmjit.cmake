#==============================================================================
# AsmJit dependency resolution (Stage 8; ADR-0015).
#
# Resolution order mirrors cmake/zydis.cmake:
#   1. An explicitly supplied local source directory (VEILHOOK_ASMJIT_SOURCE_DIR).
#      A supplied-but-invalid path is a configure error; it never falls back to
#      a different revision.
#   2. The repository-local source tree (thirdparty/asmjit, a submodule pinned
#      at commit 32b5f78700e68684066feb99d583d6fb2a4e3b22 / AsmJit 1.18.1). A
#      present tree with a missing CMakeLists.txt is a configure error; only an
#      absent/empty tree is treated as unavailable.
#   3. CMake FetchContent using the pinned upstream commit archive verified by
#      SHA-256.
#
# No find_package() is used for RESOLVING AsmJit sources during the build:
# a system package is never accepted as an implicit fallback. Since
# ADR-0015 the public CodeBuilder derives from asmjit::x86::Assembler, so
# AsmJit is a PUBLIC, installed dependency: its own install rules are enabled
# (ASMJIT_NO_INSTALL=OFF) and the installed VeilHook package finds it with
# find_dependency(asmjit CONFIG). Only the x86/x64 backend is built
# (ASMJIT_NO_AARCH64=ON); the JIT runtime is not used (no Callee/JitRuntime).
#==============================================================================

include_guard(GLOBAL)

include(FetchContent)

# Pinned upstream archive. The revision is part of the URL and the archive
# content is verified by SHA-256 (computed from the fetched
# 32b5f78700e68684066feb99d583d6fb2a4e3b22 archive, AsmJit 1.18.1).
set(VEILHOOK_ASMJIT_VERSION "1.18.1")
set(VEILHOOK_ASMJIT_REVISION "32b5f78700e68684066feb99d583d6fb2a4e3b22")
set(VEILHOOK_ASMJIT_ARCHIVE_URL
    "https://github.com/asmjit/asmjit/archive/${VEILHOOK_ASMJIT_REVISION}.tar.gz")
set(VEILHOOK_ASMJIT_ARCHIVE_SHA256
    "f64287a231952f3d156a1bf10532fdad6c3150d1665dace8b2cf6d951c59d5fd")

set(VEILHOOK_ASMJIT_SOURCE_DIR "" CACHE PATH
    "Explicit local AsmJit 1.18.1 source tree; empty probes thirdparty/asmjit then fetches the pinned archive")

#------------------------------------------------------------------------------
# Local source inspection helpers (mirroring zydis.cmake)
#------------------------------------------------------------------------------

function(veilhook_asmjit_classify_local_candidate source_dir out_state)
    if (NOT IS_DIRECTORY "${source_dir}")
        set(${out_state} "absent" PARENT_SCOPE)
        return()
    endif()
    if (EXISTS "${source_dir}/CMakeLists.txt")
        set(${out_state} "present" PARENT_SCOPE)
        return()
    endif()

    file(GLOB _entries LIST_DIRECTORIES true "${source_dir}/*")
    if (_entries STREQUAL "")
        set(${out_state} "absent" PARENT_SCOPE)
    else()
        message(FATAL_ERROR
            "VeilHook local dependency '${source_dir}' exists but has no "
            "CMakeLists.txt; it is an incomplete checkout.\n"
            "Fix or remove it instead of silently substituting a different "
            "revision.")
    endif()
endfunction()

#------------------------------------------------------------------------------
# Resolve AsmJit source
#------------------------------------------------------------------------------

if (NOT VEILHOOK_ASMJIT_SOURCE_DIR STREQUAL "")
    set(_veilhook_asmjit_dir "${VEILHOOK_ASMJIT_SOURCE_DIR}")
    set(_veilhook_asmjit_explicit TRUE)
else()
    set(_veilhook_asmjit_dir "${PROJECT_SOURCE_DIR}/thirdparty/asmjit")
    set(_veilhook_asmjit_explicit FALSE)
endif()

set(_veilhook_asmjit_local FALSE)
if (_veilhook_asmjit_explicit)
    if (NOT EXISTS "${_veilhook_asmjit_dir}/CMakeLists.txt")
        message(FATAL_ERROR
            "VeilHook dependency AsmJit: local source '${_veilhook_asmjit_dir}' "
            "is incomplete (${_veilhook_asmjit_dir}/CMakeLists.txt is missing).")
    endif()
    set(_veilhook_asmjit_origin "local override: ${_veilhook_asmjit_dir}")
    set(_veilhook_asmjit_local TRUE)
else()
    veilhook_asmjit_classify_local_candidate("${_veilhook_asmjit_dir}" _veilhook_asmjit_state)
    if (_veilhook_asmjit_state STREQUAL "present")
        set(_veilhook_asmjit_origin "repository-local: ${_veilhook_asmjit_dir}")
        set(_veilhook_asmjit_local TRUE)
    else()
        # SOURCE_SUBDIR points at a directory without CMakeLists.txt so
        # FetchContent_MakeAvailable only populates the source tree. The
        # dependency is added explicitly below.
        FetchContent_Declare(veilhook_asmjit
            URL "${VEILHOOK_ASMJIT_ARCHIVE_URL}"
            URL_HASH "SHA256=${VEILHOOK_ASMJIT_ARCHIVE_SHA256}"
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
            SOURCE_SUBDIR "cmake/no-project")
        FetchContent_MakeAvailable(veilhook_asmjit)
        FetchContent_GetProperties(veilhook_asmjit)
        if (NOT DEFINED veilhook_asmjit_SOURCE_DIR)
            message(FATAL_ERROR
                "VeilHook dependency AsmJit: FetchContent did not provide a "
                "source directory.")
        endif()
        set(_veilhook_asmjit_dir "${veilhook_asmjit_SOURCE_DIR}")
        set(_veilhook_asmjit_origin
            "FetchContent ${VEILHOOK_ASMJIT_ARCHIVE_URL} (SHA-256 verified)")
    endif()
endif()

# Verify the AsmJit library version the tree declares (1.18.1). The version
# macro lives in src/asmjit/core/api-config.h as
# ASMJIT_LIBRARY_MAKE_VERSION(major, minor, patch); a mismatch means the local
# tree is not the pinned revision -- refuse rather than silently substitute.
if (EXISTS "${_veilhook_asmjit_dir}/src/asmjit/core/api-config.h")
    file(READ "${_veilhook_asmjit_dir}/src/asmjit/core/api-config.h" _veilhook_asmjit_api_config)
    string(REGEX MATCH "ASMJIT_LIBRARY_MAKE_VERSION\\(1, 18, 1\\)" _veilhook_asmjit_ver_match "${_veilhook_asmjit_api_config}")
    if (_veilhook_asmjit_ver_match STREQUAL "")
        message(FATAL_ERROR
            "VeilHook dependency AsmJit: local source '${_veilhook_asmjit_dir}' "
            "does not declare version ${VEILHOOK_ASMJIT_VERSION} "
            "(ASMJIT_LIBRARY_MAKE_VERSION(1, 18, 1)); refusing to silently "
            "substitute a different revision.")
    endif()
endif()

#------------------------------------------------------------------------------
# Static build configuration
#
# Only dependency-specific options are set. BUILD_SHARED_LIBS is deliberately
# untouched so VeilHook's own static/shared choice is not affected.
#------------------------------------------------------------------------------

set(ASMJIT_TEST OFF CACHE BOOL "Build 'asmjit' tests" FORCE)
set(ASMJIT_STATIC ON CACHE BOOL "Build 'asmjit' library as static" FORCE)
# ASMJIT_EMBED must stay OFF: with it ON AsmJit compiles its sources without
# creating any target (lines 593-595 of its CMakeLists). OFF yields the
# STATIC target guarded by veilhook_require_static_asmjit below. AsmJit is
# built STATIC and PUBLIC (ADR-0015): its install rules (ASMJIT_NO_INSTALL=
# OFF below) export asmjit::asmjit alongside VeilHook's package.
set(ASMJIT_EMBED FALSE CACHE BOOL "Embed 'asmjit' library (no targets)" FORCE)
set(ASMJIT_NO_AARCH64 ON CACHE BOOL "Disable AArch64 backend" FORCE)
set(ASMJIT_NO_INSTALL OFF CACHE BOOL "Install AsmJit (public dependency, ADR-0015)" FORCE)

add_subdirectory(
    "${_veilhook_asmjit_dir}"
    "${CMAKE_BINARY_DIR}/thirdparty/asmjit")

#------------------------------------------------------------------------------
# Verify what was actually created
#------------------------------------------------------------------------------

function(veilhook_require_static_asmjit target required_definition)
    if (NOT TARGET "${target}")
        message(FATAL_ERROR
            "VeilHook dependency target '${target}' was not created.")
    endif()

    get_target_property(_type "${target}" TYPE)
    if (NOT _type STREQUAL "STATIC_LIBRARY")
        message(FATAL_ERROR
            "VeilHook requires '${target}' to be a STATIC_LIBRARY, but it is "
            "'${_type}'. Shared third-party libraries are not supported.")
    endif()

    # AsmJit puts ASMJIT_STATIC in its private compile flags and carries it
    # on the interface only via generator expressions, so inspect direct
    # definitions, interface definitions AND compile options, accepting a
    # bare token or any expression mentioning the macro.
    get_target_property(_direct_defs "${target}" COMPILE_DEFINITIONS)
    get_target_property(_interface_defs "${target}" INTERFACE_COMPILE_DEFINITIONS)
    get_target_property(_options "${target}" INTERFACE_COMPILE_OPTIONS)
    get_target_property(_direct_options "${target}" COMPILE_OPTIONS)
    set(_all_defs ${_direct_defs} ${_interface_defs} ${_options} ${_direct_options})
    string(JOIN ";" _all_defs_joined ${_all_defs})
    if (NOT "${required_definition}" IN_LIST _all_defs AND
        NOT "${_all_defs_joined}" MATCHES "${required_definition}")
        message(FATAL_ERROR
            "VeilHook requires '${target}' to define ${required_definition} "
            "for the static build, but it was not present on the target.")
    endif()
endfunction()

veilhook_require_static_asmjit(asmjit ASMJIT_STATIC)

# The AsmJit headers are now part of the public interface (the public
# CodeBuilder derives from asmjit::x86::Assembler). Marking the target SYSTEM
# keeps warning/tidy policies applied to project code rather than upstream
# sources while still propagating the include directories to consumers.
set_target_properties(asmjit PROPERTIES SYSTEM TRUE)

message(STATUS "  asmjit             : ${VEILHOOK_ASMJIT_VERSION} (${_veilhook_asmjit_origin})")
