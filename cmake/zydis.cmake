#==============================================================================
# Zydis / Zycore dependency resolution (Stage 2; ADR-0004).
#
# Resolution order for each dependency:
#   1. An explicitly supplied local source directory (VEILHOOK_*_SOURCE_DIR).
#      A supplied-but-invalid path is a configure error; it never falls back to
#      a different revision.
#   2. The repository-local source tree (thirdparty/zydis, and a Zycore source
#      bundled with it or maintained under thirdparty/zycore). A present tree
#      with a missing CMakeLists.txt or an unexpected version is a configure
#      error; only an absent/empty tree is treated as unavailable.
#   3. CMake FetchContent using an immutable upstream commit archive verified
#      by SHA-256.
#
# No find_package() is used for Zydis or Zycore: an installed system package is
# never accepted as an implicit fallback. Zydis is added exactly once, and it
# adds the already-resolved Zycore source through ZYAN_ZYCORE_PATH. Both
# libraries are forced to static targets and the resulting target types and
# static-build compile definitions are checked after configuration.
#==============================================================================

include_guard(GLOBAL)

include(FetchContent)

# Pinned upstream archives. The revision is part of the URL and the archive
# content is verified by SHA-256.
#
# Zydis 4.1.1 source at upstream commit 17da1d9 (v4.1.1 release code; the
# following tag commit only changes the bundled Zycore submodule from 1.5.1 to
# 1.5.2). This pins the Stage 2 dependency baseline: Zydis 4.1.1 + Zycore 1.5.1.
set(VEILHOOK_ZYDIS_VERSION "4.1.1")
set(VEILHOOK_ZYDIS_REVISION "17da1d9896bd846cebd8cfa7eddbbdf8b48cb37e")
set(VEILHOOK_ZYDIS_ARCHIVE_URL
    "https://github.com/zyantific/zydis/archive/${VEILHOOK_ZYDIS_REVISION}.tar.gz")
set(VEILHOOK_ZYDIS_ARCHIVE_SHA256
    "7ed46154cb3e2d33f94424036903d6e00a9db187ec2d80b3f8f32731fdc15e50")

set(VEILHOOK_ZYCORE_VERSION "1.5.1")
set(VEILHOOK_ZYCORE_REVISION "53f6d2730d29b7d6399154501bc65c1c89f0b0fd")
set(VEILHOOK_ZYCORE_ARCHIVE_URL
    "https://github.com/zyantific/zycore-c/archive/${VEILHOOK_ZYCORE_REVISION}.tar.gz")
set(VEILHOOK_ZYCORE_ARCHIVE_SHA256
    "20037edf4beb001eb825b99e959afb1949b7a94a1648180bc2995329275496f5")

set(VEILHOOK_ZYDIS_SOURCE_DIR "" CACHE PATH
    "Explicit local Zydis 4.1.1 source tree; empty probes thirdparty/zydis then fetches the pinned archive")
set(VEILHOOK_ZYCORE_SOURCE_DIR "" CACHE PATH
    "Explicit local Zycore 1.5.1 source tree; empty probes bundled/thirdparty sources then fetches the pinned archive")

#------------------------------------------------------------------------------
# Local source inspection helpers
#------------------------------------------------------------------------------

function(veilhook_validate_project_version source_dir project expected_version out_version)
    string(TOUPPER "${project}" _project_upper)
    if (NOT EXISTS "${source_dir}/CMakeLists.txt")
        message(FATAL_ERROR
            "VeilHook dependency ${project}: local source '${source_dir}' is "
            "incomplete (${source_dir}/CMakeLists.txt is missing).\n"
            "Fix or remove it, or point VEILHOOK_${_project_upper}_SOURCE_DIR "
            "at a complete ${project} ${expected_version} source tree.")
    endif()

    file(READ "${source_dir}/CMakeLists.txt" _contents)
    string(REGEX MATCH
        "project[ \t\r\n]*\\([ \t\r\n]*${project}[ \t\r\n]+VERSION[ \t\r\n]+([0-9]+(\\.[0-9]+)*)"
        _match "${_contents}")
    if (_match STREQUAL "")
        message(FATAL_ERROR
            "VeilHook dependency ${project}: cannot read the project version "
            "from '${source_dir}/CMakeLists.txt'.")
    endif()

    set(_found "${CMAKE_MATCH_1}")
    string(REPLACE "." "\\." _expected_regex "${expected_version}")
    if (NOT _found MATCHES "^${_expected_regex}(\\.0)?$")
        message(FATAL_ERROR
            "VeilHook dependency ${project}: local source '${source_dir}' is "
            "version ${_found}, but VeilHook pins version ${expected_version}.\n"
            "Refusing to silently substitute a different revision; update the "
            "local source or point VEILHOOK_${_project_upper}_SOURCE_DIR "
            "at a compatible tree.")
    endif()

    set(${out_version} "${_found}" PARENT_SCOPE)
endfunction()

# Classifies a default (non-overridden) local candidate. "absent" covers a
# missing directory or the empty directory left by an uninitialized submodule;
# a non-empty directory without CMakeLists.txt is an incomplete checkout and is
# rejected instead of triggering a network fetch.
function(veilhook_classify_local_candidate source_dir out_state)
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
# Resolve Zydis source
#------------------------------------------------------------------------------

if (NOT VEILHOOK_ZYDIS_SOURCE_DIR STREQUAL "")
    set(_veilhook_zydis_dir "${VEILHOOK_ZYDIS_SOURCE_DIR}")
    set(_veilhook_zydis_explicit TRUE)
else()
    set(_veilhook_zydis_dir "${PROJECT_SOURCE_DIR}/thirdparty/zydis")
    set(_veilhook_zydis_explicit FALSE)
endif()

set(_veilhook_zydis_local FALSE)
if (_veilhook_zydis_explicit)
    veilhook_validate_project_version(
        "${_veilhook_zydis_dir}" Zydis "${VEILHOOK_ZYDIS_VERSION}"
        _veilhook_zydis_version)
    set(_veilhook_zydis_origin "local override: ${_veilhook_zydis_dir}")
    set(_veilhook_zydis_local TRUE)
else()
    veilhook_classify_local_candidate("${_veilhook_zydis_dir}" _veilhook_state)
    if (_veilhook_state STREQUAL "present")
        veilhook_validate_project_version(
            "${_veilhook_zydis_dir}" Zydis "${VEILHOOK_ZYDIS_VERSION}"
            _veilhook_zydis_version)
        set(_veilhook_zydis_origin "repository-local: ${_veilhook_zydis_dir}")
        set(_veilhook_zydis_local TRUE)
    else()
        # SOURCE_SUBDIR points at a directory without CMakeLists.txt so
        # FetchContent_MakeAvailable only populates the source tree. The
        # dependency is added explicitly below, in dependency order.
        FetchContent_Declare(veilhook_zydis
            URL "${VEILHOOK_ZYDIS_ARCHIVE_URL}"
            URL_HASH "SHA256=${VEILHOOK_ZYDIS_ARCHIVE_SHA256}"
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
            SOURCE_SUBDIR "cmake/no-project")
        FetchContent_MakeAvailable(veilhook_zydis)
        FetchContent_GetProperties(veilhook_zydis)
        if (NOT DEFINED veilhook_zydis_SOURCE_DIR)
            message(FATAL_ERROR
                "VeilHook dependency Zydis: FetchContent did not provide a "
                "source directory.")
        endif()
        set(_veilhook_zydis_dir "${veilhook_zydis_SOURCE_DIR}")
        veilhook_validate_project_version(
            "${_veilhook_zydis_dir}" Zydis "${VEILHOOK_ZYDIS_VERSION}"
            _veilhook_zydis_version)
        set(_veilhook_zydis_origin
            "FetchContent ${VEILHOOK_ZYDIS_ARCHIVE_URL} (SHA-256 verified)")
    endif()
endif()

#------------------------------------------------------------------------------
# Resolve Zycore source (exactly one source is selected and added once, by
# Zydis through ZYAN_ZYCORE_PATH)
#------------------------------------------------------------------------------

set(_veilhook_zycore_dir "")
set(_veilhook_zycore_origin "")

if (NOT VEILHOOK_ZYCORE_SOURCE_DIR STREQUAL "")
    set(_veilhook_zycore_dir "${VEILHOOK_ZYCORE_SOURCE_DIR}")
    veilhook_validate_project_version(
        "${_veilhook_zycore_dir}" Zycore "${VEILHOOK_ZYCORE_VERSION}"
        _veilhook_zycore_version)
    set(_veilhook_zycore_origin "local override: ${_veilhook_zycore_dir}")
else()
    # 1. Zycore bundled with a local Zydis checkout.
    if (_veilhook_zydis_local)
        set(_veilhook_bundled_zycore
            "${_veilhook_zydis_dir}/dependencies/zycore")
        veilhook_classify_local_candidate(
            "${_veilhook_bundled_zycore}" _veilhook_bundled_state)
        if (_veilhook_bundled_state STREQUAL "present")
            set(_veilhook_zycore_dir "${_veilhook_bundled_zycore}")
            veilhook_validate_project_version(
                "${_veilhook_zycore_dir}" Zycore "${VEILHOOK_ZYCORE_VERSION}"
                _veilhook_zycore_version)
            set(_veilhook_zycore_origin
                "bundled with local Zydis: ${_veilhook_zycore_dir}")
        endif()
    endif()

    # 2. A repository-local Zycore tree, if the repository maintains one.
    if (_veilhook_zycore_dir STREQUAL "")
        set(_veilhook_repo_zycore "${PROJECT_SOURCE_DIR}/thirdparty/zycore")
        veilhook_classify_local_candidate(
            "${_veilhook_repo_zycore}" _veilhook_repo_state)
        if (_veilhook_repo_state STREQUAL "present")
            set(_veilhook_zycore_dir "${_veilhook_repo_zycore}")
            veilhook_validate_project_version(
                "${_veilhook_zycore_dir}" Zycore "${VEILHOOK_ZYCORE_VERSION}"
                _veilhook_zycore_version)
            set(_veilhook_zycore_origin
                "repository-local: ${_veilhook_zycore_dir}")
        endif()
    endif()

    # 3. Pinned FetchContent archive.
    if (_veilhook_zycore_dir STREQUAL "")
        FetchContent_Declare(veilhook_zycore
            URL "${VEILHOOK_ZYCORE_ARCHIVE_URL}"
            URL_HASH "SHA256=${VEILHOOK_ZYCORE_ARCHIVE_SHA256}"
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
            SOURCE_SUBDIR "cmake/no-project")
        FetchContent_MakeAvailable(veilhook_zycore)
        FetchContent_GetProperties(veilhook_zycore)
        if (NOT DEFINED veilhook_zycore_SOURCE_DIR)
            message(FATAL_ERROR
                "VeilHook dependency Zycore: FetchContent did not provide a "
                "source directory.")
        endif()
        set(_veilhook_zycore_dir "${veilhook_zycore_SOURCE_DIR}")
        veilhook_validate_project_version(
            "${_veilhook_zycore_dir}" Zycore "${VEILHOOK_ZYCORE_VERSION}"
            _veilhook_zycore_version)
        set(_veilhook_zycore_origin
            "FetchContent ${VEILHOOK_ZYCORE_ARCHIVE_URL} (SHA-256 verified)")
    endif()
endif()

#------------------------------------------------------------------------------
# Static build configuration
#
# Only dependency-specific options are set. BUILD_SHARED_LIBS is deliberately
# untouched so VeilHook's own static/shared choice is not affected.
#------------------------------------------------------------------------------

set(ZYCORE_BUILD_SHARED_LIB OFF CACHE BOOL "Build Zycore as a shared library" FORCE)
set(ZYCORE_BUILD_EXAMPLES OFF CACHE BOOL "Build Zycore examples" FORCE)
set(ZYCORE_BUILD_TESTS OFF CACHE BOOL "Build Zycore tests" FORCE)

set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "Build Zydis as a shared library" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "Build Zydis examples" FORCE)
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "Build Zydis tools" FORCE)
set(ZYDIS_BUILD_MAN OFF CACHE BOOL "Build Zydis manual pages" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "Build Zydis documentation" FORCE)
set(ZYDIS_BUILD_TESTS OFF CACHE BOOL "Build Zydis tests" FORCE)
set(ZYDIS_FEATURE_DECODER ON CACHE BOOL "Enable Zydis decoder" FORCE)
set(ZYDIS_FEATURE_ENCODER OFF CACHE BOOL "Disable unused Zydis encoder" FORCE)
set(ZYDIS_FEATURE_FORMATTER OFF CACHE BOOL "Disable unused Zydis formatter" FORCE)
set(ZYDIS_FEATURE_AVX512 ON CACHE BOOL "Keep EVEX/AVX-512 decoding" FORCE)

# Never let Zydis search for or pull an unpinned system/submodule Zycore. It
# adds the validated source below exactly once.
set(ZYAN_SYSTEM_ZYCORE OFF CACHE BOOL "Use system Zycore" FORCE)
set(ZYAN_ZYCORE_PATH "${_veilhook_zycore_dir}" CACHE PATH
    "Validated local Zycore source directory" FORCE)

# Zycore has no option for its unconditional Doxygen lookup; suppress it only
# while its project is being configured.
set(CMAKE_DISABLE_FIND_PACKAGE_Doxygen TRUE)

add_subdirectory(
    "${_veilhook_zydis_dir}"
    "${CMAKE_BINARY_DIR}/thirdparty/zydis")

unset(CMAKE_DISABLE_FIND_PACKAGE_Doxygen)

#------------------------------------------------------------------------------
# Verify what was actually created
#------------------------------------------------------------------------------

function(veilhook_require_static_dependency target required_definition)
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

    get_target_property(_direct_defs "${target}" COMPILE_DEFINITIONS)
    get_target_property(_interface_defs "${target}" INTERFACE_COMPILE_DEFINITIONS)
    set(_all_defs ${_direct_defs} ${_interface_defs})
    if (NOT "${required_definition}" IN_LIST _all_defs)
        message(FATAL_ERROR
            "VeilHook requires '${target}' to define ${required_definition} "
            "for the static build, but it was not present on the target.")
    endif()
endfunction()

veilhook_require_static_dependency(Zycore ZYCORE_STATIC_BUILD)
veilhook_require_static_dependency(Zydis ZYDIS_STATIC_BUILD)

# Upstream Zydis creates the actual target "Zydis" but no namespaced alias;
# its installed package exports it under the Zydis:: namespace. Provide the
# same alias in the build tree so VeilHook can link uniformly.
if (NOT TARGET Zydis::Zydis)
    add_library(Zydis::Zydis ALIAS Zydis)
endif()

if (NOT TARGET Zydis::Zydis)
    message(FATAL_ERROR "VeilHook dependency alias 'Zydis::Zydis' was not created.")
endif()

# Third-party headers are implementation details consumed only by the backend
# translation unit; mark them as system headers so warning/tidy policies apply
# to project code rather than upstream sources (imported targets behave this way
# by default, but in-tree targets do not).
set_target_properties(Zydis Zycore PROPERTIES SYSTEM TRUE)

#------------------------------------------------------------------------------
# Install the static Zycore package for installed consumers
#
# Zydis adds its bundled Zycore with EXCLUDE_FROM_ALL, which suppresses
# Zycore's own install rules. Zydis' installed package calls
# find_dependency(Zycore), and VeilHook's installed static target links
# Zydis::Zydis, so Zycore's static archive, headers and config must be installed
# next to Zydis. Reproduce that package surface here from the already-validated
# target so an installed VeilHook needs no developer build tree.
#------------------------------------------------------------------------------

include(CMakePackageConfigHelpers)

configure_package_config_file(
    cmake/zycore-config.cmake.in
    "${CMAKE_BINARY_DIR}/zycore-config.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/zycore")

write_basic_package_version_file(
    "${CMAKE_BINARY_DIR}/zycore-config-version.cmake"
    VERSION "${VEILHOOK_ZYCORE_VERSION}"
    COMPATIBILITY SameMajorVersion)

configure_file(
    cmake/zycore-targets.cmake.in
    "${CMAKE_BINARY_DIR}/zycore-targets.cmake"
    @ONLY)

# Install the static archive and headers directly. The target already belongs
# to upstream Zycore's export set (registered in its excluded subdirectory), so
# a second install(EXPORT) would collide with that set.
install(FILES "$<TARGET_FILE:Zycore>"
    DESTINATION ${CMAKE_INSTALL_LIBDIR})

install(FILES
    "${CMAKE_BINARY_DIR}/zycore-config.cmake"
    "${CMAKE_BINARY_DIR}/zycore-config-version.cmake"
    "${CMAKE_BINARY_DIR}/zycore-targets.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/zycore")

install(DIRECTORY "${_veilhook_zycore_dir}/include/"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

message(STATUS "  zydis              : ${_veilhook_zydis_version} (${_veilhook_zydis_origin})")
message(STATUS "  zycore             : ${_veilhook_zycore_version} (${_veilhook_zycore_origin})")
