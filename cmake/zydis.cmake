#==============================================================================
# Zydis / Zycore dependency resolution (Stage 2; ADR-0004, ADR-0018).
#
# Zydis is resolved in this order:
#   1. If the target `Zydis::Zydis` already exists (an embedding project added
#      Zydis itself), it is used as-is.
#   2. An explicitly supplied local source tree (VEILHOOK_ZYDIS_SOURCE_DIR).
#      A supplied-but-invalid path or a wrong version is a configure error; it
#      never falls back to a different revision.
#   3. CMake FetchContent from the upstream master commit 4dccded (Zydis 5.0.0),
#      verified by SHA-256.
#
# Zycore is resolved alongside a source-built Zydis, in this order:
#   1. An explicitly supplied local source tree (VEILHOOK_ZYCORE_SOURCE_DIR).
#   2. A Zycore tree bundled with the local Zydis checkout
#      (<zydis>/dependencies/zycore).
#   3. CMake FetchContent from the pinned Zycore 1.5.2 archive, verified by
#      SHA-256.
#
# There is deliberately no find_package() here: both libraries are built in
# this build tree, so their target types, static configuration and sanitizer
# flag propagation stay under this build's control and cannot drift from what
# was tested.
#
# No dependency is vendored in the source tree. Zydis is added exactly once and
# adds the already-resolved Zycore source through ZYAN_ZYCORE_PATH. Source
# builds are forced to static targets and the resulting target types and
# static-build compile definitions are checked after configuration.
#==============================================================================

include_guard(GLOBAL)

include(FetchContent)
include(CMakePackageConfigHelpers)

# Pinned upstream archives. Each one tracks upstream `master` as of the date
# below, locked to the exact commit and verified by SHA-256: `master` moves, so
# a branch reference would make the build change without a repository change
# and would silently drop the integrity check.
set(VEILHOOK_ZYDIS_VERSION "5.0.0")
set(VEILHOOK_ZYDIS_REVISION "4dccded0896c210b605fad30e14548870aa27ff3")
set(VEILHOOK_ZYDIS_ARCHIVE_URL
    "https://github.com/zyantific/zydis/archive/${VEILHOOK_ZYDIS_REVISION}.tar.gz")
set(VEILHOOK_ZYDIS_ARCHIVE_SHA256
    "577ca39a22913dfe474782e53830e55c8a1773ff894caba18f6df54785379057")

# Zydis' archive does not contain its Zycore submodule, so Zycore is pinned
# separately to the revision upstream `master` was built against.
set(VEILHOOK_ZYCORE_VERSION "1.5.2")
set(VEILHOOK_ZYCORE_REVISION "958804c4e26e72d40ac328f8a11fe3dd043fb74f")
set(VEILHOOK_ZYCORE_ARCHIVE_URL
    "https://github.com/zyantific/zycore-c/archive/${VEILHOOK_ZYCORE_REVISION}.tar.gz")
set(VEILHOOK_ZYCORE_ARCHIVE_SHA256
    "1063fcedad365de030110f137e910728c20a9c2f74f0288c037d6098474eccc9")

set(VEILHOOK_ZYDIS_SOURCE_DIR "" CACHE PATH
    "Explicit local Zydis ${VEILHOOK_ZYDIS_VERSION} source tree; empty fetches the pinned master archive")
set(VEILHOOK_ZYCORE_SOURCE_DIR "" CACHE PATH
    "Explicit local Zycore ${VEILHOOK_ZYCORE_VERSION} source tree; empty uses the one bundled with a local Zydis tree or fetches the pinned archive")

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

    set(${out_version} "${expected_version}" PARENT_SCOPE)
endfunction()

#------------------------------------------------------------------------------
# Resolve Zydis
#------------------------------------------------------------------------------

set(_veilhook_zydis_dir "")
set(_veilhook_zydis_version "")
set(_veilhook_zydis_origin "")
set(_veilhook_zydis_external FALSE)

if (TARGET Zydis::Zydis)
    # An embedding project already added Zydis. Nothing to fetch, validate or
    # configure; the existing target is consumed as-is.
    set(_veilhook_zydis_origin "provided by the embedding project")
    set(_veilhook_zydis_external TRUE)
elseif (NOT VEILHOOK_ZYDIS_SOURCE_DIR STREQUAL "")
    veilhook_validate_project_version(
        "${VEILHOOK_ZYDIS_SOURCE_DIR}" Zydis "${VEILHOOK_ZYDIS_VERSION}"
        _veilhook_zydis_version)
    set(_veilhook_zydis_dir "${VEILHOOK_ZYDIS_SOURCE_DIR}")
    set(_veilhook_zydis_origin "local override: ${_veilhook_zydis_dir}")
else()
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

#------------------------------------------------------------------------------
# Resolve Zycore (only needed when Zydis is compiled from source)
#
# Exactly one source is selected; Zydis adds it through ZYAN_ZYCORE_PATH.
#------------------------------------------------------------------------------

set(_veilhook_zycore_dir "")
set(_veilhook_zycore_version "")
set(_veilhook_zycore_origin "")

if (NOT _veilhook_zydis_external)
    if (NOT VEILHOOK_ZYCORE_SOURCE_DIR STREQUAL "")
        veilhook_validate_project_version(
            "${VEILHOOK_ZYCORE_SOURCE_DIR}" Zycore "${VEILHOOK_ZYCORE_VERSION}"
            _veilhook_zycore_version)
        set(_veilhook_zycore_dir "${VEILHOOK_ZYCORE_SOURCE_DIR}")
        set(_veilhook_zycore_origin "local override: ${_veilhook_zycore_dir}")
    endif()

    # 1. Zycore bundled with the local Zydis checkout.
    if (_veilhook_zycore_dir STREQUAL "")
        set(_veilhook_bundled_zycore
            "${_veilhook_zydis_dir}/dependencies/zycore")
        if (EXISTS "${_veilhook_bundled_zycore}/CMakeLists.txt")
            set(_veilhook_zycore_dir "${_veilhook_bundled_zycore}")
            veilhook_validate_project_version(
                "${_veilhook_zycore_dir}" Zycore "${VEILHOOK_ZYCORE_VERSION}"
                _veilhook_zycore_version)
            set(_veilhook_zycore_origin
                "bundled with local Zydis: ${_veilhook_zycore_dir}")
        endif()
    endif()

    # 2. Pinned FetchContent archive.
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

if (NOT _veilhook_zydis_external)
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
    set(ZYDIS_FEATURE_SEGMENT OFF CACHE BOOL "Disable unused Zydis segment API" FORCE)
    set(ZYDIS_FEATURE_AVX512 ON CACHE BOOL "Keep EVEX/AVX-512 decoding" FORCE)

    # Zydis must never pull an unpinned system/submodule Zycore on its own: it
    # consumes the resolved source exactly once. Keeping ZYAN_SYSTEM_ZYCORE off
    # also stops its locate_zycore() from falling back to find_package(Zycore).
    set(ZYAN_SYSTEM_ZYCORE OFF CACHE BOOL "Use system Zycore" FORCE)
    set(ZYAN_ZYCORE_PATH "${_veilhook_zycore_dir}" CACHE PATH
        "Validated local Zycore source directory" FORCE)

    # Zycore has no option for its unconditional Doxygen lookup; suppress it
    # only while its project is being configured.
    set(CMAKE_DISABLE_FIND_PACKAGE_Doxygen TRUE)

    add_subdirectory(
        "${_veilhook_zydis_dir}"
        "${CMAKE_BINARY_DIR}/thirdparty/zydis")

    unset(CMAKE_DISABLE_FIND_PACKAGE_Doxygen)
endif()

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

if (NOT _veilhook_zydis_external)
    veilhook_require_static_dependency(Zycore ZYCORE_STATIC_BUILD)
    veilhook_require_static_dependency(Zydis ZYDIS_STATIC_BUILD)

    # Upstream Zydis creates the actual target "Zydis" but no namespaced alias;
    # its installed package exports it under the Zydis:: namespace. Provide the
    # same alias in the build tree so VeilHook can link uniformly.
    if (NOT TARGET Zydis::Zydis)
        add_library(Zydis::Zydis ALIAS Zydis)
    endif()

    # Third-party headers are implementation details consumed only by the
    # backend translation unit; mark them as system headers so warning/tidy
    # policies apply to project code rather than upstream sources (imported
    # targets behave this way by default, but in-tree targets do not).
    set_target_properties(Zydis Zycore PROPERTIES SYSTEM TRUE)
endif()

if (NOT TARGET Zydis::Zydis)
    message(FATAL_ERROR "VeilHook dependency target 'Zydis::Zydis' was not created.")
endif()

#------------------------------------------------------------------------------
# Install the static Zycore package for installed consumers
#
# Zydis adds Zycore with EXCLUDE_FROM_ALL, which suppresses Zycore's own
# install rules. Zydis' installed package calls find_dependency(Zycore), and
# VeilHook's installed static target links Zydis::Zydis, so Zycore's static
# archive, headers and config must be installed next to Zydis. Reproduce that
# package surface here from the already-validated target so an installed
# VeilHook needs no developer build tree.
#------------------------------------------------------------------------------

if (NOT _veilhook_zydis_external)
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

    # Install the static archive and headers directly. The target already
    # belongs to upstream Zycore's export set (registered in its excluded
    # subdirectory), so a second install(EXPORT) would collide with that set.
    install(FILES "$<TARGET_FILE:Zycore>"
        DESTINATION ${CMAKE_INSTALL_LIBDIR})

    install(FILES
        "${CMAKE_BINARY_DIR}/zycore-config.cmake"
        "${CMAKE_BINARY_DIR}/zycore-config-version.cmake"
        "${CMAKE_BINARY_DIR}/zycore-targets.cmake"
        DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/zycore")

    install(DIRECTORY "${_veilhook_zycore_dir}/include/"
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
endif()

message(STATUS "  zydis              : ${_veilhook_zydis_version} (${_veilhook_zydis_origin})")
if (NOT _veilhook_zydis_external)
    message(STATUS "  zycore             : ${_veilhook_zycore_version} (${_veilhook_zycore_origin})")
endif()
