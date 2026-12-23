#==============================================================================
# Zydis / Zycore dependency resolution (Stage 2; ADR-0004).
#
# Zydis is resolved in this order:
#   1. An explicitly supplied local source directory (VEILHOOK_ZYDIS_SOURCE_DIR).
#      A supplied-but-invalid path is a configure error; it never falls back to
#      a different revision.
#   2. An installed package: find_package(zydis CONFIG) picks up a Zydis
#      installed by vcpkg, Conan, a distro package, or a previous
#      `cmake --install` of Zydis 4.1.1.
#   3. CMake FetchContent from the upstream v4.1.1 tag archive, verified by
#      SHA-256.
#
# Zycore is only resolved when Zydis is built from source, in this order:
#   1. An explicitly supplied local source directory (VEILHOOK_ZYCORE_SOURCE_DIR).
#   2. A Zycore tree bundled with the local Zydis checkout
#      (<zydis>/dependencies/zycore).
#   3. An installed package: find_package(Zycore CONFIG).
#   4. CMake FetchContent from the pinned Zycore 1.5.1 archive, verified by
#      SHA-256.
#
# No dependency is vendored in the source tree. Zydis is added exactly once and
# adds the already-resolved Zycore source through ZYAN_ZYCORE_PATH, or consumes
# the installed Zycore package when ZYAN_SYSTEM_ZYCORE is on. Source builds are
# forced to static targets and the resulting target types and static-build
# compile definitions are checked after configuration.
#==============================================================================

include_guard(GLOBAL)

include(FetchContent)
include(CMakePackageConfigHelpers)

# Pinned upstream archives. The revision is part of the URL and the archive
# content is verified by SHA-256.
set(VEILHOOK_ZYDIS_VERSION "4.1.1")
set(VEILHOOK_ZYDIS_TAG "v4.1.1")
set(VEILHOOK_ZYDIS_ARCHIVE_URL
    "https://github.com/zyantific/zydis/archive/refs/tags/${VEILHOOK_ZYDIS_TAG}.tar.gz")
set(VEILHOOK_ZYDIS_ARCHIVE_SHA256
    "45c6d4d499a1cc80780f7834747c637509777c01dca1e98c5e7c0bfaccdb1514")

# Zydis' tag archive does not contain its Zycore submodule, so Zycore is pinned
# separately at the 1.5.1 revision the v4.1.1 release was built against.
set(VEILHOOK_ZYCORE_VERSION "1.5.1")
set(VEILHOOK_ZYCORE_REVISION "53f6d2730d29b7d6399154501bc65c1c89f0b0fd")
set(VEILHOOK_ZYCORE_ARCHIVE_URL
    "https://github.com/zyantific/zycore-c/archive/${VEILHOOK_ZYCORE_REVISION}.tar.gz")
set(VEILHOOK_ZYCORE_ARCHIVE_SHA256
    "20037edf4beb001eb825b99e959afb1949b7a94a1648180bc2995329275496f5")

set(VEILHOOK_ZYDIS_SOURCE_DIR "" CACHE PATH
    "Explicit local Zydis ${VEILHOOK_ZYDIS_VERSION} source tree; empty uses an installed Zydis package or fetches the ${VEILHOOK_ZYDIS_TAG} archive")
set(VEILHOOK_ZYCORE_SOURCE_DIR "" CACHE PATH
    "Explicit local Zycore ${VEILHOOK_ZYCORE_VERSION} source tree; empty uses an installed Zycore package or fetches the pinned archive")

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

#------------------------------------------------------------------------------
# Resolve Zydis
#------------------------------------------------------------------------------

set(_veilhook_zydis_dir "")
set(_veilhook_zydis_version "")
set(_veilhook_zydis_origin "")
set(_veilhook_zydis_external FALSE)
set(_veilhook_zydis_local FALSE)

if (NOT VEILHOOK_ZYDIS_SOURCE_DIR STREQUAL "")
    veilhook_validate_project_version(
        "${VEILHOOK_ZYDIS_SOURCE_DIR}" Zydis "${VEILHOOK_ZYDIS_VERSION}"
        _veilhook_zydis_version)
    set(_veilhook_zydis_dir "${VEILHOOK_ZYDIS_SOURCE_DIR}")
    set(_veilhook_zydis_origin "local override: ${_veilhook_zydis_dir}")
    set(_veilhook_zydis_local TRUE)
else()
    find_package(zydis ${VEILHOOK_ZYDIS_VERSION} CONFIG QUIET)
    if (zydis_FOUND AND TARGET Zydis::Zydis)
        set(_veilhook_zydis_version "${zydis_VERSION}")
        set(_veilhook_zydis_origin
            "installed package: ${zydis_DIR}")
        set(_veilhook_zydis_external TRUE)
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
endif()

#------------------------------------------------------------------------------
# Resolve Zycore (only needed when Zydis is compiled from source)
#
# Exactly one source is selected; Zydis adds it through ZYAN_ZYCORE_PATH.
#------------------------------------------------------------------------------

set(_veilhook_zycore_dir "")
set(_veilhook_zycore_version "")
set(_veilhook_zycore_origin "")
set(_veilhook_zycore_external FALSE)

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

    # 2. Installed Zycore package.
    if (_veilhook_zycore_dir STREQUAL "")
        find_package(Zycore ${VEILHOOK_ZYCORE_VERSION} CONFIG QUIET)
        if (Zycore_FOUND AND TARGET Zycore::Zycore)
            set(_veilhook_zycore_version "${Zycore_VERSION}")
            set(_veilhook_zycore_origin "installed package: ${Zycore_DIR}")
            set(_veilhook_zycore_external TRUE)
        endif()
    endif()

    # 3. Pinned FetchContent archive.
    if (_veilhook_zycore_dir STREQUAL "" AND NOT _veilhook_zycore_external)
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
    set(ZYDIS_FEATURE_AVX512 ON CACHE BOOL "Keep EVEX/AVX-512 decoding" FORCE)

    # Zydis must never pull an unpinned system/submodule Zycore on its own: it
    # either consumes the resolved source below exactly once, or the installed
    # package that was already found.
    if (_veilhook_zycore_external)
        set(ZYAN_SYSTEM_ZYCORE ON CACHE BOOL "Use installed Zycore" FORCE)
        # Drop any explicit path so Zydis keeps its own default (the bundled
        # submodule path), which its locate_zycore() treats as "not set".
        unset(ZYAN_ZYCORE_PATH CACHE)
    else()
        set(ZYAN_SYSTEM_ZYCORE OFF CACHE BOOL "Use system Zycore" FORCE)
        set(ZYAN_ZYCORE_PATH "${_veilhook_zycore_dir}" CACHE PATH
            "Validated local Zycore source directory" FORCE)
    endif()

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
    if (NOT _veilhook_zycore_external)
        veilhook_require_static_dependency(Zycore ZYCORE_STATIC_BUILD)
    endif()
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
    set(_veilhook_zydis_system_targets Zydis)
    if (NOT _veilhook_zycore_external)
        list(APPEND _veilhook_zydis_system_targets Zycore)
    endif()
    set_target_properties(${_veilhook_zydis_system_targets} PROPERTIES SYSTEM TRUE)
endif()

if (NOT TARGET Zydis::Zydis)
    message(FATAL_ERROR "VeilHook dependency target 'Zydis::Zydis' was not created.")
endif()

#------------------------------------------------------------------------------
# Install the static Zycore package for installed consumers
#
# Only needed when Zycore was built from source: Zydis adds it with
# EXCLUDE_FROM_ALL, which suppresses Zycore's own install rules. Zydis'
# installed package calls find_dependency(Zycore), and VeilHook's installed
# static target links Zydis::Zydis, so Zycore's static archive, headers and
# config must be installed next to Zydis. Reproduce that package surface here
# from the already-validated target so an installed VeilHook needs no developer
# build tree. An installed Zycore package is already complete.
#------------------------------------------------------------------------------

if (NOT _veilhook_zydis_external AND NOT _veilhook_zycore_external)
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
