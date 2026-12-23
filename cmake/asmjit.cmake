#==============================================================================
# AsmJit dependency resolution (Stage 8; ADR-0015).
#
# Resolution order:
#   1. An explicitly supplied local source directory (VEILHOOK_ASMJIT_SOURCE_DIR).
#      A supplied-but-invalid path is a configure error; it never falls back to
#      a different revision.
#   2. An installed package: find_package(asmjit CONFIG) picks up the
#      `asmjit::asmjit` target exported by an AsmJit install (vcpkg, Conan, a
#      distro package, or a previous `cmake --install`).
#   3. CMake FetchContent from the mikay1337/asmjit fork, pinned to the
#      AsmJit 1.25.0 commit and verified by SHA-256. The fetched tree is
#      patched to unseal `x86::Assembler` (see the patch script below).
#
# No AsmJit source is vendored in this repository. Since ADR-0015 the public
# CodeBuilder derives from asmjit::x86::Assembler, so AsmJit is a PUBLIC,
# installed dependency: source builds enable its install rules
# (ASMJIT_NO_INSTALL=OFF) and the installed VeilHook package finds it with
# find_dependency(asmjit CONFIG). Only the x86/x64 backend is built
# (ASMJIT_NO_AARCH64=ON); the JIT runtime is not used (no Callee/JitRuntime).
#==============================================================================

include_guard(GLOBAL)

include(FetchContent)

# Pinned source. The revision is part of the URL and the archive content is
# verified by SHA-256 (the c5e044a tree is AsmJit 1.25.0 and is identical to
# the upstream master archive of the same commit).
set(VEILHOOK_ASMJIT_VERSION "1.25.0")
set(VEILHOOK_ASMJIT_REVISION "c5e044a02494a0f01c2399940b7cd50e59880d67")
set(VEILHOOK_ASMJIT_ARCHIVE_URL
    "https://github.com/mikay1337/asmjit/archive/${VEILHOOK_ASMJIT_REVISION}.tar.gz")
set(VEILHOOK_ASMJIT_ARCHIVE_SHA256
    "8d170bc40b5c8808ef3ebfa404e15b15f94c454f1ee4f25e4c8d9e2d9ac0fea2")

set(VEILHOOK_ASMJIT_SOURCE_DIR "" CACHE PATH
    "Explicit local AsmJit ${VEILHOOK_ASMJIT_VERSION} source tree; empty uses an installed asmjit package or fetches the pinned archive")

# AsmJit 1.25 seals `x86::Assembler` (`class ... Assembler final`), which is
# incompatible with the public CodeBuilder deriving from it (ADR-0015). The
# fetched archive is patched in place; an explicit local source tree is only
# checked, never modified.
set(VEILHOOK_ASMJIT_PATCH_SCRIPT
    "${CMAKE_CURRENT_LIST_DIR}/asmjit-1.25-allow-inheritance.cmake")

#------------------------------------------------------------------------------
# Version inspection for an installed package
#
# Upstream AsmJit installs no config-version file, so the version is read from
# the header exposed by the imported target instead.
#------------------------------------------------------------------------------

function(veilhook_asmjit_installed_version target out_version)
    get_target_property(_includes "${target}" INTERFACE_INCLUDE_DIRECTORIES)
    set(_found "")
    foreach(_dir IN LISTS _includes)
        foreach(_header "asmjit/core/build_defs.h" "asmjit/core/api-config.h")
            if (NOT _found AND EXISTS "${_dir}/${_header}")
                file(READ "${_dir}/${_header}" _contents)
                string(REGEX MATCH
                    "ASMJIT_LIBRARY_VERSION[ \t]+ASMJIT_LIBRARY_MAKE_VERSION\\(([0-9]+), ([0-9]+), ([0-9]+)\\)"
                    _match "${_contents}")
                if (NOT _match STREQUAL "")
                    set(_found "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}.${CMAKE_MATCH_3}")
                endif()
            endif()
        endforeach()
    endforeach()
    set(${out_version} "${_found}" PARENT_SCOPE)
endfunction()

# An installed AsmJit ships its headers, and VeilHook's public CodeBuilder
# derives from asmjit::x86::Assembler (ADR-0015). A package built from sealed
# 1.25 sources cannot be consumed: the consumer's own CodeBuilder would hit
# the C3246 that the source patch prevents. Reject it here with the cause.
function(veilhook_asmjit_require_inheritable target)
    get_target_property(_includes "${target}" INTERFACE_INCLUDE_DIRECTORIES)
    foreach(_dir IN LISTS _includes)
        set(_header "${_dir}/asmjit/x86/x86_assembler.h")
        if (EXISTS "${_header}")
            file(READ "${_header}" _assembler)
            if (_assembler MATCHES "class ASMJIT_VIRTAPI Assembler final")
                message(FATAL_ERROR
                    "VeilHook dependency AsmJit: the installed package at "
                    "'${asmjit_DIR}' seals asmjit::x86::Assembler as 'final', "
                    "but the public CodeBuilder derives from it (ADR-0015).\n"
                    "Install an AsmJit built from the patched source:\n"
                    "  cmake -DASMJIT_DIR=<asmjit source> "
                    "-P ${VEILHOOK_ASMJIT_PATCH_SCRIPT}\n"
                    "then rebuild and install AsmJit, or point "
                    "VEILHOOK_ASMJIT_SOURCE_DIR at a patched source tree.")
            endif()
        endif()
    endforeach()
endfunction()

#------------------------------------------------------------------------------
# Resolve AsmJit source
#------------------------------------------------------------------------------

set(_veilhook_asmjit_dir "")
set(_veilhook_asmjit_version "")
set(_veilhook_asmjit_origin "")
set(_veilhook_asmjit_external FALSE)

if (NOT VEILHOOK_ASMJIT_SOURCE_DIR STREQUAL "")
    if (NOT EXISTS "${VEILHOOK_ASMJIT_SOURCE_DIR}/CMakeLists.txt")
        message(FATAL_ERROR
            "VeilHook dependency AsmJit: local source "
            "'${VEILHOOK_ASMJIT_SOURCE_DIR}' is incomplete "
            "(${VEILHOOK_ASMJIT_SOURCE_DIR}/CMakeLists.txt is missing).")
    endif()
    set(_veilhook_asmjit_dir "${VEILHOOK_ASMJIT_SOURCE_DIR}")
    set(_veilhook_asmjit_version "${VEILHOOK_ASMJIT_VERSION}")
    set(_veilhook_asmjit_origin "local override: ${_veilhook_asmjit_dir}")
else()
    find_package(asmjit CONFIG QUIET)
    if (asmjit_FOUND AND TARGET asmjit::asmjit)
        get_target_property(_type asmjit::asmjit TYPE)
        if (_type STREQUAL "SHARED_LIBRARY")
            message(FATAL_ERROR
                "VeilHook dependency AsmJit: the installed package at "
                "'${asmjit_DIR}' provides a SHARED_LIBRARY. Shared third-party "
                "libraries are not supported; install a static AsmJit "
                "(ASMJIT_STATIC=ON) or point VEILHOOK_ASMJIT_SOURCE_DIR at a "
                "source tree.")
        endif()
        veilhook_asmjit_require_inheritable(asmjit::asmjit)
        veilhook_asmjit_installed_version(asmjit::asmjit _installed_version)
        set(_veilhook_asmjit_version "${_installed_version}")
        set(_veilhook_asmjit_origin "installed package: ${asmjit_DIR}")
        set(_veilhook_asmjit_external TRUE)
    else()
        # SOURCE_SUBDIR points at a directory without CMakeLists.txt so
        # FetchContent_MakeAvailable only populates the source tree. The
        # dependency is added explicitly below.
        FetchContent_Declare(veilhook_asmjit
            URL "${VEILHOOK_ASMJIT_ARCHIVE_URL}"
            URL_HASH "SHA256=${VEILHOOK_ASMJIT_ARCHIVE_SHA256}"
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
            SOURCE_SUBDIR "cmake/no-project"
            PATCH_COMMAND
                "${CMAKE_COMMAND}" -DASMJIT_DIR=<SOURCE_DIR>
                -P "${VEILHOOK_ASMJIT_PATCH_SCRIPT}")
        FetchContent_MakeAvailable(veilhook_asmjit)
        FetchContent_GetProperties(veilhook_asmjit)
        if (NOT DEFINED veilhook_asmjit_SOURCE_DIR)
            message(FATAL_ERROR
                "VeilHook dependency AsmJit: FetchContent did not provide a "
                "source directory.")
        endif()
        set(_veilhook_asmjit_dir "${veilhook_asmjit_SOURCE_DIR}")
        set(_veilhook_asmjit_version "${VEILHOOK_ASMJIT_VERSION}")
        set(_veilhook_asmjit_origin
            "FetchContent ${VEILHOOK_ASMJIT_ARCHIVE_URL} (SHA-256 verified)")
    endif()
endif()

# Verify the version the source tree declares. The macro lives in
# asmjit/core/build_defs.h (1.19+) or asmjit/core/api-config.h (1.18), under
# either the 1.19+ tree layout or the 1.18 `src/` layout, as
# ASMJIT_LIBRARY_MAKE_VERSION(major, minor, patch); a mismatch means the local
# tree is not the pinned revision -- refuse rather than silently substitute.
if (NOT _veilhook_asmjit_external)
    string(REPLACE "." ", " _veilhook_asmjit_ver_regex "${VEILHOOK_ASMJIT_VERSION}")
    set(_veilhook_asmjit_ver_match "")
    foreach(_header
            "asmjit/core/build_defs.h"
            "asmjit/core/api-config.h"
            "src/asmjit/core/build_defs.h"
            "src/asmjit/core/api-config.h")
        if (EXISTS "${_veilhook_asmjit_dir}/${_header}")
            file(READ "${_veilhook_asmjit_dir}/${_header}" _asmjit_version_header)
            string(REGEX MATCH
                "ASMJIT_LIBRARY_MAKE_VERSION\\(${_veilhook_asmjit_ver_regex}\\)"
                _veilhook_asmjit_ver_match "${_asmjit_version_header}")
            if (NOT _veilhook_asmjit_ver_match STREQUAL "")
                break()
            endif()
        endif()
    endforeach()
    if (NOT _veilhook_asmjit_ver_match STREQUAL "")
        # Version confirmed.
    elseif (DEFINED _asmjit_version_header)
        message(FATAL_ERROR
            "VeilHook dependency AsmJit: local source '${_veilhook_asmjit_dir}' "
            "does not declare version ${VEILHOOK_ASMJIT_VERSION} "
            "(ASMJIT_LIBRARY_MAKE_VERSION(${VEILHOOK_ASMJIT_VERSION})); refusing "
            "to silently substitute a different revision.")
    endif()

    # The public CodeBuilder derives from asmjit::x86::Assembler (ADR-0015),
    # which AsmJit 1.25 marks `final`. A source tree that is not patched
    # produces a confusing C3246 in project code, so fail here with the cause.
    set(_veilhook_asmjit_assembler_header "")
    foreach(_header
            "asmjit/x86/x86_assembler.h"
            "src/asmjit/x86/x86assembler.h")
        if (EXISTS "${_veilhook_asmjit_dir}/${_header}")
            set(_veilhook_asmjit_assembler_header
                "${_veilhook_asmjit_dir}/${_header}")
            break()
        endif()
    endforeach()
    if (_veilhook_asmjit_assembler_header STREQUAL "")
        message(FATAL_ERROR
            "VeilHook dependency AsmJit: no x86 assembler header found under "
            "'${_veilhook_asmjit_dir}'; the source layout is not a supported "
            "AsmJit ${VEILHOOK_ASMJIT_VERSION} tree.")
    endif()
    file(READ "${_veilhook_asmjit_assembler_header}" _veilhook_asmjit_assembler)
    if (_veilhook_asmjit_assembler MATCHES "class ASMJIT_VIRTAPI Assembler final")
        message(FATAL_ERROR
            "VeilHook dependency AsmJit: '${_veilhook_asmjit_dir}' seals "
            "asmjit::x86::Assembler as 'final', but the public CodeBuilder "
            "derives from it (ADR-0015).\n"
            "Apply the repository patch to the source tree:\n"
            "  cmake -DASMJIT_DIR=${_veilhook_asmjit_dir} "
            "-P ${VEILHOOK_ASMJIT_PATCH_SCRIPT}\n"
            "or point VEILHOOK_ASMJIT_SOURCE_DIR at an already-patched "
            "AsmJit ${VEILHOOK_ASMJIT_VERSION} tree.")
    endif()
endif()

#------------------------------------------------------------------------------
# Static build configuration (source builds only)
#
# Only dependency-specific options are set. BUILD_SHARED_LIBS is deliberately
# untouched so VeilHook's own static/shared choice is not affected.
#------------------------------------------------------------------------------

if (NOT _veilhook_asmjit_external)
    set(ASMJIT_TEST OFF CACHE BOOL "Build 'asmjit' tests" FORCE)
    set(ASMJIT_STATIC ON CACHE BOOL "Build 'asmjit' library as static" FORCE)
    # ASMJIT_EMBED must stay OFF: with it ON AsmJit compiles its sources without
    # creating any target. OFF yields the STATIC target guarded by
    # veilhook_require_static_asmjit below. AsmJit is built STATIC and PUBLIC
    # (ADR-0015): its install rules (ASMJIT_NO_INSTALL=OFF below) export
    # asmjit::asmjit alongside VeilHook's package.
    set(ASMJIT_EMBED FALSE CACHE BOOL "Embed 'asmjit' library (no targets)" FORCE)
    set(ASMJIT_NO_AARCH64 ON CACHE BOOL "Disable AArch64 backend" FORCE)
    # AsmJit >= 1.19 skips install support unless this cache entry exists.
    set(ASMJIT_NO_INSTALL OFF CACHE BOOL "Install AsmJit (public dependency, ADR-0015)" FORCE)

    add_subdirectory(
        "${_veilhook_asmjit_dir}"
        "${CMAKE_BINARY_DIR}/thirdparty/asmjit")
endif()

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

if (NOT _veilhook_asmjit_external)
    veilhook_require_static_asmjit(asmjit ASMJIT_STATIC)

    # The AsmJit headers are part of the public interface (the public
    # CodeBuilder derives from asmjit::x86::Assembler). Marking the target
    # SYSTEM keeps warning/tidy policies applied to project code rather than
    # upstream sources while still propagating the include directories to
    # consumers.
    set_target_properties(asmjit PROPERTIES SYSTEM TRUE)
endif()

if (NOT TARGET asmjit::asmjit)
    message(FATAL_ERROR "VeilHook dependency target 'asmjit::asmjit' was not created.")
endif()

if (_veilhook_asmjit_external)
    if (_veilhook_asmjit_version STREQUAL "")
        message(WARNING
            "VeilHook dependency AsmJit: could not read the version of the "
            "installed package at '${asmjit_DIR}'. VeilHook is tested against "
            "AsmJit ${VEILHOOK_ASMJIT_VERSION}; the public CodeBuilder exposes "
            "AsmJit types, so a mismatch breaks consumers.")
    elseif (NOT _veilhook_asmjit_version STREQUAL VEILHOOK_ASMJIT_VERSION)
        message(WARNING
            "VeilHook dependency AsmJit: the installed package at "
            "'${asmjit_DIR}' is version ${_veilhook_asmjit_version}, but "
            "VeilHook is tested against ${VEILHOOK_ASMJIT_VERSION}. The public "
            "CodeBuilder exposes AsmJit types to consumers, so the installed "
            "version must match the one consumers use. Set "
            "VEILHOOK_ASMJIT_SOURCE_DIR or install AsmJit "
            "${VEILHOOK_ASMJIT_VERSION} to silence this warning.")
    endif()
endif()

if (_veilhook_asmjit_version STREQUAL "")
    message(STATUS "  asmjit             : (${_veilhook_asmjit_origin})")
else()
    message(STATUS "  asmjit             : ${_veilhook_asmjit_version} (${_veilhook_asmjit_origin})")
endif()
