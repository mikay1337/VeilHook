cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

#==============================================================================
# Project
#==============================================================================
project(
    VeilHook
    VERSION 1.0.1
    DESCRIPTION "Modern C++23 in-process hooking library"
    LANGUAGES CXX
)

# Version policy: the project version above is the ONLY place a version number
# is written in this repository. Everything else is derived from it at configure
# time:
#   - cmake/VeilHookConfig.hpp.in -> generated VeilHook/Config.hpp (kVersion*)
#   - VeilHookConfigVersion.cmake (write_basic_package_version_file)
#   - CPack package and archive names
#   - the installed CMake package
# Documentation therefore states no literal version; it points here instead
# (see docs/architecture/public-api.md section 5). A release bump edits this one
# line only.

set(VEILHOOK_IS_TOP_LEVEL ${PROJECT_IS_TOP_LEVEL})

#==============================================================================
# Baseline language configuration
#==============================================================================
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

# All runtime artifacts share one directory so a shared-library build can load
# its own DLL without a PATH entry (CTest runs the executables in place).
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# clangd finds the compilation database through a .clangd file next to the
# sources, and its path has to name the build directory of the preset actually
# configured. Generating it here keeps it correct per preset instead of leaving a
# stale hard-coded path in the tree. The output is git-ignored on purpose.
configure_file(
    "${PROJECT_SOURCE_DIR}/.clangd.in"
    "${PROJECT_SOURCE_DIR}/.clangd"
    @ONLY)

#==============================================================================
# Options
#==============================================================================
option(VEILHOOK_BUILD_TESTS
    "Build the VeilHook test suite"
    ${VEILHOOK_IS_TOP_LEVEL})

option(VEILHOOK_BUILD_EXAMPLES
    "Build the VeilHook examples (supported configuration only)"
    ${VEILHOOK_IS_TOP_LEVEL})

option(VEILHOOK_BUILD_BENCHMARKS
    "Build the VeilHook benchmark executable (supported configuration only)"
    ${VEILHOOK_IS_TOP_LEVEL})

option(VEILHOOK_BUILD_SHARED
    "Build VeilHook as a shared library instead of a static library"
    OFF)

option(VEILHOOK_WARNINGS_AS_ERRORS
    "Treat project warnings as errors"
    ON)

option(VEILHOOK_ENABLE_ASAN
    "Build with AddressSanitizer (MSVC/clang-cl only)"
    OFF)

option(VEILHOOK_ENABLE_CLANG_TIDY
    "Run clang-tidy on project sources during the build"
    OFF)

option(VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM
    "Configure on platforms/architectures that VeilHook does not support yet"
    OFF)

#==============================================================================
# Toolchain, platform and architecture gate
#==============================================================================
include(cmake/toolchain.cmake)

#==============================================================================
# Warning policy
#==============================================================================
include(cmake/warnings.cmake)

#==============================================================================
# Dependencies
#
# Zydis is the Stage 2 x86/x64 decoder backend (PRD §10.4, ADR-0004). It is
# linked PRIVATE to the library target and included only by the backend
# translation unit, so Zydis headers and types never become part of the public
# or internal project interface (ADR-0004 §A.2).
#
# Dependency policy: use an installed Zydis 4.1.1 package when one is present
# (find_package), otherwise fetch the pinned Zydis 4.1.1 / Zycore 1.5.1
# archives with CMake FetchContent. No dependency is vendored in this
# repository; no vcpkg manifest or toolchain file is required. Both libraries
# are built as static targets when they are fetched. See cmake/zydis.cmake for
# the validation and target checks.
#==============================================================================
if (VEILHOOK_SUPPORTED_CONFIGURATION)
    include(cmake/zydis.cmake)
    # AsmJit is the Stage 8 x86/x64 code-generation backend (PRD §6.5,
    # ADR-0015): the public CodeBuilder derives from
    # asmjit::x86::Assembler, so AsmJit is a PUBLIC, installed dependency.
    # Its headers reach consumers; the installed package finds its exported
    # asmjit::asmjit target with find_dependency(asmjit CONFIG).
    include(cmake/asmjit.cmake)
endif()

#==============================================================================
# Library target
#==============================================================================
set(VEILHOOK_SOURCES
    src/breakpoint/BreakpointRegistry.cpp
    src/codegen/AsmJitCodeBuilder.cpp
    src/error.cpp
    src/hook/HookRegistry.cpp
    src/instruction/decoder/PlatformDecoder.cpp
    src/instruction/relocation/CodeValidation.cpp
    src/instruction/relocation/PlatformRelocation.cpp
    src/memory/PlatformMemory.cpp
    src/patch/PageTrap.cpp
    src/patch/PatchTransaction.cpp
    src/platform.cpp
    src/synchronization/PlatformThreadCoordinator.cpp
    src/synchronization/ThreadCoordinator.cpp
    src/trampoline/Trampoline.cpp
    src/version.cpp
)

# The Win32 memory backend, the x64 relocation backend and the Win32 thread
# coordinator are only compiled for the supported configuration. Other opt-in
# configurations get UnsupportedMemoryOperations from PlatformMemory.cpp, a
# PlatformRelocation factory that fails with UnsupportedCapability instead of
# an unused backend that appears implemented, and an
# UnsupportedThreadCoordinator from PlatformThreadCoordinator.cpp. The Zydis
# decoder backend follows the same rule: opt-in configurations get
# UnsupportedInstructionDecoder from PlatformDecoder.cpp.
if (VEILHOOK_SUPPORTED_CONFIGURATION)
    list(APPEND VEILHOOK_SOURCES
        src/instruction/relocation/X64Relocation.cpp
        src/platform/windows/Win32Memory.cpp
        src/platform/windows/Win32HardwareBreakpoint.cpp
        src/platform/windows/Win32PageTrap.cpp
        src/platform/windows/Win32SoftwareBreakpoint.cpp
        src/platform/windows/Win32ThreadCoordinator.cpp
        src/platform/windows/x64/ZydisDecoder.cpp)
else ()
    list(APPEND VEILHOOK_SOURCES
        src/platform/UnsupportedHardwareBreakpoint.cpp
        src/platform/UnsupportedSoftwareBreakpoint.cpp)
endif()

set(VEILHOOK_PUBLIC_HEADERS
    include/VeilHook/VeilHook.hpp
    include/VeilHook/Breakpoint.hpp
    include/VeilHook/CodeBuilder.hpp
    include/VeilHook/Error.hpp
    include/VeilHook/Export.hpp
    include/VeilHook/Hook.hpp
    include/VeilHook/Platform.hpp
    include/VeilHook/RegisterContext.hpp
    include/VeilHook/Version.hpp
)

if (VEILHOOK_BUILD_SHARED)
    add_library(VeilHook SHARED ${VEILHOOK_SOURCES})
    target_compile_definitions(VeilHook
        PUBLIC  VEILHOOK_SHARED
        PRIVATE VEILHOOK_EXPORTS)
else()
    add_library(VeilHook STATIC ${VEILHOOK_SOURCES})
endif()

add_library(VeilHook::VeilHook ALIAS VeilHook)

target_sources(VeilHook
    PUBLIC
        FILE_SET public_headers
        TYPE HEADERS
        BASE_DIRS include
        FILES ${VEILHOOK_PUBLIC_HEADERS})

target_include_directories(VeilHook
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src)

target_compile_features(VeilHook PUBLIC cxx_std_23)
target_link_libraries(VeilHook
    PUBLIC  VeilHook::config VeilHook::sanitizers
    PRIVATE VeilHook::cxx_flags VeilHook::warnings)

if (VEILHOOK_SUPPORTED_CONFIGURATION)
    target_link_libraries(VeilHook PRIVATE $<BUILD_INTERFACE:Zydis::Zydis>)
    # AsmJit (Stage 8 codegen, ADR-0015) is public: CodeBuilder derives from
    # asmjit::x86::Assembler, so consumers need its headers and library. In
    # the build tree link the build target directly; in the install interface
    # name the package target exported by AsmJit's own install rules
    # (asmjit::asmjit), found by VeilHookConfig.cmake via
    # find_dependency(asmjit CONFIG). This applies to both static and shared
    # builds: callback code compiles against AsmJit on the consumer side.
    target_link_libraries(VeilHook PUBLIC
        $<BUILD_INTERFACE:asmjit::asmjit>
        $<INSTALL_INTERFACE:asmjit::asmjit>)
    # ASan is a whole-binary property (cmake/toolchain.cmake): the sanitizer
    # interface (PUBLIC on VeilHook) instruments every consumer but not the
    # AsmJit archive, whose ABI fingerprint then mismatches (LNK2038 on
    # annotate_string/vector/optional). Propagate the same flags to AsmJit's
    # own objects so the archives agree.
    if (VEILHOOK_ENABLE_ASAN)
        if (TARGET asmjit)
            target_compile_options(asmjit PRIVATE ${VEILHOOK_SANITIZER_FLAGS})
            target_link_options(asmjit PRIVATE ${VEILHOOK_SANITIZER_FLAGS})
        else()
            # An installed AsmJit is already compiled; its ABI fingerprint must
            # match the instrumented VeilHook objects. An ASan build therefore
            # requires either a source tree or an ASan-built AsmJit package.
            message(STATUS
                "  asan              : using installed AsmJit; ensure it was "
                "built with the same sanitizer flags")
        endif()
    endif()
    # A static VeilHook archive does not absorb the Zydis archive: consumers of
    # an installed static build must link Zydis too. Keep the build-tree target
    # in the build interface and name the installed Zydis::Zydis package target
    # in the install interface (found by VeilHookConfig.cmake). A shared
    # VeilHook embeds Zydis and needs no install-interface dependency.
    if (NOT VEILHOOK_BUILD_SHARED)
        target_link_libraries(VeilHook INTERFACE
            $<INSTALL_INTERFACE:$<LINK_ONLY:Zydis::Zydis>>)
    endif()
endif()

#==============================================================================
# Header self-containment checks
#==============================================================================
include(cmake/header-checks.cmake)

#==============================================================================
# Tests
#==============================================================================
if (VEILHOOK_BUILD_TESTS)
    enable_testing()
    include(cmake/snitch.cmake)
endif()

if (VEILHOOK_BUILD_EXAMPLES AND VEILHOOK_SUPPORTED_CONFIGURATION)
    add_subdirectory(examples)
elseif (VEILHOOK_BUILD_EXAMPLES)
    message(STATUS "examples          : disabled (unsupported configuration)")
endif()

if (VEILHOOK_BUILD_BENCHMARKS AND VEILHOOK_SUPPORTED_CONFIGURATION)
    add_subdirectory(benchmarks)
elseif (VEILHOOK_BUILD_BENCHMARKS)
    message(STATUS "benchmarks        : disabled (unsupported configuration)")
endif()

if (VEILHOOK_BUILD_TESTS)
    add_subdirectory(tests)
endif()

#==============================================================================
# Installation
#==============================================================================
install(TARGETS VeilHook
        veilhook_config veilhook_cxx_flags veilhook_warnings veilhook_sanitizers
    EXPORT VeilHookTargets
    FILE_SET public_headers DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# The generated configuration header is part of the installed surface.
install(FILES "${PROJECT_BINARY_DIR}/generated/VeilHook/Config.hpp"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/VeilHook)

install(EXPORT VeilHookTargets
    NAMESPACE VeilHook::
    FILE VeilHookTargets.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/VeilHook)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/VeilHookConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)

configure_package_config_file(
    cmake/VeilHookConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/VeilHookConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/VeilHook)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/VeilHookConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/VeilHookConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/VeilHook)

# License, notices, README and Markdown documentation ship with the install
# tree and therefore with CPack archives (ADR-0017 §2.1-§2.2).
install(FILES
    "${PROJECT_SOURCE_DIR}/LICENSE"
    "${PROJECT_SOURCE_DIR}/THIRD_PARTY_NOTICES.md"
    "${PROJECT_SOURCE_DIR}/README.md"
    DESTINATION "${CMAKE_INSTALL_DOCDIR}")
install(DIRECTORY "${PROJECT_SOURCE_DIR}/docs/"
    DESTINATION "${CMAKE_INSTALL_DOCDIR}"
    FILES_MATCHING PATTERN "*.md")

#==============================================================================
# Stage summary and packaging
#==============================================================================
if (VEILHOOK_BUILD_SHARED)
    set(VEILHOOK_LIBRARY_KIND "shared")
else()
    set(VEILHOOK_LIBRARY_KIND "static")
endif()

if (VEILHOOK_IS_TOP_LEVEL)
    set(_veilhook_package_build_type "${CMAKE_BUILD_TYPE}")
    if (_veilhook_package_build_type STREQUAL "")
        set(_veilhook_package_build_type "unspecified")
    endif()
    string(TOLOWER "${_veilhook_package_build_type}" _veilhook_package_build_type)

    set(CPACK_PACKAGE_NAME "VeilHook")
    set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
        "Modern C++23 in-process hooking library (Windows x64)")
    set(CPACK_PACKAGE_VENDOR "VeilHook")
    set(CPACK_RESOURCE_FILE_LICENSE "${PROJECT_SOURCE_DIR}/LICENSE")
    set(CPACK_PACKAGE_FILE_NAME
        "VeilHook-${PROJECT_VERSION}-windows-x64-${VEILHOOK_LIBRARY_KIND}-${_veilhook_package_build_type}")
    set(CPACK_PACKAGE_DIRECTORY "${CMAKE_BINARY_DIR}/package")
    set(CPACK_GENERATOR "ZIP")
    include(CPack)
endif()

message(STATUS "")
message(STATUS "VeilHook ${PROJECT_VERSION} -- Windows x64 release")
message(STATUS "  compiler          : ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  system / arch     : ${CMAKE_SYSTEM_NAME} / ${CMAKE_CXX_COMPILER_ARCHITECTURE_ID}")
message(STATUS "  veiled target     : ${VEILHOOK_PLATFORM} / ${VEILHOOK_ARCH}")
message(STATUS "  fully supported   : ${VEILHOOK_SUPPORTED_CONFIGURATION}")
message(STATUS "  library kind      : ${VEILHOOK_LIBRARY_KIND}")
message(STATUS "  tests             : ${VEILHOOK_BUILD_TESTS}")
message(STATUS "  examples          : ${VEILHOOK_BUILD_EXAMPLES}")
message(STATUS "  benchmarks        : ${VEILHOOK_BUILD_BENCHMARKS}")
message(STATUS "  warnings as errors: ${VEILHOOK_WARNINGS_AS_ERRORS}")
message(STATUS "  asan              : ${VEILHOOK_ENABLE_ASAN}")
message(STATUS "")
