cmake_minimum_required(VERSION 3.28 FATAL_ERROR)

#==============================================================================
# Project
#==============================================================================
project(
    VeilHook
    VERSION 0.1.0
    DESCRIPTION "Modern C++23 in-process hooking library"
    LANGUAGES CXX
)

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
# The dependency comes from the vcpkg manifest. Configuring without vcpkg
# (for example the msvc-x64-no-vcpkg preset) cannot build Stage 2 and fails
# here with an explicit message instead of producing a placeholder decoder.
#==============================================================================
if (VEILHOOK_SUPPORTED_CONFIGURATION)
    find_package(zydis CONFIG QUIET)
    if (NOT zydis_FOUND)
        message(FATAL_ERROR
            "VeilHook Stage 2 requires the Zydis decoder from the vcpkg "
            "manifest, but the zydis CMake package was not found.\n"
            "Configure with the vcpkg toolchain (cmake --preset "
            "msvc-x64-debug and the other vcpkg presets) or point "
            "CMAKE_PREFIX_PATH at a Zydis 4.1.1 installation.\n"
            "Stage 2 no longer supports the msvc-x64-no-vcpkg preset: it "
            "cannot silently fall back to a placeholder decoder.")
    endif()
endif()

#==============================================================================
# Library target
#==============================================================================
set(VEILHOOK_SOURCES
    src/error.cpp
    src/instruction/decoder/PlatformDecoder.cpp
    src/memory/PlatformMemory.cpp
    src/platform.cpp
    src/version.cpp
)

# The Win32 memory backend is only compiled for the supported configuration.
# Other opt-in configurations get UnsupportedMemoryOperations from
# PlatformMemory.cpp instead of an unused backend that appears implemented.
# The Zydis decoder backend follows the same rule: opt-in configurations get
# UnsupportedInstructionDecoder from PlatformDecoder.cpp.
if (VEILHOOK_SUPPORTED_CONFIGURATION)
    list(APPEND VEILHOOK_SOURCES
        src/platform/windows/Win32Memory.cpp
        src/platform/windows/x64/ZydisDecoder.cpp)
endif()

set(VEILHOOK_PUBLIC_HEADERS
    include/VeilHook/VeilHook.hpp
    include/VeilHook/Error.hpp
    include/VeilHook/Export.hpp
    include/VeilHook/Platform.hpp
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
    target_link_libraries(VeilHook PRIVATE Zydis::Zydis)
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

#==============================================================================
# Stage summary
#==============================================================================
if (VEILHOOK_BUILD_SHARED)
    set(VEILHOOK_LIBRARY_KIND "shared")
else()
    set(VEILHOOK_LIBRARY_KIND "static")
endif()

message(STATUS "")
message(STATUS "VeilHook ${PROJECT_VERSION} -- Stage 0 foundation")
message(STATUS "  compiler          : ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  system / arch     : ${CMAKE_SYSTEM_NAME} / ${CMAKE_CXX_COMPILER_ARCHITECTURE_ID}")
message(STATUS "  veiled target     : ${VEILHOOK_PLATFORM} / ${VEILHOOK_ARCH}")
message(STATUS "  fully supported   : ${VEILHOOK_SUPPORTED_CONFIGURATION}")
message(STATUS "  library kind      : ${VEILHOOK_LIBRARY_KIND}")
message(STATUS "  tests             : ${VEILHOOK_BUILD_TESTS}")
message(STATUS "  warnings as errors: ${VEILHOOK_WARNINGS_AS_ERRORS}")
message(STATUS "  asan              : ${VEILHOOK_ENABLE_ASAN}")
message(STATUS "")
