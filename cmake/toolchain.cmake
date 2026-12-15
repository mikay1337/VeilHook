#==============================================================================
# Toolchain, platform and architecture gate for VeilHook Stage 0.
#
# The PRD (§4.1) makes Windows x64 the first and only supported target until
# that target has passed its acceptance criteria. Everything else must fail
# clearly at configure time instead of compiling placeholder code that looks
# implemented (PRD §10.3).
#==============================================================================

include_guard(GLOBAL)

#-------------------------------------------------------------------------------
# Compiler gate
#-------------------------------------------------------------------------------
set(VEILHOOK_COMPILER_MSVC FALSE)
set(VEILHOOK_COMPILER_CLANG_CL FALSE)

if (CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    set(VEILHOOK_COMPILER_MSVC TRUE)
elseif (CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND MSVC)
    # clang-cl reports MSVC=1 because it targets the MSVC ABI.
    set(VEILHOOK_COMPILER_CLANG_CL TRUE)
endif()

if (NOT VEILHOOK_COMPILER_MSVC AND NOT VEILHOOK_COMPILER_CLANG_CL)
    message(FATAL_ERROR
        "VeilHook Stage 0 supports the Windows MSVC ABI toolchains only "
        "(MSVC or clang-cl).\n"
        "Detected compiler: ${CMAKE_CXX_COMPILER_ID} "
        "${CMAKE_CXX_COMPILER_VERSION}.\n"
        "See docs/architecture/overview.md for the support matrix.")
endif()

#-------------------------------------------------------------------------------
# C++23 conformance flags
#
# Flags are per-compiler because clang-cl rejects several MSVC-only switches
# outright ("argument unused during compilation", which /WX escalates to an
# error), and because CMake already supplies -std=c++23 to clang-cl.
#
# /Zc:__cplusplus is required so __cplusplus reports 202400; the compile-time
# tests assert it.
#-------------------------------------------------------------------------------
set(VEILHOOK_CXX_FLAGS
    /Zc:__cplusplus
    /permissive-
    /utf-8
    /EHsc
    /Zc:inline)

if (VEILHOOK_COMPILER_MSVC)
    # MSVC does not expose std::expected under /std:c++23 yet, and needs
    # /Zc:preprocessor for conforming macro expansion in the public headers.
    list(APPEND VEILHOOK_CXX_FLAGS /std:c++latest /Zc:preprocessor)
elseif (VEILHOOK_COMPILER_CLANG_CL)
    # clang-cl gets -std=c++23 from CMAKE_CXX_STANDARD and rejects
    # /std:c++latest and /Zc:preprocessor as unused arguments.
    list(APPEND VEILHOOK_CXX_FLAGS -fno-delayed-template-parsing)
endif()

#-------------------------------------------------------------------------------
# Platform gate
#-------------------------------------------------------------------------------
if (WIN32)
    set(VEILHOOK_PLATFORM "windows")
else()
    set(VEILHOOK_PLATFORM "unsupported")
    set(VEILHOOK_PLATFORM_ERROR
        "VeilHook Stage 0 supports Windows only. Detected system: ${CMAKE_SYSTEM_NAME}.")
endif()

#-------------------------------------------------------------------------------
# Architecture gate
#
# CMAKE_SYSTEM_PROCESSOR is unreliable on Windows (it may report the host
# processor rather than the target), so the compiler's target architecture is
# used instead.
#-------------------------------------------------------------------------------
set(VEILHOOK_ARCH "unsupported")

if (CMAKE_CXX_COMPILER_ARCHITECTURE_ID MATCHES "^(x64|X64|x86_64)$")
    set(VEILHOOK_ARCH "x64")
elseif (CMAKE_CXX_COMPILER_ARCHITECTURE_ID MATCHES "^(x86|X86|i[3-6]86)$")
    set(VEILHOOK_ARCH "x86")
elseif (CMAKE_CXX_COMPILER_ARCHITECTURE_ID MATCHES "^(ARM64|arm64|aarch64)$")
    set(VEILHOOK_ARCH "arm64")
endif()

if (VEILHOOK_ARCH STREQUAL "unsupported")
    string(APPEND VEILHOOK_PLATFORM_ERROR
        "\nVeilHook Stage 0 supports x64 only. Detected architecture: "
        "'${CMAKE_CXX_COMPILER_ARCHITECTURE_ID}'.")
endif()

#-------------------------------------------------------------------------------
# Fully supported configuration
#
# Windows x64 is the only configuration that may ship hooking features. Any
# other combination must fail at configure time unless the developer explicitly
# opts into building the platform-agnostic layers only. This check is based on
# the resolved result rather than on whether an error string was produced, so a
# recognised-but-unsupported architecture (x86, arm64) is rejected too.
#-------------------------------------------------------------------------------
set(VEILHOOK_SUPPORTED_CONFIGURATION FALSE)
if (VEILHOOK_PLATFORM STREQUAL "windows" AND VEILHOOK_ARCH STREQUAL "x64")
    set(VEILHOOK_SUPPORTED_CONFIGURATION TRUE)
endif()

if (NOT VEILHOOK_SUPPORTED_CONFIGURATION)
    if (NOT DEFINED VEILHOOK_PLATFORM_ERROR)
        # string(CONCAT): set() with multiple string arguments would build a
        # semicolon-separated list instead of one message.
        string(CONCAT VEILHOOK_PLATFORM_ERROR
            "VeilHook Stage 0 supports Windows x64 only. Detected target: "
            "${VEILHOOK_PLATFORM} / '${CMAKE_CXX_COMPILER_ARCHITECTURE_ID}'.")
    endif()

    if (VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM)
        message(WARNING
            "${VEILHOOK_PLATFORM_ERROR}\n"
            "VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON: the platform-agnostic "
            "layers may be built, but no hooking feature is supported and no "
            "such configuration may be advertised.")
    else()
        message(FATAL_ERROR
            "${VEILHOOK_PLATFORM_ERROR}\n"
            "Set VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON only to develop the "
            "platform-agnostic layers.")
    endif()
endif()

#-------------------------------------------------------------------------------
# Baseline compile flags as a reusable interface target
#
# Real targets cannot contain '::' in their name, so each reusable target is
# created with a plain name and exported through an alias.
#-------------------------------------------------------------------------------
add_library(veilhook_cxx_flags INTERFACE)
add_library(VeilHook::cxx_flags ALIAS veilhook_cxx_flags)
target_compile_options(veilhook_cxx_flags INTERFACE ${VEILHOOK_CXX_FLAGS})

#-------------------------------------------------------------------------------
# Sanitizer options
#
# A sanitizer is a property of the whole binary, not of one target: MSVC encodes
# the instrumentation in the object's ABI fingerprint, so a library built with
# ASan cannot link against a consumer built without it (LNK2038/LNK1319). The
# flags therefore belong to an interface target that is propagated to
# everything that links VeilHook, not to a target private to the library.
#-------------------------------------------------------------------------------
add_library(veilhook_sanitizers INTERFACE)
add_library(VeilHook::sanitizers ALIAS veilhook_sanitizers)

set(VEILHOOK_SANITIZER_FLAGS)

if (VEILHOOK_ENABLE_ASAN)
    if (NOT (VEILHOOK_COMPILER_MSVC OR VEILHOOK_COMPILER_CLANG_CL))
        message(FATAL_ERROR
            "VEILHOOK_ENABLE_ASAN=ON is only supported for the MSVC ABI "
            "toolchains (MSVC or clang-cl).")
    endif()

    set(VEILHOOK_SANITIZER_FLAGS /fsanitize=address)
    target_compile_options(veilhook_sanitizers INTERFACE ${VEILHOOK_SANITIZER_FLAGS})
    target_link_options(veilhook_sanitizers INTERFACE ${VEILHOOK_SANITIZER_FLAGS})

    # The MSVC ASan runtime (clang_rt.asan_dynamic-x86_64.dll) lives next to the
    # compiler, not next to the produced binaries, so tests cannot start without
    # it on PATH (they fail with 0xc0000135). The path is recorded here and
    # applied to the CTest environment in tests/CMakeLists.txt.
    get_filename_component(VEILHOOK_ASAN_RUNTIME_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
endif()

#-------------------------------------------------------------------------------
# Generated configuration header
#
# The value is normalised to lowercase true/false here. configure_file
# substitutes a CMake variable verbatim, and CMake booleans spell themselves
# TRUE/FALSE, which are not C++ literals.
#-------------------------------------------------------------------------------
if (VEILHOOK_SUPPORTED_CONFIGURATION)
    set(VEILHOOK_SUPPORTED_CONFIGURATION_BOOL true)
else()
    set(VEILHOOK_SUPPORTED_CONFIGURATION_BOOL false)
endif()

configure_file(
    "${PROJECT_SOURCE_DIR}/cmake/VeilHookConfig.hpp.in"
    "${PROJECT_BINARY_DIR}/generated/VeilHook/Config.hpp"
    @ONLY)

add_library(veilhook_config INTERFACE)
add_library(VeilHook::config ALIAS veilhook_config)
target_compile_features(veilhook_config INTERFACE cxx_std_23)
target_include_directories(veilhook_config INTERFACE
    "$<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/generated>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
