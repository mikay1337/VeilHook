#ifndef VEILHOOK_PLATFORM_HPP
#define VEILHOOK_PLATFORM_HPP

//==============================================================================
// Platform, architecture and capability model (PRD §4.2, §10.3).
//
// Platform and architecture are deliberately separate concepts. ARM64 Windows
// and ARM64 Linux share an instruction set but not operating system behaviour,
// so neither value is ever derived from the other.
//
// A capability that is not implemented must be reported as unavailable. Stub
// implementations that appear functional are forbidden by the PRD.
//==============================================================================

#include <cstdint>
#include <string_view>

#include "VeilHook/Export.hpp"

namespace VeilHook
{

//------------------------------------------------------------------------------
// Platform
//------------------------------------------------------------------------------
enum class Platform : std::uint8_t
{
  Unknown = 0,
  Windows,
  Linux,
  Android,
  MacOS,
};

//------------------------------------------------------------------------------
// Architecture
//------------------------------------------------------------------------------
enum class Architecture : std::uint8_t
{
  Unknown = 0,
  X86,
  X64,
  Arm32,
  Arm64,
};

//------------------------------------------------------------------------------
// Abi
//
// A calling convention family, not a per-function signature. Function-level
// signature compatibility is validated by the hook builder, not here.
//------------------------------------------------------------------------------
enum class Abi : std::uint8_t
{
  Unknown = 0,
  Win64,      // Microsoft x64 calling convention
  SysVAmd64,  // System V AMD64 calling convention
  Aapcs64,    // ARM64 AAPCS64
};

//------------------------------------------------------------------------------
// Capability
//
// One bit per feature. Reported by the platform backend that is compiled in, so
// an unimplemented feature is a compile-time false, never a runtime surprise
// disguised as success.
//------------------------------------------------------------------------------
// NOLINTNEXTLINE(performance-enum-size)  // fixed 64-bit mask (ADR-0011)
enum class Capability : std::uint64_t
{
  None = 0,

  // Memory
  QueryMemory = 1ULL << 0,
  ChangeProtection = 1ULL << 1,
  ExecutableAllocation = 1ULL << 2,
  NearAllocation = 1ULL << 3,
  FlushInstructionCache = 1ULL << 4,

  // Instructions
  InstructionDecoding = 1ULL << 8,
  InstructionRelocation = 1ULL << 9,

  // Patching
  InlineColdPatch = 1ULL << 16,
  PageTrapPatching = 1ULL << 19,
  ThreadCoordination = 1ULL << 18,

  // Deprecated Stage 7 alias (ADR-0013 §9): the former patch-above
  // capability bit 17 has been superseded by PageTrapPatching; it is
  // never advertised.
  InlineHotPatch = 0,

  // Interception kinds
  FunctionHook = 1ULL << 24,
  MidHook = 1ULL << 25,
  RegisterContext = 1ULL << 26,
  SoftwareBreakpoint = 1ULL << 27,
  HardwareBreakpoint = 1ULL << 28,
  GeneratedCode = 1ULL << 29,

  // Bits 40-63 are reserved.
};

VEILHOOK_NODISCARD constexpr auto operator|(Capability lhs,
                                            Capability rhs) noexcept
    -> Capability
{
  return static_cast<Capability>(static_cast<std::uint64_t>(lhs) |
                                 static_cast<std::uint64_t>(rhs));
}

VEILHOOK_NODISCARD constexpr auto operator&(Capability lhs,
                                            Capability rhs) noexcept
    -> Capability
{
  return static_cast<Capability>(static_cast<std::uint64_t>(lhs) &
                                 static_cast<std::uint64_t>(rhs));
}

// Clearing a bit is as ordinary as setting one; without these, a caller that
// wants to mask out a capability has to cast to the underlying integer and
// back, which loses type safety.
VEILHOOK_NODISCARD constexpr auto operator~(Capability value) noexcept
    -> Capability
{ return static_cast<Capability>(~static_cast<std::uint64_t>(value)); }

constexpr auto operator&=(Capability& lhs, Capability rhs) noexcept
    -> Capability&
{
  lhs = lhs & rhs;
  return lhs;
}

constexpr auto operator^=(Capability& lhs, Capability rhs) noexcept
    -> Capability&
{
  lhs = static_cast<Capability>(static_cast<std::uint64_t>(lhs) ^
                                static_cast<std::uint64_t>(rhs));
  return lhs;
}

constexpr auto operator|=(Capability& lhs, Capability rhs) noexcept
    -> Capability&
{
  lhs = lhs | rhs;
  return lhs;
}

//------------------------------------------------------------------------------
// Compile-time detection
//
// Detection is compile-time so that an unsupported combination cannot produce a
// library that "looks" supported.
//------------------------------------------------------------------------------
namespace detail
{

constexpr auto DetectPlatform() noexcept -> Platform
{
#ifdef _WIN32
  return Platform::Windows;
#elifdef __ANDROID__
  return Platform::Android;
#elif defined(__APPLE__) && defined(__MACH__)
  return Platform::MacOS;
#elif defined(__linux__)
  return Platform::Linux;
#else
  return Platform::Unknown;
#endif
}

constexpr auto DetectArchitecture() noexcept -> Architecture
{
#if defined(_M_X64) || defined(__x86_64__) || defined(__amd64__)
  return Architecture::X64;
#elif defined(_M_IX86) || defined(__i386__)
  return Architecture::X86;
#elif defined(_M_ARM64) || defined(__aarch64__)
  return Architecture::Arm64;
#elif defined(_M_ARM) || defined(__arm__)
  return Architecture::Arm32;
#else
  return Architecture::Unknown;
#endif
}

constexpr auto DetectAbi() noexcept -> Abi
{
  constexpr auto platform = DetectPlatform();
  constexpr auto architecture = DetectArchitecture();

  if constexpr (platform == Platform::Windows &&
                architecture == Architecture::X64)
  {
    return Abi::Win64;
  }
  else if constexpr ((platform == Platform::Linux ||
                      platform == Platform::Android) &&
                     architecture == Architecture::X64)
  {
    return Abi::SysVAmd64;
  }
  else if constexpr (architecture == Architecture::Arm64)
  {
    return Abi::Aapcs64;
  }
  else
  {
    return Abi::Unknown;
  }
}

}  // namespace detail

//------------------------------------------------------------------------------
// Runtime-accessible descriptions of the compile-time configuration
//------------------------------------------------------------------------------
namespace platform
{

VEILHOOK_NODISCARD VEILHOOK_API auto Current() noexcept -> Platform;
VEILHOOK_NODISCARD VEILHOOK_API auto CurrentArchitecture() noexcept
    -> Architecture;
VEILHOOK_NODISCARD VEILHOOK_API auto CurrentAbi() noexcept -> Abi;

// Capabilities of the backend that was actually compiled in.
VEILHOOK_NODISCARD VEILHOOK_API auto Capabilities() noexcept -> Capability;

// True when the compiled build configuration is a supported configuration.
VEILHOOK_NODISCARD VEILHOOK_API auto IsSupportedBuildConfiguration() noexcept
    -> bool;

// Human-readable names, stable enough for diagnostics and test output.
VEILHOOK_NODISCARD VEILHOOK_API auto Name(Platform value) noexcept
    -> std::string_view;
VEILHOOK_NODISCARD VEILHOOK_API auto Name(Architecture value) noexcept
    -> std::string_view;
VEILHOOK_NODISCARD VEILHOOK_API auto Name(Abi value) noexcept
    -> std::string_view;

}  // namespace platform

constexpr auto CurrentPlatform() noexcept -> Platform
{ return detail::DetectPlatform(); }

constexpr auto CurrentArchitecture() noexcept -> Architecture
{ return detail::DetectArchitecture(); }

constexpr auto CurrentAbi() noexcept -> Abi { return detail::DetectAbi(); }

VEILHOOK_NODISCARD inline auto HasCapability(Capability value) noexcept -> bool
{ return (platform::Capabilities() & value) == value; }

}  // namespace VeilHook

#endif  // VEILHOOK_PLATFORM_HPP
