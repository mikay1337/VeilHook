#include <concepts>
#include <cstdint>
#include <expected>
#include <snitch/snitch.hpp>
#include <type_traits>

#include "VeilHook/VeilHook.hpp"

//==============================================================================
// Compile-time contract tests (PRD §13.1 "Compile-time tests").
//
// These assertions fail the build if the public types stop satisfying their
// documented contract. The real checks live in static_assert; the test case
// bodies exist so that the translation unit is not empty and so that a reader
// sees this file in the test list.
//==============================================================================

//------------------------------------------------------------------------------
// Error model
//------------------------------------------------------------------------------
static_assert(std::is_default_constructible_v<VeilHook::Error>);
static_assert(std::is_copy_constructible_v<VeilHook::Error>);
static_assert(std::is_nothrow_move_constructible_v<VeilHook::Error>);
static_assert(std::is_nothrow_copy_constructible_v<VeilHook::Error>);

// Error stays cheap enough to pass by value through std::expected.
static_assert(sizeof(VeilHook::Error) <= 64,
              "Error grew beyond the size budget for a value type");

static_assert(
    std::same_as<VeilHook::Result<>, std::expected<void, VeilHook::Error>>);
static_assert(
    std::same_as<VeilHook::Result<int>, std::expected<int, VeilHook::Error>>);

// The code enum is the stable ABI, so its width is part of the contract.
static_assert(
    std::same_as<std::underlying_type_t<VeilHook::ErrorCode>, std::uint16_t>);
static_assert(std::same_as<std::underlying_type_t<VeilHook::ErrorCategory>,
                           std::uint8_t>);

//------------------------------------------------------------------------------
// Platform model: platform and architecture are independent enums
//------------------------------------------------------------------------------
static_assert(std::is_enum_v<VeilHook::Platform>);
static_assert(std::is_enum_v<VeilHook::Architecture>);
static_assert(std::is_enum_v<VeilHook::Abi>);

static_assert(
    std::same_as<std::underlying_type_t<VeilHook::Platform>, std::uint8_t>);
static_assert(
    std::same_as<std::underlying_type_t<VeilHook::Architecture>, std::uint8_t>);
static_assert(
    std::same_as<std::underlying_type_t<VeilHook::Capability>, std::uint64_t>);

// Capability must behave as a bitmask.
static_assert((VeilHook::Capability::QueryMemory &
               VeilHook::Capability::QueryMemory) ==
              VeilHook::Capability::QueryMemory);

//------------------------------------------------------------------------------
// Version: the compiled constant must match the generated configuration
//------------------------------------------------------------------------------
static_assert(VeilHook::CompiledVersion().major == VeilHook::kVersionMajor);
static_assert(VeilHook::CompiledVersion().minor == VeilHook::kVersionMinor);
static_assert(VeilHook::CompiledVersion().patch == VeilHook::kVersionPatch);

//------------------------------------------------------------------------------
// The umbrella header exposes exactly the Stage 0 surface
//------------------------------------------------------------------------------
static_assert(noexcept(VeilHook::RuntimeVersion()));
static_assert(noexcept(VeilHook::CheckVersionCompatibility()));
static_assert(noexcept(VeilHook::platform::Capabilities()));
static_assert(noexcept(VeilHook::platform::IsSupportedBuildConfiguration()));
static_assert(noexcept(VeilHook::CurrentPlatform()));
static_assert(noexcept(VeilHook::CurrentArchitecture()));
static_assert(noexcept(VeilHook::CurrentAbi()));

// Detection is constexpr, so a wrong target is a compile error rather than a
// runtime surprise. On the only supported configuration these must hold.
static_assert(VeilHook::CurrentPlatform() == VeilHook::Platform::Windows);
static_assert(VeilHook::CurrentArchitecture() == VeilHook::Architecture::X64);
static_assert(VeilHook::CurrentAbi() == VeilHook::Abi::Win64);
static_assert(VeilHook::kSupportedConfiguration);

TEST_CASE("Public API contract holds", "[compile-time]")  // NOLINT
{
  // All checks in this file are static_asserts; reaching this test means the
  // build satisfied them.
  CHECK(VeilHook::Error{}.IsOk());
}
