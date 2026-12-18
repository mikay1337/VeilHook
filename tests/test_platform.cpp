#include <snitch/snitch.hpp>
#include <string_view>

#include "VeilHook/Config.hpp"
#include "VeilHook/Platform.hpp"

using namespace VeilHook;

//------------------------------------------------------------------------------
// The build must agree with itself: the generated Config.hpp values and the
// compile-time detection in Platform.hpp describe the same machine.
//------------------------------------------------------------------------------
TEST_CASE("Platform detection matches the configured build",
          "[platform]")  // NOLINT
{
  const auto detected = CurrentPlatform();

  if constexpr (kConfiguredPlatform == "windows")
  {
    CHECK(detected == Platform::Windows);
  }

  CHECK(platform::Current() == detected);
}

TEST_CASE("Architecture detection matches the configured build",
          "[platform]")  // NOLINT
{
  const auto detected = CurrentArchitecture();

  if constexpr (kConfiguredArchitecture == "x64")
  {
    CHECK(detected == Architecture::X64);
  }

  CHECK(platform::CurrentArchitecture() == detected);
}

TEST_CASE("Abi follows from platform and architecture", "[platform]")  // NOLINT
{
  const auto platform_value = CurrentPlatform();
  const auto arch_value = CurrentArchitecture();

  // Both values are constexpr, so a runtime `if` makes the condition a
  // constant expression and MSVC 19.44 warns C4127 (treated as an error).
  if constexpr (platform_value == Platform::Windows &&
                arch_value == Architecture::X64)
  {
    CHECK(CurrentAbi() == Abi::Win64);
  }

  CHECK(platform::CurrentAbi() == CurrentAbi());
}

TEST_CASE("Names are spelled consistently", "[platform]")  // NOLINT
{
  CHECK(platform::Name(Platform::Windows) == "Windows");
  CHECK(platform::Name(Platform::Linux) == "Linux");
  CHECK(platform::Name(Platform::Android) == "Android");
  CHECK(platform::Name(Platform::MacOS) == "MacOS");
  CHECK(platform::Name(Platform::Unknown) == "Unknown");

  CHECK(platform::Name(Architecture::X86) == "x86");
  CHECK(platform::Name(Architecture::X64) == "x64");
  CHECK(platform::Name(Architecture::Arm32) == "arm32");
  CHECK(platform::Name(Architecture::Arm64) == "arm64");
  CHECK(platform::Name(Architecture::Unknown) == "Unknown");

  CHECK(platform::Name(Abi::Win64) == "Win64");
  CHECK(platform::Name(Abi::SysVAmd64) == "SysVAmd64");
  CHECK(platform::Name(Abi::Aapcs64) == "Aapcs64");
  CHECK(platform::Name(Abi::Unknown) == "Unknown");
}

TEST_CASE("Names never collapse distinct values", "[platform]")  // NOLINT
{
  // ARM64 and x64 must not share a name, and Windows must never be inferred
  // from the architecture (PRD §4.2).
  CHECK(platform::Name(Architecture::X64) !=
        platform::Name(Architecture::Arm64));
  CHECK(platform::Name(Platform::Windows) != platform::Name(Platform::Linux));
  CHECK(platform::Name(Abi::Win64) != platform::Name(Abi::SysVAmd64));
}

//------------------------------------------------------------------------------
// Capability reporting
//------------------------------------------------------------------------------
TEST_CASE(
    "Stage 4 advertises the implemented memory, decoding, relocation and "
    "patch-transaction capabilities",
    "[platform][capability]")  // NOLINT
{
  // PRD §10.3 and ADR-0011: only implemented features are advertised. Stage 4
  // implements the five memory bits, InstructionDecoding,
  // InstructionRelocation, InlineColdPatch (the patch transaction's coldpatch
  // plan) and ThreadCoordination on the supported configuration. Stage 5 adds
  // the Safe coldpatch FunctionHook. Stage 7 (ADR-0013) implements the
  // page-trap strategy internally, but PageTrapPatching stays ABSENT
  // (execution gate unproven, §7.4) and the deprecated InlineHotPatch alias
  // is permanently 0. Stage 8 (ADR-0015) adds GeneratedCode. Stage 9
  // (ADR-0016) adds RegisterContext (entry-boundary saved-context hooks;
  // MidHook stays ABSENT - no mid-site API is offered). Stage 10 (ADR-0010)
  // adds SoftwareBreakpoint (software traps via VEH). Stage 11 adds
  // HardwareBreakpoint (per-thread x64 debug registers, current thread only).
  constexpr auto kMemoryCapabilities =
      Capability::QueryMemory | Capability::ChangeProtection |
      Capability::ExecutableAllocation | Capability::NearAllocation |
      Capability::FlushInstructionCache;

  constexpr auto kUnimplementedCapabilities =
      Capability::MidHook | Capability::PageTrapPatching;

  CHECK((platform::Capabilities() & kUnimplementedCapabilities) ==
        Capability::None);

  if constexpr (kSupportedConfiguration)
  {
    CHECK((platform::Capabilities() & kMemoryCapabilities) ==
          kMemoryCapabilities);
    CHECK(HasCapability(Capability::QueryMemory));
    CHECK(HasCapability(Capability::ChangeProtection));
    CHECK(HasCapability(Capability::ExecutableAllocation));
    CHECK(HasCapability(Capability::NearAllocation));
    CHECK(HasCapability(Capability::FlushInstructionCache));
    CHECK(HasCapability(Capability::InstructionDecoding));
    CHECK(HasCapability(Capability::InstructionRelocation));
    CHECK(HasCapability(Capability::InlineColdPatch));
    // InlineHotPatch == 0 (deprecated alias): HasCapability is vacuously
    // true for it; assert the value instead.
    CHECK(static_cast<std::uint64_t>(Capability::InlineHotPatch) == 0);
    CHECK_FALSE(HasCapability(Capability::PageTrapPatching));
    CHECK(HasCapability(Capability::ThreadCoordination));
    CHECK(HasCapability(Capability::FunctionHook));
    CHECK(HasCapability(Capability::GeneratedCode));
    CHECK(HasCapability(Capability::RegisterContext));
    CHECK_FALSE(HasCapability(Capability::MidHook));
    CHECK(HasCapability(Capability::SoftwareBreakpoint));
    CHECK(HasCapability(Capability::HardwareBreakpoint));
  }
  else
  {
    CHECK(platform::Capabilities() == Capability::None);
    CHECK_FALSE(HasCapability(Capability::QueryMemory));
    CHECK_FALSE(HasCapability(Capability::InstructionDecoding));
    CHECK_FALSE(HasCapability(Capability::InstructionRelocation));
    CHECK_FALSE(HasCapability(Capability::InlineColdPatch));
    CHECK(static_cast<std::uint64_t>(Capability::InlineHotPatch) == 0);
    CHECK_FALSE(HasCapability(Capability::PageTrapPatching));
    CHECK_FALSE(HasCapability(Capability::ThreadCoordination));
    CHECK_FALSE(HasCapability(Capability::FunctionHook));
    CHECK_FALSE(HasCapability(Capability::GeneratedCode));
    CHECK_FALSE(HasCapability(Capability::RegisterContext));
  }
  CHECK(HasCapability(Capability::SoftwareBreakpoint) ==
        kSupportedConfiguration);
  CHECK(HasCapability(Capability::HardwareBreakpoint) ==
        kSupportedConfiguration);
}

TEST_CASE("Capability bitmask supports combination",
          "[platform][capability]")  // NOLINT
{
  auto combined = Capability::QueryMemory | Capability::ChangeProtection;

  CHECK((combined & Capability::QueryMemory) == Capability::QueryMemory);
  CHECK((combined & Capability::ExecutableAllocation) == Capability::None);

  combined |= Capability::ExecutableAllocation;
  CHECK((combined & Capability::ExecutableAllocation) ==
        Capability::ExecutableAllocation);

  combined &= ~Capability::QueryMemory;
  CHECK((combined & Capability::QueryMemory) == Capability::None);
}

TEST_CASE("Supported build configuration report matches the configured gate",
          "[platform]")  // NOLINT
{
  CHECK(platform::IsSupportedBuildConfiguration() == kSupportedConfiguration);

  if constexpr (kSupportedConfiguration)
  {
    // The only fully supported configuration in Stage 0.
    CHECK(CurrentPlatform() == Platform::Windows);
    CHECK(CurrentArchitecture() == Architecture::X64);
    CHECK(CurrentAbi() == Abi::Win64);
  }
}
