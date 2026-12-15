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
TEST_CASE("Stage 0 advertises no hooking capability",
          "[platform][capability]")  // NOLINT
{
  // PRD §10.3: unsupported functionality must not appear implemented. Stage 0
  // ships no patching engine, so every hooking capability must be absent.
  constexpr auto kHookingCapabilities =
      Capability::InlineColdPatch | Capability::InlineHotPatch |
      Capability::ThreadCoordination | Capability::FunctionHook |
      Capability::MidHook | Capability::RegisterContext |
      Capability::SoftwareBreakpoint | Capability::HardwareBreakpoint |
      Capability::GeneratedCode | Capability::ForeignHookDetection |
      Capability::ForeignHookChaining;

  CHECK((platform::Capabilities() & kHookingCapabilities) == Capability::None);
  CHECK(platform::Capabilities() == Capability::None);

  CHECK_FALSE(HasCapability(Capability::FunctionHook));
  CHECK_FALSE(HasCapability(Capability::InlineColdPatch));
  CHECK_FALSE(HasCapability(Capability::GeneratedCode));
  CHECK_FALSE(HasCapability(Capability::SoftwareBreakpoint));

  // Memory and instruction capabilities arrive in Stage 1 and Stage 2 and are
  // not advertised yet either.
  CHECK_FALSE(HasCapability(Capability::QueryMemory));
  CHECK_FALSE(HasCapability(Capability::ChangeProtection));
  CHECK_FALSE(HasCapability(Capability::InstructionDecoding));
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

TEST_CASE("Supported target report matches the configured gate",
          "[platform]")  // NOLINT
{
  CHECK(platform::IsSupportedTarget() == kSupportedConfiguration);

  if constexpr (kSupportedConfiguration)
  {
    // The only fully supported configuration in Stage 0.
    CHECK(CurrentPlatform() == Platform::Windows);
    CHECK(CurrentArchitecture() == Architecture::X64);
    CHECK(CurrentAbi() == Abi::Win64);
  }
}
