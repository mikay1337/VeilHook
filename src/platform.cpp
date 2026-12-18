#include "VeilHook/Platform.hpp"

#include "VeilHook/Config.hpp"

namespace VeilHook::platform
{

namespace
{

// The compiled backend declares its capabilities here. Stage 4 ships the
// Windows x64 memory backend, the Zydis-backed x64 decoder, x64 instruction
// relocation with trampoline construction, and the patch transaction with
// thread coordination, so the five memory capabilities,
// InstructionDecoding, InstructionRelocation, InlineColdPatch and
// ThreadCoordination are advertised only on the supported configuration.
// Stage 5 adds the Safe coldpatch function hook (FunctionHook). Stage 7
// (ADR-0013) implements the page-trap strategy internally, but
// PageTrapPatching stays ABSENT until the execution gate's context
// preservation is proven and the ADR is accepted (§7.4-7.5). Stage 8
// (ADR-0015) adds generated-code hooks (GeneratedCode): the AsmJit-backed
// CodeBuilder facade, two-pass emission, and terminal/stack/callee-saved
// validation. Stage 9 (ADR-0016) adds entry-boundary RegisterContext. Stage
// 10 (ADR-0010) adds SoftwareBreakpoint (software traps via a process VEH).
// Stage 11 adds HardwareBreakpoint (per-thread x64 debug registers, current
// thread only). The remaining interception kind (MidHook) stays absent (PRD
// §10.3: unsupported functionality returns capability errors instead of
// placeholder code).
//
// `static` rather than an anonymous namespace: it restricts linkage with fewer
// lines and without changing name lookup.
[[nodiscard]] constexpr auto BackendCapabilities() noexcept -> Capability
{
  if constexpr (kSupportedConfiguration)
  {
    return Capability::QueryMemory | Capability::ChangeProtection |
           Capability::ExecutableAllocation | Capability::NearAllocation |
           Capability::FlushInstructionCache | Capability::InstructionDecoding |
           Capability::InstructionRelocation | Capability::InlineColdPatch |
           Capability::ThreadCoordination | Capability::FunctionHook |
           Capability::GeneratedCode | Capability::RegisterContext |
           Capability::SoftwareBreakpoint | Capability::HardwareBreakpoint;
  }
  else
  {
    return Capability::None;
  }
}

}  // namespace

auto Current() noexcept -> Platform
{
  // Qualified: the unqualified name would resolve to this same function.
  return VeilHook::CurrentPlatform();
}

auto CurrentArchitecture() noexcept -> Architecture
{ return VeilHook::CurrentArchitecture(); }

auto CurrentAbi() noexcept -> Abi { return VeilHook::CurrentAbi(); }

auto Capabilities() noexcept -> Capability { return BackendCapabilities(); }

auto IsSupportedBuildConfiguration() noexcept -> bool
{ return kSupportedConfiguration; }

auto Name(Platform value) noexcept -> std::string_view
{
  switch (value)
  {
    case Platform::Windows: return "Windows";
    case Platform::Linux: return "Linux";
    case Platform::Android: return "Android";
    case Platform::MacOS: return "MacOS";
    case Platform::Unknown: return "Unknown";
  }

  return "Unknown";
}

auto Name(Architecture value) noexcept -> std::string_view
{
  switch (value)
  {
    case Architecture::X86: return "x86";
    case Architecture::X64: return "x64";
    case Architecture::Arm32: return "arm32";
    case Architecture::Arm64: return "arm64";
    case Architecture::Unknown: return "Unknown";
  }

  return "Unknown";
}

auto Name(Abi value) noexcept -> std::string_view
{
  switch (value)
  {
    case Abi::Win64: return "Win64";
    case Abi::SysVAmd64: return "SysVAmd64";
    case Abi::Aapcs64: return "Aapcs64";
    case Abi::Unknown: return "Unknown";
  }

  return "Unknown";
}

}  // namespace VeilHook::platform
