//==============================================================================
// Platform relocation backend selection (Stage 3; ADR-0004).
//
// On the supported Windows x64 configuration the x64 relocation planner is
// created. Any other opt-in build fails explicitly instead of returning a
// placeholder backend (PRD §10.3).
//==============================================================================

#include "instruction/relocation/Relocation.hpp"

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
#include "instruction/relocation/X64Relocation.hpp"
#endif

namespace VeilHook
{

auto CreatePlatformRelocator() -> Result<std::unique_ptr<InstructionRelocator>>
{
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
  return x64::CreateX64Relocator();
#else
  return Fail(ErrorCode::UnsupportedCapability,
              "no relocation backend is compiled for this configuration");
#endif
}

}  // namespace VeilHook
