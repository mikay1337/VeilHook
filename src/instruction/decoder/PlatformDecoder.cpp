//==============================================================================
// Platform instruction decoder selection (Stage 2; ADR-0004, ADR-0011).
//
// On the supported Windows x64 configuration the Zydis-backed x64 decoder is
// created. Any other opt-in build receives the explicit
// UnsupportedInstructionDecoder, whose operations fail with
// UnsupportedCapability rather than acting as a placeholder (PRD §10.3).
//==============================================================================

#include "instruction/decoder/InstructionDecoder.hpp"
#include "instruction/decoder/UnsupportedInstructionDecoder.hpp"

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
#include "platform/windows/x64/ZydisDecoder.hpp"
#endif

namespace VeilHook
{

auto CreateInstructionDecoder(InstructionSet set)
    -> Result<std::unique_ptr<InstructionDecoder>>
{
  if (set == InstructionSet::Unknown)
  {
    return Fail(ErrorCode::UnsupportedArchitecture,
                "instruction set is unknown");
  }

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
  if (set == InstructionSet::X64) { return x64::CreateZydisDecoder(); }
#else
  if (set == InstructionSet::X64)
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no x64 decoder backend is compiled for this configuration");
  }
#endif

  return Fail(ErrorCode::UnsupportedArchitecture,
              "no decoder backend exists for this instruction set");
}

auto CreatePlatformInstructionDecoder()
    -> Result<std::unique_ptr<InstructionDecoder>>
{
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
  return x64::CreateZydisDecoder();
#else
  return std::unique_ptr<InstructionDecoder>{
      std::make_unique<UnsupportedInstructionDecoder>()};
#endif
}

}  // namespace VeilHook
