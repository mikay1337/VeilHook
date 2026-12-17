// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_CODEVALIDATION_HPP
#define VEILHOOK_CODEVALIDATION_HPP

//==============================================================================
// Stage 3 generated-code validation (PRD §12 Stage 3; ADR-0004 §E).
//
// Validation runs before executable publication. It decodes the entire
// generated stream, verifies that every instruction is supported, checks the
// length/layout against the plan, verifies relative branch and RIP-relative
// targets match their expected values, and requires a terminal continuation
// transfer to the expected continuation address.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <span>

#include "instruction/decoder/InstructionDecoder.hpp"
#include "instruction/relocation/Relocation.hpp"

namespace VeilHook
{

struct TrampolineValidationRequest
{
  std::span<const std::byte> code;
  std::uint64_t base_address = 0;
  std::size_t continuation_offset = 0;
  std::uint64_t continuation_target = 0;
  std::span<const RelocatedInstruction> expected_instructions;
};

// Validates a relocated trampoline stream before publication. A missing or
// misplaced continuation transfer is CodeMissingContinuation (801); a terminal
// instruction that is not the expected unconditional transfer is
// CodeInvalidTerminalFlow (802); other structural or target mismatches are
// CodeValidationFailed (800). An unsupported generated instruction is
// RelocationUnsupportedPattern (404).
[[nodiscard]] VEILHOOK_API auto ValidateTrampoline(
    InstructionDecoder& decoder, const TrampolineValidationRequest& request)
    -> Result<void>;

// Validates a completed relocation plan against its own expected layout.
[[nodiscard]] VEILHOOK_API auto ValidateRelocationPlan(
    InstructionDecoder& decoder, const RelocationPlan& plan) -> Result<void>;

}  // namespace VeilHook

#endif  // VEILHOOK_CODEVALIDATION_HPP
