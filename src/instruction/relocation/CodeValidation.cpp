//==============================================================================
// Generated-code validation for relocated x64 trampolines (Stage 3;
// ADR-0004 §E; PRD §12 Stage 3).
//
// Validation is deliberately separate from emission: it decodes the emitted
// bytes with the project decoder and checks them against the plan's expected
// layout and targets before anything is written to executable memory.
//==============================================================================

#include "instruction/relocation/CodeValidation.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

#include "VeilHook/Error.hpp"

namespace VeilHook
{

namespace
{

auto FindRipRelativeOperand(const DecodedInstruction& decoded) -> const Operand*
{
  const Operand* found = nullptr;
  for (std::uint8_t i = 0; i < decoded.operand_count; ++i)
  {
    const Operand& operand = decoded.operands[i];
    if (operand.kind == OperandKind::Memory && operand.memory.rip_relative)
    {
      if (found != nullptr) { return nullptr; }
      found = &operand;
    }
  }
  return found;
}

auto IsRelocatedBoundary(std::uint64_t target, std::uint64_t base_address,
                         std::size_t continuation_offset,
                         std::span<const RelocatedInstruction> instructions)
    -> bool
{
  if (target == base_address + continuation_offset) { return true; }
  return std::ranges::any_of(
      instructions, [&](const RelocatedInstruction& instruction) -> bool
      { return target == base_address + instruction.relocated_offset; });
}

auto ValidateInstruction(InstructionDecoder& decoder,
                         std::span<const std::byte> code,
                         std::uint64_t base_address,
                         std::size_t continuation_offset,
                         std::span<const RelocatedInstruction> all_expected,
                         const InstructionBoundary& boundary,
                         const RelocatedInstruction& expected) -> Result<void>
{
  if (boundary.offset != expected.relocated_offset ||
      boundary.length != expected.relocated_length)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated instruction layout does not match the plan");
  }
  if (boundary.address != base_address + boundary.offset)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated instruction address does not match its offset");
  }

  auto decoded = decoder.Decode(code.subspan(boundary.offset, boundary.length),
                                base_address + boundary.offset);
  if (!decoded)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated instruction does not decode");
  }
  if (!decoded->supported)
  {
    return Fail(ErrorCode::RelocationUnsupportedPattern,
                "generated stream contains an unsupported instruction");
  }
  if (decoded->branch.kind != expected.branch_kind)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated branch classification does not match the plan");
  }

  if (!expected.has_target)
  {
    if (decoded->branch.relative || expected.rip_relative_rewritten ||
        decoded->has_rip_relative_operand)
    {
      return Fail(ErrorCode::CodeValidationFailed,
                  "generated instruction has an unexpected relative target");
    }
    return Ok();
  }

  if (expected.rip_relative_rewritten)
  {
    const Operand* memory = FindRipRelativeOperand(*decoded);
    if (memory == nullptr || memory->memory.absolute_address != expected.target)
    {
      return Fail(ErrorCode::CodeValidationFailed,
                  "generated RIP-relative target does not match the plan");
    }
    return Ok();
  }

  if (!decoded->branch.relative || decoded->branch.target != expected.target)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated relative branch target does not match the plan");
  }
  if (expected.internal_branch_target &&
      !IsRelocatedBoundary(expected.target, base_address, continuation_offset,
                           all_expected))
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "internal branch target is not a relocated instruction "
                "boundary or the continuation transfer");
  }
  return Ok();
}

}  // namespace

auto ValidateTrampoline(InstructionDecoder& decoder,
                        const TrampolineValidationRequest& request)
    -> Result<void>
{
  if (decoder.Mode() != InstructionSet::X64)
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "x64 validation requires an x64 instruction decoder");
  }
  if (request.code.empty() ||
      request.continuation_offset >= request.code.size())
  {
    return Fail(ErrorCode::CodeMissingContinuation,
                "trampoline has no continuation transfer");
  }

  auto analysis = decoder.AnalyzeBoundaries(request.code, request.base_address);
  if (!analysis)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated code is not a complete instruction stream");
  }
  if (analysis->total_length != request.code.size())
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated code length does not match its decoded length");
  }

  for (const auto& boundary : analysis->instructions)
  {
    if (!boundary.supported)
    {
      return Fail(ErrorCode::RelocationUnsupportedPattern,
                  "generated stream contains an unsupported instruction");
    }
  }

  if (analysis->instructions.empty() ||
      analysis->instructions.back().offset != request.continuation_offset)
  {
    return Fail(ErrorCode::CodeMissingContinuation,
                "no continuation transfer exists at the planned offset");
  }
  if (analysis->instructions.size() != request.expected_instructions.size() + 1)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated instruction count does not match the plan");
  }

  for (std::size_t i = 0; i < request.expected_instructions.size(); ++i)
  {
    auto checked = ValidateInstruction(
        decoder, request.code, request.base_address,
        request.continuation_offset, request.expected_instructions,
        analysis->instructions[i], request.expected_instructions[i]);
    if (!checked) { return std::unexpected(checked.error()); }
  }

  const InstructionBoundary& continuation = analysis->instructions.back();
  if (continuation.branch != BranchKind::Unconditional)
  {
    return Fail(ErrorCode::CodeInvalidTerminalFlow,
                "trampoline does not end in an unconditional transfer");
  }
  if (continuation.length != 5 ||
      request.code[continuation.offset] != std::byte{0xE9})
  {
    return Fail(ErrorCode::CodeInvalidTerminalFlow,
                "trampoline does not end in the expected rel32 transfer");
  }

  auto decoded_continuation = decoder.Decode(
      request.code.subspan(continuation.offset, continuation.length),
      request.base_address + continuation.offset);
  if (!decoded_continuation)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "continuation transfer does not decode");
  }
  if (!decoded_continuation->branch.relative ||
      decoded_continuation->branch.target != request.continuation_target)
  {
    return Fail(ErrorCode::CodeInvalidTerminalFlow,
                "continuation transfer does not target the expected address");
  }
  return Ok();
}

auto ValidateRelocationPlan(InstructionDecoder& decoder,
                            const RelocationPlan& plan) -> Result<void>
{
  if (plan.bytes.size() != plan.total_size)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "relocation plan size does not match its bytes");
  }

  const TrampolineValidationRequest request{
      .code = plan.bytes,
      .base_address = plan.trampoline_address,
      .continuation_offset = plan.continuation_offset,
      .continuation_target = plan.continuation_target,
      .expected_instructions = plan.instructions,
  };
  return ValidateTrampoline(decoder, request);
}

}  // namespace VeilHook
