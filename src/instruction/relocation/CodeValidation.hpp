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

// Validates an inline relocation plan (ADR-0015): decodes completely, matches
// the planned instruction layout/targets, and does NOT append a continuation
// transfer (the block falls through into the generated stream after it).
[[nodiscard]] VEILHOOK_API auto ValidateInlineRelocationPlan(
    InstructionDecoder& decoder, const RelocationPlan& plan) -> Result<void>;

//------------------------------------------------------------------------------
// Stage 8 generated-code validation (PRD §6.5, §12 Stage 8; ADR-0004 §E.8,
// ADR-0015). Structural Safe model.
//
// Validates a CodeBuilder-generated detour stream (the ADR-0004 "generated
// code hook" artifact, distinct from the trampoline artifact above) over a
// decoded control-flow graph rather than a single linear scan:
//   * the code region decodes completely within its bounds (no truncation);
//     AsmJit's address-table data after the code region is not decoded;
//   * every reachable path terminates at a terminal exit -- return, direct
//     unconditional jump to an external address, jump/call-original to the
//     continuation or trampoline -- and every emitted byte is reachable
//     (code after `ret`, or falling off the end, is CodeInvalidTerminalFlow
//     802; an empty stream is CodeMissingContinuation 801);
//   * stack state (rsp delta, callee-saved push stack) propagates through
//     the CFG with consistent merges -- an inconsistent merge, a non-
//     multiple-of-8 `sub rsp`/`add rsp`, or an unmodelled rsp write is
//     CodeValidationFailed (800); a path leaving the stack unbalanced at a
//     terminal is CodeInvalidTerminalFlow (802);
//   * exits to the continuation must carry the stack state the original
//     displaced block would leave at target + displaced_size (computed from
//     that block); returns and external tail jumps require a zero delta and
//     an empty save stack;
//   * in Safe mode, callee-saved registers may only be written after being
//     pushed, pops must restore in LIFO order, instructions whose GPR writes
//     cannot be analyzed are rejected, and decoder-unsupported categories
//     (traps, privileged, far/system transfers, IO, transactional, loops,
//     unknown) are rejected -- Unsafe mode skips the ABI/clobber rules and
//     admits such instructions but keeps terminal-flow, stack, and merge
//     structure validation.
//
// `code` is the code region only, starting at `base_address`; `image` is the
// full allocation image (code region followed by AsmJit address-table data),
// used only to resolve address-table indirect branches. `displaced_source`
// is the original displaced block at `target_address` (its continuation is
// `target_address + displaced_size`); it may be empty only when no exit
// targets the continuation.
//------------------------------------------------------------------------------
struct CodeHookValidationRequest
{
  // Defaulted so partial designated initializers are well-formed under
  // clang-cl -Wmissing-designated-field-initializers.
  // NOLINTBEGIN(readability-redundant-member-init)
  std::span<const std::byte> code = {};
  std::span<const std::byte> image = {};
  std::uint64_t base_address = 0;
  std::uint64_t target_address = 0;
  std::span<const std::byte> displaced_source = {};
  bool unsafe_mode = false;
  // NOLINTEND(readability-redundant-member-init)
};

[[nodiscard]] VEILHOOK_API auto ValidateCodeHookBuffer(
    InstructionDecoder& decoder, const CodeHookValidationRequest& request)
    -> Result<void>;

}  // namespace VeilHook

#endif  // VEILHOOK_CODEVALIDATION_HPP
