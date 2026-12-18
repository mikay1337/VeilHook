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
#include <cstring>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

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
  if (plan.mode == RelocationMode::InlineBlock)
  {
    return ValidateInlineRelocationPlan(decoder, plan);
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

auto ValidateInlineRelocationPlan(InstructionDecoder& decoder,
                                  const RelocationPlan& plan) -> Result<void>
{
  if (plan.mode != RelocationMode::InlineBlock ||
      plan.bytes.size() != plan.total_size)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "inline relocation plan size does not match its bytes");
  }
  if (plan.continuation_offset != plan.total_size)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "inline relocation plan carries its end outside the block");
  }

  auto analysis =
      decoder.AnalyzeBoundaries(plan.bytes, plan.trampoline_address);
  if (!analysis)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "inline relocation is not a complete instruction stream");
  }
  if (analysis->total_length != plan.bytes.size() ||
      analysis->instructions.size() != plan.instructions.size())
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "inline relocation layout does not match the plan");
  }
  for (std::size_t i = 0; i < plan.instructions.size(); ++i)
  {
    const InstructionBoundary& boundary = analysis->instructions[i];
    const RelocatedInstruction& expected = plan.instructions[i];
    if (!boundary.supported)
    {
      return Fail(ErrorCode::RelocationUnsupportedPattern,
                  "inline relocation contains an unsupported instruction");
    }
    if (boundary.offset != expected.relocated_offset ||
        boundary.length != expected.relocated_length ||
        boundary.address != plan.trampoline_address + boundary.offset)
    {
      return Fail(ErrorCode::CodeValidationFailed,
                  "inline relocation layout does not match the plan");
    }
    auto decoded =
        decoder.Decode(std::span<const std::byte>{plan.bytes}.subspan(
                           boundary.offset, boundary.length),
                       plan.trampoline_address + boundary.offset);
    if (!decoded) { return std::unexpected(decoded.error()); }
    if (!decoded->supported)
    {
      return Fail(ErrorCode::RelocationUnsupportedPattern,
                  "inline relocation contains an unsupported instruction");
    }
    if (expected.has_target && expected.rip_relative_rewritten)
    {
      const Operand* memory = FindRipRelativeOperand(*decoded);
      if (memory == nullptr ||
          memory->memory.absolute_address != expected.target)
      {
        return Fail(ErrorCode::CodeValidationFailed,
                    "inline RIP-relative target does not match the plan");
      }
    }
    else if (expected.has_target && decoded->branch.relative)
    {
      if (decoded->branch.target != expected.target)
      {
        return Fail(ErrorCode::CodeValidationFailed,
                    "inline branch target does not match the plan");
      }
    }
  }
  return Ok();
}

//==============================================================================
// Stage 8 generated-code hook validation (ADR-0004 §E.8 artifact rule;
// ADR-0015 structural Safe model). See CodeValidation.hpp for the rule list.
//==============================================================================

namespace
{

// Hardware register numbers for the 64-bit names the decoder reports
// (ZydisRegister string form is lowercase: "rbx", "r12", ...). -1 otherwise.
auto HardwareNumber(std::string_view name) noexcept -> int
{
  if (name == "rax") { return 0; }
  if (name == "rcx") { return 1; }
  if (name == "rdx") { return 2; }
  if (name == "rbx") { return 3; }
  if (name == "rsp") { return 4; }
  if (name == "rbp") { return 5; }
  if (name == "rsi") { return 6; }
  if (name == "rdi") { return 7; }
  if (name == "r8") { return 8; }
  if (name == "r9") { return 9; }
  if (name == "r10") { return 10; }
  if (name == "r11") { return 11; }
  if (name == "r12") { return 12; }
  if (name == "r13") { return 13; }
  if (name == "r14") { return 14; }
  if (name == "r15") { return 15; }
  return -1;
}

auto IsCalleeSavedNumber(int number) noexcept -> bool
{
  return number == 3 || number == 5 || number == 6 || number == 7 ||
         number >= 12;
}

auto StackStateKey(std::int64_t delta, const std::vector<int>& stack)
    -> std::string
{
  std::string key{std::to_string(delta)};
  for (const int reg : stack)
  {
    key.push_back(',');
    key += std::to_string(reg);
  }
  return key;
}

struct StackState
{
  std::int64_t delta = 0;
  std::vector<int> saved;  // callee-saved hardware numbers awaiting pop
};

// NOLINTBEGIN(bugprone-exception-escape)
struct StreamAnalysis
{
  std::vector<DecodedInstruction> instructions;
  std::unordered_map<std::uint64_t, std::size_t> offset_by_address;
};
// NOLINTEND(bugprone-exception-escape)

auto DecodeStream(InstructionDecoder& decoder, std::span<const std::byte> code,
                  std::uint64_t base_address) -> Result<StreamAnalysis>
{
  auto analysis = decoder.AnalyzeBoundaries(code, base_address);
  if (!analysis)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated code hook is not a complete instruction stream");
  }
  if (analysis->total_length != code.size())
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated code hook length does not match its decoded length");
  }
  StreamAnalysis stream{};
  stream.instructions.reserve(analysis->instructions.size());
  for (const auto& boundary : analysis->instructions)
  {
    auto decoded =
        decoder.Decode(code.subspan(boundary.offset, boundary.length),
                       base_address + boundary.offset);
    if (!decoded) { return std::unexpected(decoded.error()); }
    stream.offset_by_address[base_address + boundary.offset] =
        stream.instructions.size();
    stream.instructions.push_back(*decoded);
  }
  return stream;
}

// Extracts the immediate of an `add/sub rsp, imm` instruction, or nullopt
// when the instruction is not of that shape.
auto RspImmediate(const DecodedInstruction& decoded) noexcept
    -> std::optional<std::uint64_t>
{
  if (decoded.operand_count != 2) { return std::nullopt; }
  const Operand& dst = decoded.operands[0];
  const Operand& src = decoded.operands[1];
  if (dst.kind != OperandKind::Register ||
      HardwareNumber(dst.register_name) != 4 /* rsp */ ||
      src.kind != OperandKind::Immediate)
  {
    return std::nullopt;
  }
  return src.immediate_value;
}

auto PushedRegister(const DecodedInstruction& decoded) noexcept -> int
{
  if (decoded.mnemonic == "push" && decoded.operand_count >= 1 &&
      decoded.operands[0].kind == OperandKind::Register)
  {
    return HardwareNumber(decoded.operands[0].register_name);
  }
  return -1;
}

auto PoppedRegister(const DecodedInstruction& decoded) noexcept -> int
{
  if (decoded.mnemonic == "pop" && decoded.operand_count >= 1 &&
      decoded.operands[0].kind == OperandKind::Register)
  {
    return HardwareNumber(decoded.operands[0].register_name);
  }
  return -1;
}

// True when an instruction writes rsp in a form the stack tracker does not
// model (the modeled forms are push/pop and add/sub rsp, imm). Call/ret are
// handled by control flow, so they are not stack writes here.
auto WritesRspUnmodelled(const DecodedInstruction& decoded) noexcept -> bool
{
  if (decoded.mnemonic == "push" || decoded.mnemonic == "pop") { return false; }
  if ((decoded.mnemonic == "add" || decoded.mnemonic == "sub") &&
      RspImmediate(decoded).has_value())
  {
    return false;
  }
  return (decoded.written_gpr_mask & (1U << 4U)) != 0;
}

// Applies one instruction to `state`. In Safe mode (`enforce_abi`) this also
// checks callee-saved discipline and analyzed clobbers; failures are
// CodeValidationFailed. Returns false when the instruction cannot be applied
// (caller turns that into the structured error tagged `failure`).
auto ApplyStackEffect(const DecodedInstruction& decoded, bool enforce_abi,
                      StackState& state) -> Result<void>
{
  if (enforce_abi && !decoded.supported)
  {
    return Fail(ErrorCode::RelocationUnsupportedPattern,
                "generated code hook contains an unsupported instruction");
  }
  if (enforce_abi && !decoded.clobbers_analyzed)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "instruction register effects cannot be analyzed in Safe mode");
  }

  if (decoded.mnemonic == "push")
  {
    state.delta += 8;
    const int reg = PushedRegister(decoded);
    if (IsCalleeSavedNumber(reg)) { state.saved.push_back(reg); }
    return Ok();
  }
  if (decoded.mnemonic == "pop")
  {
    state.delta -= 8;
    const int reg = PoppedRegister(decoded);
    if (IsCalleeSavedNumber(reg))
    {
      if (!state.saved.empty() && state.saved.back() == reg)
      {
        state.saved.pop_back();
      }
      else if (enforce_abi)
      {
        return Fail(ErrorCode::CodeValidationFailed,
                    "callee-saved register popped out of LIFO order");
      }
      else
      {
        // Unsafe mode: drop the tracked save for the unbalanced pop.
        if (!state.saved.empty()) { state.saved.pop_back(); }
      }
    }
    return Ok();
  }
  if (decoded.mnemonic == "add" || decoded.mnemonic == "sub")
  {
    if (const auto imm = RspImmediate(decoded); imm.has_value())
    {
      if ((*imm % 8U) != 0U)
      {
        return Fail(ErrorCode::CodeValidationFailed,
                    "stack adjustment is not a multiple of 8");
      }
      state.delta += (decoded.mnemonic == "add")
                         ? static_cast<std::int64_t>(*imm)
                         : -static_cast<std::int64_t>(*imm);
      return Ok();
    }
  }

  if (WritesRspUnmodelled(decoded))
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "stack pointer modification cannot be modeled");
  }

  if (enforce_abi)
  {
    const auto written = decoded.written_gpr_mask;
    for (int reg = 0; reg < 16; ++reg)
    {
      if ((written & (1U << static_cast<unsigned>(reg))) == 0U) { continue; }
      if (!IsCalleeSavedNumber(reg)) { continue; }
      const bool saved = std::ranges::any_of(
          state.saved, [reg](int pushed) -> bool { return pushed == reg; });
      if (!saved)
      {
        return Fail(ErrorCode::CodeValidationFailed,
                    "callee-saved register written before being saved");
      }
    }
  }
  return Ok();
}

// Resolves an indirect jmp/call through an AsmJit address-table slot
// (FF 25 / FF 15 with RIP-relative operand into the image data region).
// Returns the absolute target stored there, or nullopt when the instruction
// is not of that form.
auto AddressTableTarget(const DecodedInstruction& decoded,
                        std::span<const std::byte> image,
                        std::uint64_t base_address) noexcept
    -> std::optional<std::uint64_t>
{
  if (image.empty()) { return std::nullopt; }
  const Operand* memory = FindRipRelativeOperand(decoded);
  if (memory == nullptr) { return std::nullopt; }
  const std::uint64_t slot = memory->memory.absolute_address;
  if (slot < base_address) { return std::nullopt; }
  const auto offset = static_cast<std::size_t>(slot - base_address);
  if (offset + 8 > image.size()) { return std::nullopt; }
  std::uint64_t target = 0;
  std::memcpy(&target, image.data() + offset, sizeof(target));
  return target;
}

enum class EdgeKind : std::uint8_t
{
  Internal,
  ContinuationExit,
  ExternalExit,
  FallOff,
};

struct Edge
{
  EdgeKind kind = EdgeKind::FallOff;
  std::size_t target_index = 0;

  // NOLINTNEXTLINE(modernize-use-designated-initializers)
  constexpr Edge(EdgeKind edge_kind, std::size_t index) noexcept
      : kind(edge_kind), target_index(index)
  {
  }
};

struct AnalysisOutcome
{
  // States (by instruction index) at the moment control leaves the stream,
  // split by exit family. Used for the generated stream; for the displaced
  // block only continuation exits are collected.
  std::vector<std::string> continuation_keys;
  std::vector<std::string> terminal_keys;
  std::vector<bool> reached;
  // First structural failure (terminal flow / unsupported / unanalyzable).
  Error failure;
};

// Propagates stack state through one decoded stream. `continuation_address`
// is the only external address treated as a continuation exit; `track_only`
// (displaced-block analysis) only cares about states at those exits.
auto Propagate(const StreamAnalysis& stream,
               const CodeHookValidationRequest& request, bool track_only)
    -> AnalysisOutcome
{
  AnalysisOutcome outcome{};
  const std::size_t count = stream.instructions.size();
  outcome.reached.assign(count, false);
  if (count == 0) { return outcome; }

  const bool enforce_abi = !request.unsafe_mode && !track_only;
  const std::uint64_t continuation =
      request.target_address + request.displaced_source.size();

  std::vector<std::optional<StackState>> entry_state(count);
  std::vector<std::optional<StackState>> exit_state(count);
  std::vector<std::size_t> worklist;
  entry_state[0] = StackState{};
  worklist.push_back(0);

  auto record_exit = [&](EdgeKind kind, const StackState& state) -> void
  {
    const std::string key = StackStateKey(state.delta, state.saved);
    if (kind == EdgeKind::ContinuationExit)
    {
      if (std::ranges::none_of(outcome.continuation_keys,
                               [&](const std::string& seen) -> bool
                               { return seen == key; }))
      {
        outcome.continuation_keys.push_back(key);
      }
    }
    else if (kind == EdgeKind::ExternalExit)
    {
      if (std::ranges::none_of(outcome.terminal_keys,
                               [&](const std::string& seen) -> bool
                               { return seen == key; }))
      {
        outcome.terminal_keys.push_back(key);
      }
    }
  };

  auto fail = [&](ErrorCode code, const char* message) -> void
  {
    if (outcome.failure.IsOk()) { outcome.failure = Error{code, message}; }
  };

  while (!worklist.empty())
  {
    const std::size_t index = worklist.back();
    worklist.pop_back();
    if (!entry_state[index].has_value()) { continue; }
    const DecodedInstruction& decoded = stream.instructions[index];
    outcome.reached[index] = true;

    StackState state = *entry_state[index];
    if (auto applied = ApplyStackEffect(decoded, enforce_abi, state); !applied)
    {
      const Error error = applied.error();
      if (error.Code() == ErrorCode::RelocationUnsupportedPattern && track_only)
      {
        fail(error.Code(),
             "displaced block contains an unsupported instruction");
      }
      else
      {
        fail(error.Code(), error.Message().empty()
                               ? "generated code hook failed validation"
                               : error.Message().data());
      }
      continue;
    }
    exit_state[index] = state;

    const bool last = index + 1 == count;
    auto fallthrough = [&]() -> void
    {
      if (last)
      {
        if (track_only)
        {
          // Displaced-block analysis: reaching the block end IS the
          // continuation exit, with the current stack state (ADR-0015).
          record_exit(EdgeKind::ContinuationExit, state);
          return;
        }
        fail(ErrorCode::CodeInvalidTerminalFlow,
             "generated stream falls off the end without a terminal");
        return;
      }
      const std::size_t next = index + 1;
      if (!entry_state[next].has_value())
      {
        entry_state[next] = state;
        worklist.push_back(next);
        return;
      }
      if (StackStateKey(entry_state[next]->delta, entry_state[next]->saved) !=
          StackStateKey(state.delta, state.saved))
      {
        fail(ErrorCode::CodeValidationFailed,
             "inconsistent stack state at a control-flow merge");
      }
    };

    const BranchInfo& branch = decoded.branch;
    if (branch.kind == BranchKind::Return)
    {
      record_exit(EdgeKind::ExternalExit, state);
      continue;
    }
    if (branch.kind == BranchKind::Call)
    {
      fallthrough();
      continue;
    }

    std::optional<Edge> branch_edge;
    if (branch.kind == BranchKind::Conditional ||
        branch.kind == BranchKind::Unconditional)
    {
      if (branch.relative)
      {
        if (branch.target == continuation)
        {
          branch_edge = Edge{EdgeKind::ContinuationExit, 0};
        }
        else if (auto it = stream.offset_by_address.find(branch.target);
                 it != stream.offset_by_address.end())
        {
          branch_edge = Edge{EdgeKind::Internal, it->second};
        }
        else
        {
          branch_edge = Edge{EdgeKind::ExternalExit, 0};
        }
      }
      else if (branch.indirect)
      {
        if (auto target = AddressTableTarget(decoded, request.image,
                                             request.base_address);
            target.has_value())
        {
          if (*target == continuation)
          {
            branch_edge = Edge{EdgeKind::ContinuationExit, 0};
          }
          else
          {
            branch_edge = Edge{EdgeKind::ExternalExit, 0};
          }
        }
        else if (enforce_abi)
        {
          fail(ErrorCode::CodeValidationFailed,
               "indirect branch target cannot be analyzed in Safe mode");
        }
        else
        {
          branch_edge = Edge{EdgeKind::ExternalExit, 0};
        }
      }
    }

    if (branch.kind == BranchKind::Conditional) { fallthrough(); }
    if (branch.kind == BranchKind::Unconditional ||
        branch.kind == BranchKind::Conditional)
    {
      if (branch_edge.has_value())
      {
        if (branch_edge->kind == EdgeKind::Internal)
        {
          const std::size_t next = branch_edge->target_index;
          if (!entry_state[next].has_value())
          {
            entry_state[next] = state;
            worklist.push_back(next);
          }
          else if (const auto& seeded = *entry_state[next];
                   StackStateKey(seeded.delta, seeded.saved) !=
                   StackStateKey(state.delta, state.saved))
          {
            fail(ErrorCode::CodeValidationFailed,
                 "inconsistent stack state at a control-flow merge");
          }
        }
        else
        {
          record_exit(branch_edge->kind, state);
        }
      }
      else if (!outcome.failure.IsOk())
      {
        // recorded above (indirect Safe failure)
      }
      else if (branch.kind == BranchKind::Unconditional)
      {
        fail(ErrorCode::CodeInvalidTerminalFlow,
             "unconditional branch has no resolvable target");
      }
    }
    if (branch.kind == BranchKind::None || branch.kind == BranchKind::Call)
    {
      fallthrough();
    }
  }
  return outcome;
}

auto ValidateCodeHookBufferImpl(InstructionDecoder& decoder,
                                const CodeHookValidationRequest& request)
    -> Result<void>
{
  if (decoder.Mode() != InstructionSet::X64)
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "x64 validation requires an x64 instruction decoder");
  }
  if (request.code.empty())
  {
    return Fail(ErrorCode::CodeMissingContinuation,
                "generated code hook stream is empty");
  }

  // Expected stack state at the continuation, from the original displaced
  // block. Empty key means "no block" (no continuation exit is legal).
  std::string expected_continuation_key;
  if (!request.displaced_source.empty())
  {
    const CodeHookValidationRequest track_request{
        .code = request.displaced_source,
        .image = request.displaced_source,
        .target_address = request.target_address,
        .displaced_source = request.displaced_source,
        .unsafe_mode = true,
    };
    auto block =
        DecodeStream(decoder, request.displaced_source, request.target_address);
    if (!block)
    {
      return Fail(block.error().Code(),
                  "displaced block does not decode for validation");
    }
    auto outcome = Propagate(*block, track_request, true);
    if (!outcome.failure.IsOk())
    {
      return Fail(ErrorCode::CodeValidationFailed,
                  "displaced block stack state cannot be determined");
    }
    if (outcome.continuation_keys.size() > 1)
    {
      return Fail(ErrorCode::CodeValidationFailed,
                  "displaced block has no unique continuation stack state");
    }
    // No continuation exit (the block always tails elsewhere): leave the
    // expected key empty so continuation-exit comparison is skipped; the
    // generated stream's internal stack/merge structure is still checked.
    if (!outcome.continuation_keys.empty())
    {
      expected_continuation_key = outcome.continuation_keys.front();
    }
  }

  auto stream = DecodeStream(decoder, request.code, request.base_address);
  if (!stream) { return std::unexpected(stream.error()); }

  auto outcome = Propagate(*stream, request, false);
  if (!outcome.failure.IsOk())
  {
    const Error error = outcome.failure;
    return Fail(error.Code(), error.Message().empty()
                                  ? "generated code hook failed validation"
                                  : error.Message().data());
  }

  const bool all_reached = std::ranges::all_of(
      outcome.reached, [](bool seen) -> bool { return seen; });
  if (!all_reached)
  {
    return Fail(ErrorCode::CodeInvalidTerminalFlow,
                "generated code contains unreachable instructions after a "
                "terminal transfer");
  }

  const std::string zero_key = StackStateKey(0, {});
  for (const std::string& key : outcome.terminal_keys)
  {
    if (key != zero_key)
    {
      return Fail(ErrorCode::CodeInvalidTerminalFlow,
                  "generated stream leaves the stack unbalanced at a "
                  "terminal transfer");
    }
  }
  for (const std::string& key : outcome.continuation_keys)
  {
    if (!expected_continuation_key.empty() && key != expected_continuation_key)
    {
      return Fail(ErrorCode::CodeInvalidTerminalFlow,
                  "continuation exit stack state does not match the "
                  "displaced block");
    }
  }
  if (outcome.continuation_keys.empty() && outcome.terminal_keys.empty())
  {
    return Fail(ErrorCode::CodeInvalidTerminalFlow,
                "generated stream has no terminal transfer");
  }
  return Ok();
}

}  // namespace

auto ValidateCodeHookBuffer(InstructionDecoder& decoder,
                            const CodeHookValidationRequest& request)
    -> Result<void>
{ return ValidateCodeHookBufferImpl(decoder, request); }

}  // namespace VeilHook
