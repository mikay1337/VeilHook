//==============================================================================
// x64 relocation planner (Stage 3; ADR-0004 §C-§E; PRD §12 Stage 3).
//
// The planner works only on bounded caller-supplied source bytes and explicit
// source/trampoline addresses. It never reads process memory, changes
// protection, or emits Win32 calls. Every returned plan has been validated by
// ValidateRelocationPlan.
//==============================================================================

#include "instruction/relocation/X64Relocation.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "instruction/relocation/CodeValidation.hpp"
#include "instruction/relocation/Relocation.hpp"

namespace VeilHook::x64
{

namespace
{

enum class InstructionForm : std::uint8_t
{
  Copy,
  RipRelative,
  NearBranch,
  ShortBranch,
};

struct PlannedItem
{
  DecodedInstruction decoded{};
  InstructionForm form = InstructionForm::Copy;
  std::size_t source_offset = 0;
  std::size_t emitted_size = 0;
  bool conditional_branch = false;
  bool promoted = false;
};

auto Raw(const DecodedInstruction& decoded) noexcept
    -> std::span<const std::byte>
{ return {decoded.raw.data(), decoded.length}; }

auto FitsRel32(std::uint64_t from_address,
               std::uint64_t target_address) noexcept -> bool
{
  const auto delta = target_address - from_address;
  return delta <= static_cast<std::uint64_t>(kX64MaxRel32Displacement) ||
         delta >= kX64MinRel32AsUnsigned;
}

auto FitsRel8(std::uint64_t from_address, std::uint64_t target_address) noexcept
    -> bool
{
  const auto delta = target_address - from_address;
  return delta <= static_cast<std::uint64_t>(kX64MaxRel8Displacement) ||
         delta >= kX64MinRel8AsUnsigned;
}

auto Rel32Bytes(std::uint64_t from_address,
                std::uint64_t target_address) noexcept -> std::uint32_t
{ return static_cast<std::uint32_t>(target_address - from_address); }

auto Rel8Byte(std::uint64_t from_address, std::uint64_t target_address) noexcept
    -> std::uint8_t
{ return static_cast<std::uint8_t>(target_address - from_address); }

void AppendUint32(std::vector<std::byte>& output, std::uint32_t value)
{
  for (std::size_t i = 0; i < 4; ++i)
  {
    output.push_back(static_cast<std::byte>((value >> (i * 8U)) & 0xFFU));
  }
}

void WriteUint32(std::vector<std::byte>& output, std::size_t offset,
                 std::uint32_t value)
{
  for (std::size_t i = 0; i < 4; ++i)
  {
    output[offset + i] = static_cast<std::byte>((value >> (i * 8U)) & 0xFFU);
  }
}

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

auto HasRelativeImmediateOperand(const DecodedInstruction& decoded) noexcept
    -> bool
{
  for (std::uint8_t i = 0; i < decoded.operand_count; ++i)
  {
    const Operand& operand = decoded.operands[i];
    if (operand.kind == OperandKind::Immediate && operand.immediate_is_relative)
    {
      return true;
    }
  }
  return false;
}

auto Classify(const DecodedInstruction& decoded, std::size_t source_offset)
    -> Result<PlannedItem>
{
  if (!decoded.supported)
  {
    return Fail(ErrorCode::RelocationUnsupportedPattern,
                "displaced block contains an instruction that cannot be "
                "relocated safely");
  }
  if (decoded.length == 0 || decoded.length > kMaxInstructionLength ||
      decoded.operand_count > kMaxInstructionOperands)
  {
    return Fail(ErrorCode::InternalInvariantViolated,
                "decoder returned inconsistent instruction metadata");
  }
  if (!decoded.branch.relative && (HasRelativeImmediateOperand(decoded) ||
                                   (decoded.branch.displacement_size != 0)))
  {
    return Fail(ErrorCode::RelocationUnsupportedPattern,
                "relative immediate metadata is inconsistent");
  }

  PlannedItem item{};
  item.decoded = decoded;
  item.source_offset = source_offset;
  item.emitted_size = decoded.length;

  if (decoded.branch.relative)
  {
    if (decoded.has_rip_relative_operand)
    {
      return Fail(ErrorCode::RelocationUnsupportedPattern,
                  "relative branch with a RIP-relative operand is not "
                  "supported");
    }

    const auto raw = Raw(decoded);
    const bool near_call = decoded.branch.kind == BranchKind::Call &&
                           decoded.branch.range == BranchRange::Near &&
                           decoded.length == 5 && raw[0] == std::byte{0xE8};
    const bool near_jump = decoded.branch.kind == BranchKind::Unconditional &&
                           decoded.branch.range == BranchRange::Near &&
                           decoded.length == 5 && raw[0] == std::byte{0xE9};
    const bool near_conditional =
        decoded.branch.kind == BranchKind::Conditional &&
        decoded.branch.range == BranchRange::Near && decoded.length == 6 &&
        raw[0] == std::byte{0x0F} &&
        (std::to_integer<std::uint8_t>(raw[1]) & 0xF0U) == 0x80U;
    const bool short_jump = decoded.branch.kind == BranchKind::Unconditional &&
                            decoded.branch.range == BranchRange::Short &&
                            decoded.length == 2 && raw[0] == std::byte{0xEB};
    const bool short_conditional =
        decoded.branch.kind == BranchKind::Conditional &&
        decoded.branch.range == BranchRange::Short && decoded.length == 2 &&
        (std::to_integer<std::uint8_t>(raw[0]) & 0xF0U) == 0x70U;

    if (near_call || near_jump || near_conditional)
    {
      if (decoded.branch.displacement_size != 4 ||
          decoded.branch.displacement_offset != decoded.length - 4)
      {
        return Fail(ErrorCode::RelocationUnsupportedPattern,
                    "relative near branch does not expose a canonical "
                    "rel32 displacement");
      }
      item.form = InstructionForm::NearBranch;
      item.conditional_branch = near_conditional;
      return item;
    }

    if (short_jump || short_conditional)
    {
      if (decoded.branch.displacement_size != 1 ||
          decoded.branch.displacement_offset != decoded.length - 1)
      {
        return Fail(ErrorCode::RelocationUnsupportedPattern,
                    "relative short branch does not expose a canonical "
                    "rel8 displacement");
      }
      item.form = InstructionForm::ShortBranch;
      item.conditional_branch = short_conditional;
      return item;
    }

    return Fail(ErrorCode::RelocationUnsupportedPattern,
                "relative branch encoding is not supported for relocation");
  }

  if (decoded.has_rip_relative_operand)
  {
    const Operand* memory = FindRipRelativeOperand(decoded);
    if (memory == nullptr || memory->memory.displacement_size != 4 ||
        memory->memory.base != "rip" ||
        static_cast<std::size_t>(memory->memory.displacement_offset) + 4 >
            decoded.length)
    {
      return Fail(ErrorCode::RelocationUnsupportedPattern,
                  "RIP-relative operand does not expose a canonical "
                  "disp32 field");
    }
    item.form = InstructionForm::RipRelative;
    return item;
  }

  item.form = InstructionForm::Copy;
  return item;
}

auto ResolveBranchTarget(const DecodedInstruction& decoded,
                         std::uint64_t source_address,
                         std::size_t displaced_size,
                         std::uint64_t trampoline_address,
                         const std::vector<PlannedItem>& items,
                         const std::vector<std::size_t>& relocated_offsets,
                         std::size_t continuation_offset, bool& internal,
                         bool inline_block = false) -> Result<std::uint64_t>
{
  const auto target = decoded.branch.target;
  internal = false;
  if (target < source_address) { return target; }

  const auto difference = target - source_address;
  if (difference > displaced_size) { return target; }

  if (difference == displaced_size)
  {
    internal = true;
    // Trampoline mode targets its appended continuation transfer (which
    // jumps to the continuation). Inline mode has no transfer: the branch
    // goes directly to the original continuation address (ADR-0015).
    return inline_block ? source_address + displaced_size
                        : trampoline_address + continuation_offset;
  }

  for (std::size_t i = 0; i < items.size(); ++i)
  {
    if (items[i].source_offset == difference)
    {
      internal = true;
      return trampoline_address + relocated_offsets[i];
    }
  }

  return Fail(ErrorCode::RelocationUnsupportedPattern,
              "branch targets the middle of a displaced instruction");
}

auto ComputeOffsets(const std::vector<PlannedItem>& items,
                    std::vector<std::size_t>& offsets) -> std::size_t
{
  offsets.resize(items.size());
  std::size_t offset = 0;
  for (std::size_t i = 0; i < items.size(); ++i)
  {
    offsets[i] = offset;
    offset += items[i].emitted_size;
  }
  return offset;
}

void AppendRaw(std::vector<std::byte>& output,
               const DecodedInstruction& decoded)
{
  output.insert(output.end(), decoded.raw.begin(),
                decoded.raw.begin() + decoded.length);
}

auto BuildPlan(InstructionDecoder& decoder, const RelocationRequest& request,
               std::vector<PlannedItem>& items, std::size_t displaced_size)
    -> Result<RelocationPlan>
{
  // A promoted short branch grows a two-byte encoding to at most six bytes, so
  // every relocated stream fits in three times the displaced size plus the
  // five-byte continuation transfer. Reject arithmetic that could overflow
  // before the layout passes start computing absolute target addresses.
  if (displaced_size > (std::numeric_limits<std::size_t>::max() - 5) / 3)
  {
    return Fail(ErrorCode::RelocationFailed,
                "displaced block size overflows the relocated size");
  }
  const auto max_total_size = (displaced_size * 3) + 5;
  if (request.trampoline_address >
      std::numeric_limits<std::uint64_t>::max() - max_total_size)
  {
    return Fail(ErrorCode::RelocationOutOfRange,
                "trampoline address range overflows");
  }

  std::vector<std::size_t> offsets;
  std::size_t continuation_offset = 0;
  const bool inline_block = request.mode == RelocationMode::InlineBlock;

  // Inline blocks widen every short branch to rel32 up front: the layout is
  // then independent of the emission address, which the Stage 8 two-pass
  // protocol requires (ADR-0015).
  if (inline_block)
  {
    for (auto& item : items)
    {
      if (item.form == InstructionForm::ShortBranch)
      {
        item.promoted = true;
        item.emitted_size = item.conditional_branch ? 6 : 5;
      }
    }
  }

  // Short branches are widened only when their relocated displacement no
  // longer fits rel8. Promotions are monotonic; each promotion recomputes the
  // whole layout from scratch so every internal target mapping and offset is
  // recalculated against the final promoted layout before emission
  // (ADR-0004 §C.5, §D.6).
  std::size_t promotions = 0;
  while (true)
  {
    continuation_offset = ComputeOffsets(items, offsets);
    std::size_t promote_index = items.size();
    for (std::size_t i = 0; i < items.size(); ++i)
    {
      const PlannedItem& item = items[i];
      if (item.form != InstructionForm::ShortBranch || item.promoted)
      {
        continue;
      }

      bool internal = false;
      auto target = ResolveBranchTarget(
          item.decoded, request.source_address, displaced_size,
          request.trampoline_address, items, offsets, continuation_offset,
          internal, inline_block);
      if (!target) { return std::unexpected(target.error()); }

      const auto from =
          request.trampoline_address + offsets[i] + item.emitted_size;
      if (!FitsRel8(from, *target))
      {
        promote_index = i;
        break;
      }
    }

    if (promote_index == items.size()) { break; }
    PlannedItem& promoting = items[promote_index];
    promoting.promoted = true;
    promoting.emitted_size = promoting.conditional_branch ? 6 : 5;
    ++promotions;
    if (promotions > items.size())
    {
      return Fail(ErrorCode::InternalInvariantViolated,
                  "short-branch promotion did not converge");
    }
  }

  continuation_offset = ComputeOffsets(items, offsets);
  const auto continuation_target = request.source_address + displaced_size;
  if (continuation_offset > std::numeric_limits<std::size_t>::max() - 5 ||
      request.trampoline_address >
          std::numeric_limits<std::uint64_t>::max() - (continuation_offset + 5))
  {
    return Fail(ErrorCode::RelocationOutOfRange,
                "trampoline address range overflows");
  }

  RelocationPlan plan{};
  plan.mode = request.mode;
  plan.displaced_size = displaced_size;
  plan.continuation_offset = continuation_offset;
  plan.trampoline_address = request.trampoline_address;
  plan.continuation_target = continuation_target;
  plan.bytes.reserve(continuation_offset +
                     (inline_block ? std::size_t{0} : std::size_t{5}));
  plan.instructions.reserve(items.size());

  for (std::size_t i = 0; i < items.size(); ++i)
  {
    const PlannedItem& item = items[i];
    const DecodedInstruction& decoded = item.decoded;
    const auto start = offsets[i];
    const auto new_address = request.trampoline_address + start;

    RelocatedInstruction info{};
    info.source_offset = item.source_offset;
    info.source_length = decoded.length;
    info.relocated_offset = start;
    info.relocated_length = static_cast<std::uint8_t>(item.emitted_size);
    info.branch_kind = decoded.branch.kind;

    switch (item.form)
    {
      case InstructionForm::Copy:
      {
        AppendRaw(plan.bytes, decoded);
        break;
      }

      case InstructionForm::RipRelative:
      {
        const Operand* memory = FindRipRelativeOperand(decoded);
        if (memory == nullptr || memory->memory.displacement_size != 4)
        {
          return Fail(ErrorCode::InternalInvariantViolated,
                      "classified RIP-relative operand is missing metadata");
        }
        const auto target = memory->memory.absolute_address;
        const auto next = new_address + item.emitted_size;
        if (!FitsRel32(next, target))
        {
          return Fail(ErrorCode::RelocationOutOfRange,
                      "rewritten RIP-relative displacement is out of range");
        }
        AppendRaw(plan.bytes, decoded);
        WriteUint32(plan.bytes, start + memory->memory.displacement_offset,
                    Rel32Bytes(next, target));
        info.has_target = true;
        info.target = target;
        info.rip_relative_rewritten = true;
        break;
      }

      case InstructionForm::NearBranch:
      {
        bool internal = false;
        auto target =
            ResolveBranchTarget(decoded, request.source_address, displaced_size,
                                request.trampoline_address, items, offsets,
                                continuation_offset, internal, inline_block);
        if (!target) { return std::unexpected(target.error()); }

        const auto next = new_address + item.emitted_size;
        if (!FitsRel32(next, *target))
        {
          return Fail(ErrorCode::RelocationOutOfRange,
                      "relocated branch displacement is out of range");
        }
        AppendRaw(plan.bytes, decoded);
        WriteUint32(plan.bytes, start + decoded.branch.displacement_offset,
                    Rel32Bytes(next, *target));
        info.has_target = true;
        info.target = *target;
        info.internal_branch_target = internal;
        break;
      }

      case InstructionForm::ShortBranch:
      {
        bool internal = false;
        auto target =
            ResolveBranchTarget(decoded, request.source_address, displaced_size,
                                request.trampoline_address, items, offsets,
                                continuation_offset, internal, inline_block);
        if (!target) { return std::unexpected(target.error()); }

        if (!item.promoted)
        {
          const auto next = new_address + item.emitted_size;
          if (!FitsRel8(next, *target))
          {
            return Fail(ErrorCode::RelocationOutOfRange,
                        "short branch no longer reaches after relocation");
          }
          AppendRaw(plan.bytes, decoded);
          plan.bytes[start + decoded.branch.displacement_offset] =
              static_cast<std::byte>(Rel8Byte(next, *target));
        }
        else if (item.conditional_branch)
        {
          const auto next = new_address + item.emitted_size;
          if (!FitsRel32(next, *target))
          {
            return Fail(ErrorCode::RelocationOutOfRange,
                        "promoted conditional branch is out of range");
          }
          const auto condition =
              std::to_integer<std::uint8_t>(decoded.raw[0]) & 0x0FU;
          plan.bytes.push_back(std::byte{0x0F});
          plan.bytes.push_back(static_cast<std::byte>(0x80U | condition));
          AppendUint32(plan.bytes, Rel32Bytes(next, *target));
        }
        else
        {
          const auto next = new_address + item.emitted_size;
          if (!FitsRel32(next, *target))
          {
            return Fail(ErrorCode::RelocationOutOfRange,
                        "promoted unconditional branch is out of range");
          }
          plan.bytes.push_back(std::byte{0xE9});
          AppendUint32(plan.bytes, Rel32Bytes(next, *target));
        }

        info.promoted = item.promoted;
        info.has_target = true;
        info.target = *target;
        info.internal_branch_target = internal;
        break;
      }
    }

    plan.instructions.push_back(info);
  }

  if (!inline_block)
  {
    // Mandatory continuation transfer to the first byte after the displaced
    // block (ADR-0004 §C.5, instruction-relocation.md §4). Inline blocks
    // (ADR-0015) fall through instead.
    const auto continuation_address =
        request.trampoline_address + continuation_offset;
    const auto continuation_end = continuation_address + 5;
    if (!FitsRel32(continuation_end, continuation_target))
    {
      return Fail(ErrorCode::RelocationOutOfRange,
                  "continuation transfer is out of rel32 range");
    }
    plan.bytes.push_back(std::byte{0xE9});
    AppendUint32(plan.bytes, Rel32Bytes(continuation_end, continuation_target));
  }
  plan.total_size = plan.bytes.size();

  auto validated = ValidateRelocationPlan(decoder, plan);
  if (!validated) { return std::unexpected(validated.error()); }
  return plan;
}

class X64Relocator final : public InstructionRelocator
{
 public:
  [[nodiscard]] auto Mode() const noexcept -> InstructionSet override
  { return InstructionSet::X64; }

  [[nodiscard]] auto Plan(InstructionDecoder& decoder,
                          const RelocationRequest& request)
      -> Result<RelocationPlan> override
  { return PlanX64Relocation(decoder, request); }
};

}  // namespace

auto PlanX64Relocation(InstructionDecoder& decoder,
                       const RelocationRequest& request)
    -> Result<RelocationPlan>
{
  if (decoder.Mode() != InstructionSet::X64)
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "x64 relocation requires an x64 instruction decoder");
  }
  if (request.minimum_displaced_size == 0)
  {
    return Fail(ErrorCode::RelocationFailed,
                "minimum displaced size must be non-zero");
  }
  if (request.source_bytes.empty())
  {
    return Fail(ErrorCode::DecodeTruncated,
                "source bytes do not cover the displaced block");
  }
  if (request.source_address >
      std::numeric_limits<std::uint64_t>::max() - request.source_bytes.size())
  {
    return Fail(ErrorCode::RelocationFailed, "source range overflows");
  }

  std::vector<DecodedInstruction> decoded;
  std::size_t offset = 0;
  while (offset < request.minimum_displaced_size)
  {
    if (offset >= request.source_bytes.size())
    {
      return Fail(ErrorCode::DecodeTruncated,
                  "source bytes end before the displaced block is covered");
    }
    auto instruction = decoder.Decode(request.source_bytes.subspan(offset),
                                      request.source_address + offset);
    if (!instruction) { return std::unexpected(instruction.error()); }
    if (instruction->length == 0 ||
        instruction->length > request.source_bytes.size() - offset ||
        instruction->length > kMaxInstructionLength ||
        instruction->operand_count > kMaxInstructionOperands)
    {
      return Fail(ErrorCode::InternalInvariantViolated,
                  "decoder returned an instruction outside the bounded "
                  "source");
    }
    offset += instruction->length;
    decoded.push_back(*instruction);
  }
  const auto displaced_size = offset;

  std::vector<PlannedItem> items;
  items.reserve(decoded.size());
  std::size_t source_offset = 0;
  for (const auto& instruction : decoded)
  {
    auto classified = Classify(instruction, source_offset);
    if (!classified) { return std::unexpected(classified.error()); }
    source_offset += instruction.length;
    items.push_back(*classified);
  }

  return BuildPlan(decoder, request, items, displaced_size);
}

auto CreateX64Relocator() -> Result<std::unique_ptr<InstructionRelocator>>
{
  return std::unique_ptr<InstructionRelocator>{
      std::make_unique<X64Relocator>()};
}

}  // namespace VeilHook::x64
