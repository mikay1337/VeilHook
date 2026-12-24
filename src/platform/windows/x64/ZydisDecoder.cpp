//==============================================================================
// Zydis-backed x64 decoder backend (Stage 2; ADR-0004).
//
// This is the only translation unit in the project that includes Zydis
// headers (ADR-0004 §A.2). Decoded results are translated into the
// project-owned vocabulary of instruction/decoder/InstructionDecoder.hpp;
// Zydis enums and structures never leave this file.
//==============================================================================

#include "ZydisDecoder.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <string_view>

namespace VeilHook::x64
{

namespace
{

auto RegisterName(ZydisRegister reg) noexcept -> std::string_view
{
  if (reg == ZYDIS_REGISTER_NONE) { return {}; }
  const char* name = ZydisRegisterGetString(reg);
  return name != nullptr ? std::string_view{name} : std::string_view{};
}

auto MnemonicName(ZydisMnemonic mnemonic) noexcept -> std::string_view
{
  if (mnemonic == ZYDIS_MNEMONIC_INVALID) { return {}; }
  const char* name = ZydisMnemonicGetString(mnemonic);
  return name != nullptr ? std::string_view{name} : std::string_view{};
}

auto TranslateAccess(ZydisOperandActions actions) noexcept -> OperandAccess
{
  auto access = OperandAccess::None;
  if ((actions & ZYDIS_OPERAND_ACTION_READ) != 0)
  {
    access = access | OperandAccess::Read;
  }
  if ((actions & ZYDIS_OPERAND_ACTION_WRITE) != 0)
  {
    access = access | OperandAccess::Write;
  }
  if ((actions & ZYDIS_OPERAND_ACTION_CONDREAD) != 0)
  {
    access = access | OperandAccess::ConditionalRead;
  }
  if ((actions & ZYDIS_OPERAND_ACTION_CONDWRITE) != 0)
  {
    access = access | OperandAccess::ConditionalWrite;
  }
  return access;
}

auto TranslateEncoding(const ZydisDecodedInstruction& instruction) noexcept
    -> InstructionEncoding
{
  switch (instruction.encoding)
  {
    case ZYDIS_INSTRUCTION_ENCODING_3DNOW:
      return InstructionEncoding::ThreeDNow;
    case ZYDIS_INSTRUCTION_ENCODING_XOP: return InstructionEncoding::Xop;
    case ZYDIS_INSTRUCTION_ENCODING_VEX: return InstructionEncoding::Vex;
    case ZYDIS_INSTRUCTION_ENCODING_EVEX: return InstructionEncoding::Evex;
    case ZYDIS_INSTRUCTION_ENCODING_MVEX: return InstructionEncoding::Mvex;
    case ZYDIS_INSTRUCTION_ENCODING_LEGACY:
    default:
      return (instruction.attributes & ZYDIS_ATTRIB_HAS_REX) != 0
                 ? InstructionEncoding::Rex
                 : InstructionEncoding::Legacy;
  }
}

auto AbsoluteTarget(const ZydisDecodedInstruction& instruction,
                    const ZydisDecodedOperand& operand,
                    std::uint64_t address) noexcept -> std::uint64_t
{
  ZyanU64 target = 0;
  if (!ZYAN_SUCCESS(
          ZydisCalcAbsoluteAddress(&instruction, &operand, address, &target)))
  {
    return 0;
  }
  return static_cast<std::uint64_t>(target);
}

// Hardware bit for a GPR register's largest enclosing form, for the Stage 8
// register-access metadata. Non-GPR registers (segment, XMM, flags, ...) yield
// 0: only general-purpose writes matter to callee-saved discipline.
auto GprBit(ZydisRegister reg) noexcept -> std::uint16_t
{
  if (reg == ZYDIS_REGISTER_NONE) { return 0; }
  const ZydisRegister largest =
      ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
  switch (largest)
  {
    case ZYDIS_REGISTER_RAX: return static_cast<std::uint16_t>(1U << 0U);
    case ZYDIS_REGISTER_RCX: return static_cast<std::uint16_t>(1U << 1U);
    case ZYDIS_REGISTER_RDX: return static_cast<std::uint16_t>(1U << 2U);
    case ZYDIS_REGISTER_RBX: return static_cast<std::uint16_t>(1U << 3U);
    case ZYDIS_REGISTER_RSP: return static_cast<std::uint16_t>(1U << 4U);
    case ZYDIS_REGISTER_RBP: return static_cast<std::uint16_t>(1U << 5U);
    case ZYDIS_REGISTER_RSI: return static_cast<std::uint16_t>(1U << 6U);
    case ZYDIS_REGISTER_RDI: return static_cast<std::uint16_t>(1U << 7U);
    case ZYDIS_REGISTER_R8: return static_cast<std::uint16_t>(1U << 8U);
    case ZYDIS_REGISTER_R9: return static_cast<std::uint16_t>(1U << 9U);
    case ZYDIS_REGISTER_R10: return static_cast<std::uint16_t>(1U << 10U);
    case ZYDIS_REGISTER_R11: return static_cast<std::uint16_t>(1U << 11U);
    case ZYDIS_REGISTER_R12: return static_cast<std::uint16_t>(1U << 12U);
    case ZYDIS_REGISTER_R13: return static_cast<std::uint16_t>(1U << 13U);
    case ZYDIS_REGISTER_R14: return static_cast<std::uint16_t>(1U << 14U);
    case ZYDIS_REGISTER_R15: return static_cast<std::uint16_t>(1U << 15U);
    default: return 0;
  }
}

// Stage 8 written-register mask + analyzed flag. Explicit writes come from
// operand actions; implicit effects are recognized for the common GPR
// instructions. Everything else is conservatively ... analyzed=false only
// when the instruction plausibly has an implicit GPR write we do not model
// (string ops, multiply/divide families, privileged/IO/system transfers);
// plain instructions with only explicit operands are analyzed.
auto ComputeWrittenGprs(
    const ZydisDecodedInstruction& instruction,
    const std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT>& operands,
    bool& analyzed) noexcept -> std::uint16_t
{
  std::uint16_t mask = 0;
  const auto visible =
      std::min(static_cast<std::size_t>(instruction.operand_count_visible),
               static_cast<std::size_t>(ZYDIS_MAX_OPERAND_COUNT));
  for (std::size_t i = 0; i < visible; ++i)
  {
    const ZydisDecodedOperand& source = operands[i];
    if (source.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN) { continue; }
    if (source.type != ZYDIS_OPERAND_TYPE_REGISTER) { continue; }
    if ((source.actions &
         (ZYDIS_OPERAND_ACTION_WRITE | ZYDIS_OPERAND_ACTION_CONDWRITE)) != 0)
    {
      mask |= GprBit(source.reg.value);
    }
  }

  analyzed = true;
  const ZydisMnemonic mnemonic = instruction.mnemonic;
  auto bit = [](unsigned n) noexcept -> std::uint16_t
  { return static_cast<std::uint16_t>(1U << n); };
  // Implicit multi-register results.
  if (mnemonic == ZYDIS_MNEMONIC_CPUID)
  {
    mask |= bit(0) | bit(1) | bit(2) | bit(3);  // eax/ebx/ecx/edx_leaf
  }
  else if (mnemonic == ZYDIS_MNEMONIC_MUL || mnemonic == ZYDIS_MNEMONIC_DIV ||
           mnemonic == ZYDIS_MNEMONIC_IDIV ||
           mnemonic == ZYDIS_MNEMONIC_RDTSC ||
           mnemonic == ZYDIS_MNEMONIC_RDTSCP ||
           mnemonic == ZYDIS_MNEMONIC_XGETBV ||
           mnemonic == ZYDIS_MNEMONIC_XSETBV)
  {
    // eax/dx result (mul/div ax/dx:ax; rdtsc/xgetbv edx:eax).
    mask |= bit(0) | bit(2);
  }
  else if (mnemonic == ZYDIS_MNEMONIC_LODSB ||
           mnemonic == ZYDIS_MNEMONIC_LODSW ||
           mnemonic == ZYDIS_MNEMONIC_LODSD ||
           mnemonic == ZYDIS_MNEMONIC_LODSQ ||
           mnemonic == ZYDIS_MNEMONIC_MOVSB ||
           mnemonic == ZYDIS_MNEMONIC_MOVSW ||
           mnemonic == ZYDIS_MNEMONIC_MOVSD ||
           mnemonic == ZYDIS_MNEMONIC_MOVSQ ||
           mnemonic == ZYDIS_MNEMONIC_CMPSB ||
           mnemonic == ZYDIS_MNEMONIC_CMPSW ||
           mnemonic == ZYDIS_MNEMONIC_CMPSD ||
           mnemonic == ZYDIS_MNEMONIC_CMPSQ ||
           mnemonic == ZYDIS_MNEMONIC_SCASB ||
           mnemonic == ZYDIS_MNEMONIC_SCASW ||
           mnemonic == ZYDIS_MNEMONIC_SCASD ||
           mnemonic == ZYDIS_MNEMONIC_SCASQ ||
           mnemonic == ZYDIS_MNEMONIC_STOSB ||
           mnemonic == ZYDIS_MNEMONIC_STOSW ||
           mnemonic == ZYDIS_MNEMONIC_STOSD ||
           mnemonic == ZYDIS_MNEMONIC_STOSQ ||
           mnemonic == ZYDIS_MNEMONIC_OUTSB ||
           mnemonic == ZYDIS_MNEMONIC_OUTSW || mnemonic == ZYDIS_MNEMONIC_OUTSD)
  {
    mask |= bit(6) | bit(7);  // rsi/rdi
  }
  else if (instruction.meta.category == ZYDIS_CATEGORY_STRINGOP ||
           instruction.meta.category == ZYDIS_CATEGORY_IO ||
           instruction.meta.category == ZYDIS_CATEGORY_IOSTRINGOP ||
           instruction.meta.category == ZYDIS_CATEGORY_SYSCALL ||
           instruction.meta.category == ZYDIS_CATEGORY_SYSRET ||
           instruction.meta.category == ZYDIS_CATEGORY_INTERRUPT ||
           (instruction.attributes & ZYDIS_ATTRIB_IS_PRIVILEGED) != 0)
  {
    analyzed = false;
  }
  return mask;
}

auto TranslateOperand(const ZydisDecodedInstruction& instruction,
                      const ZydisDecodedOperand& source, std::uint64_t address,
                      bool& rip_relative) -> Operand
{
  Operand out{};
  out.size_bits = source.size;
  out.access = TranslateAccess(source.actions);

  switch (source.type)
  {
    case ZYDIS_OPERAND_TYPE_REGISTER:
      out.kind = OperandKind::Register;
      out.register_name = RegisterName(source.reg.value);
      break;

    case ZYDIS_OPERAND_TYPE_MEMORY:
    {
      out.kind = OperandKind::Memory;
      out.memory.segment = RegisterName(source.mem.segment);
      out.memory.base = RegisterName(source.mem.base);
      out.memory.index = RegisterName(source.mem.index);
      out.memory.scale =
          source.mem.index == ZYDIS_REGISTER_NONE ? 1 : source.mem.scale;
      // Zydis 5 dropped ZydisDecodedOperandMemDisp_::has_displacement: the
      // presence of a displacement byte is now stated by the raw displacement
      // size, and a value is only meaningful when those bytes exist.
      out.memory.has_displacement = source.mem.disp.size != 0;
      out.memory.displacement =
          static_cast<std::int64_t>(source.mem.disp.value);

      const bool is_ip_relative = source.mem.base == ZYDIS_REGISTER_RIP ||
                                  source.mem.base == ZYDIS_REGISTER_EIP;
      if (is_ip_relative)
      {
        out.memory.rip_relative = true;
        out.memory.absolute_address =
            AbsoluteTarget(instruction, source, address);
        out.memory.displacement_offset = instruction.raw.disp.offset;
        out.memory.displacement_size =
            static_cast<std::uint8_t>(instruction.raw.disp.size / 8U);
        rip_relative = true;
      }
      break;
    }

    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
      out.kind = OperandKind::Immediate;
      out.immediate_is_relative = source.imm.is_relative != 0;
      out.immediate_is_signed = source.imm.is_signed != 0;
      out.immediate_value = static_cast<std::uint64_t>(source.imm.value.u);
      break;

    case ZYDIS_OPERAND_TYPE_POINTER: out.kind = OperandKind::Pointer; break;

    default: break;
  }

  return out;
}

auto IsLoopMnemonic(ZydisMnemonic mnemonic) noexcept -> bool
{
  return mnemonic == ZYDIS_MNEMONIC_LOOP || mnemonic == ZYDIS_MNEMONIC_LOOPE ||
         mnemonic == ZYDIS_MNEMONIC_LOOPNE ||
         mnemonic == ZYDIS_MNEMONIC_JRCXZ || mnemonic == ZYDIS_MNEMONIC_JECXZ ||
         mnemonic == ZYDIS_MNEMONIC_JCXZ;
}

auto IsTransactionalMnemonic(ZydisMnemonic mnemonic) noexcept -> bool
{
  return mnemonic == ZYDIS_MNEMONIC_XBEGIN || mnemonic == ZYDIS_MNEMONIC_XEND ||
         mnemonic == ZYDIS_MNEMONIC_XABORT;
}

auto IsSystemTransferCategory(ZydisInstructionCategory category) noexcept
    -> bool
{
  return category == ZYDIS_CATEGORY_INTERRUPT ||
         category == ZYDIS_CATEGORY_SYSCALL ||
         category == ZYDIS_CATEGORY_SYSRET;
}

auto IsIoCategory(ZydisInstructionCategory category) noexcept -> bool
{
  return category == ZYDIS_CATEGORY_IO || category == ZYDIS_CATEGORY_IOSTRINGOP;
}

auto TranslateBranchRange(ZydisBranchType branch_type) noexcept -> BranchRange
{
  switch (branch_type)
  {
    case ZYDIS_BRANCH_TYPE_SHORT: return BranchRange::Short;
    case ZYDIS_BRANCH_TYPE_NEAR: return BranchRange::Near;
    case ZYDIS_BRANCH_TYPE_FAR: return BranchRange::Far;
    case ZYDIS_BRANCH_TYPE_NONE:
    default: return BranchRange::None;
  }
}

auto UnsupportedReasonFor(const ZydisDecodedInstruction& instruction,
                          const DecodedInstruction& decoded) noexcept
    -> UnsupportedReason
{
  if (instruction.mnemonic == ZYDIS_MNEMONIC_INVALID)
  {
    return UnsupportedReason::UnknownInstruction;
  }

  if (instruction.mnemonic == ZYDIS_MNEMONIC_UD0 ||
      instruction.mnemonic == ZYDIS_MNEMONIC_UD1 ||
      instruction.mnemonic == ZYDIS_MNEMONIC_UD2)
  {
    return UnsupportedReason::Trap;
  }

  if (IsLoopMnemonic(instruction.mnemonic))
  {
    return UnsupportedReason::LoopBranch;
  }

  if (IsTransactionalMnemonic(instruction.mnemonic))
  {
    return UnsupportedReason::Transactional;
  }

  if (IsSystemTransferCategory(instruction.meta.category) ||
      instruction.mnemonic == ZYDIS_MNEMONIC_IRET ||
      instruction.mnemonic == ZYDIS_MNEMONIC_IRETD ||
      instruction.mnemonic == ZYDIS_MNEMONIC_IRETQ ||
      instruction.mnemonic == ZYDIS_MNEMONIC_UIRET)
  {
    return UnsupportedReason::SystemTransfer;
  }

  if (IsIoCategory(instruction.meta.category)) { return UnsupportedReason::Io; }

  // Far calls/jumps and far returns use pointer operands or a far branch
  // range; they change CS and are never relocated.
  if (instruction.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR ||
      decoded.branch.range == BranchRange::Far)
  {
    return UnsupportedReason::FarTransfer;
  }
  for (std::uint8_t i = 0; i < decoded.operand_count; ++i)
  {
    if (decoded.operands[i].kind == OperandKind::Pointer)
    {
      return UnsupportedReason::FarTransfer;
    }
  }

  if ((instruction.attributes & ZYDIS_ATTRIB_IS_PRIVILEGED) != 0)
  {
    return UnsupportedReason::Privileged;
  }

  if (instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_3DNOW ||
      instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_XOP ||
      instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_MVEX)
  {
    return UnsupportedReason::UnsupportedEncoding;
  }

  return UnsupportedReason::None;
}

auto DecodeWithZydis(const ZydisDecoder& zydis,
                     std::span<const std::byte> bytes, std::uint64_t address)
    -> Result<DecodedInstruction>
{
  // Copy at most one maximum-length instruction into a local buffer and pass
  // that bounded copy to Zydis. Together with passing the exact byte count this
  // guarantees the decoder input is the supplied span and never extends past
  // it (ADR-0004 §B.4).
  std::array<ZyanU8, ZYDIS_MAX_INSTRUCTION_LENGTH> input{};
  const auto copy_size = std::min(bytes.size(), input.size());
  if (copy_size > 0) { std::memcpy(input.data(), bytes.data(), copy_size); }

  ZydisDecodedInstruction instruction{};
  std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> zydis_operands{};
  const ZyanStatus status = ZydisDecoderDecodeFull(
      &zydis, input.data(), copy_size, &instruction, zydis_operands.data());

  if (!ZYAN_SUCCESS(status))
  {
    if (status == ZYDIS_STATUS_NO_MORE_DATA)
    {
      return Fail(ErrorCode::DecodeTruncated,
                  "instruction is truncated at the end of the supplied bytes");
    }
    if (status == ZYDIS_STATUS_INSTRUCTION_TOO_LONG)
    {
      return Fail(ErrorCode::DecodeFailed,
                  "instruction exceeds the maximum x64 length");
    }
    if (status == ZYAN_STATUS_INVALID_ARGUMENT)
    {
      return Fail(ErrorCode::DecodeFailed,
                  "decoder rejected the bounded input");
    }
    return Fail(ErrorCode::DecodeFailed, "instruction bytes are invalid");
  }

  // Defensive invariant: Zydis must never report a length outside the bounded
  // input or outside the architectural maximum.
  if (instruction.length == 0 || instruction.length > copy_size ||
      instruction.length > kMaxInstructionLength)
  {
    return Fail(ErrorCode::InternalInvariantViolated,
                "decoder reported an instruction length outside the input");
  }

  DecodedInstruction decoded{};
  decoded.address = address;
  decoded.length = instruction.length;
  std::memcpy(decoded.raw.data(), input.data(), instruction.length);
  decoded.encoding = TranslateEncoding(instruction);
  decoded.mnemonic = MnemonicName(instruction.mnemonic);

  const auto visible =
      std::min(static_cast<std::size_t>(instruction.operand_count_visible),
               kMaxInstructionOperands);
  for (std::size_t i = 0; i < visible; ++i)
  {
    const ZydisDecodedOperand& source = zydis_operands[i];
    if (source.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN) { continue; }
    decoded.operands[decoded.operand_count] = TranslateOperand(
        instruction, source, address, decoded.has_rip_relative_operand);
    ++decoded.operand_count;
  }

  // Branch classification.
  BranchKind kind = BranchKind::None;
  const BranchRange range = TranslateBranchRange(instruction.meta.branch_type);
  if (IsLoopMnemonic(instruction.mnemonic)) { kind = BranchKind::Loop; }
  else if (instruction.meta.category == ZYDIS_CATEGORY_CALL)
  {
    kind = BranchKind::Call;
  }
  else if (instruction.meta.category == ZYDIS_CATEGORY_COND_BR &&
           range != BranchRange::None)
  {
    kind = BranchKind::Conditional;
  }
  else if (instruction.meta.category == ZYDIS_CATEGORY_UNCOND_BR &&
           range != BranchRange::None)
  {
    kind = BranchKind::Unconditional;
  }
  else if (instruction.meta.category == ZYDIS_CATEGORY_RET)
  {
    kind = BranchKind::Return;
  }
  else if (instruction.meta.category == ZYDIS_CATEGORY_INTERRUPT)
  {
    kind = BranchKind::Interrupt;
  }

  decoded.branch.kind = kind;
  if (kind != BranchKind::None)
  {
    decoded.branch.range =
        (kind == BranchKind::Return || kind == BranchKind::Interrupt)
            ? BranchRange::None
            : range;

    for (std::uint8_t i = 0; i < decoded.operand_count; ++i)
    {
      const Operand& operand = decoded.operands[i];
      if (operand.kind == OperandKind::Immediate &&
          operand.immediate_is_relative)
      {
        decoded.branch.relative = true;
        for (const auto& raw_imm : instruction.raw.imm)
        {
          if (raw_imm.is_relative != 0)
          {
            decoded.branch.displacement_offset = raw_imm.offset;
            decoded.branch.displacement_size =
                static_cast<std::uint8_t>(raw_imm.size / 8U);
            break;
          }
        }
        // Recompute through Zydis for the signed relative displacement; the
        // project-owned output only carries the resolved target address.
        ZyanU64 target = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                &instruction, &zydis_operands[i], address, &target)))
        {
          decoded.branch.target = static_cast<std::uint64_t>(target);
        }
        break;
      }
    }

    if (!decoded.branch.relative &&
        (kind == BranchKind::Call || kind == BranchKind::Unconditional ||
         kind == BranchKind::Conditional))
    {
      decoded.branch.indirect = true;
    }
  }

  {
    bool clobbers_analyzed = false;
    decoded.written_gpr_mask =
        ComputeWrittenGprs(instruction, zydis_operands, clobbers_analyzed);
    decoded.clobbers_analyzed = clobbers_analyzed;
  }

  decoded.unsupported_reason = UnsupportedReasonFor(instruction, decoded);
  decoded.supported = decoded.unsupported_reason == UnsupportedReason::None;
  return decoded;
}

class ZydisInstructionDecoder final : public InstructionDecoder
{
 public:
  ZydisInstructionDecoder()
  {
    initialized_ = ZYAN_SUCCESS(ZydisDecoderInit(
        &decoder_, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64));
  }

  static auto Create() -> Result<std::unique_ptr<InstructionDecoder>>
  {
    auto created = std::make_unique<ZydisInstructionDecoder>();
    if (!created->initialized_)
    {
      return Fail(ErrorCode::InternalInvariantViolated,
                  "x64 decoder initialization failed");
    }
    return std::unique_ptr<InstructionDecoder>{std::move(created)};
  }

  [[nodiscard]] auto Mode() const noexcept -> InstructionSet override
  { return InstructionSet::X64; }

  auto Decode(std::span<const std::byte> bytes, std::uint64_t address)
      -> Result<DecodedInstruction> override
  { return DecodeWithZydis(decoder_, bytes, address); }

  auto AnalyzeBoundaries(std::span<const std::byte> bytes,
                         std::uint64_t address)
      -> Result<BoundaryAnalysis> override
  {
    BoundaryAnalysis analysis{};
    std::size_t offset = 0;
    while (offset < bytes.size())
    {
      auto decoded = Decode(bytes.subspan(offset), address + offset);
      if (!decoded.has_value()) { return std::unexpected(decoded.error()); }

      InstructionBoundary boundary{};
      boundary.address = decoded->address;
      boundary.offset = offset;
      boundary.length = decoded->length;
      boundary.has_rip_relative_operand = decoded->has_rip_relative_operand;
      boundary.branch = decoded->branch.kind;
      boundary.supported = decoded->supported;
      boundary.unsupported_reason = decoded->unsupported_reason;
      analysis.instructions.push_back(boundary);
      offset += decoded->length;
    }
    analysis.total_length = offset;
    return analysis;
  }

 private:
  ZydisDecoder decoder_{};
  bool initialized_ = false;
};

}  // namespace

auto CreateZydisDecoder() -> Result<std::unique_ptr<InstructionDecoder>>
{ return ZydisInstructionDecoder::Create(); }

}  // namespace VeilHook::x64
