// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_INSTRUCTIONDECODER_HPP
#define VEILHOOK_INSTRUCTIONDECODER_HPP

//==============================================================================
// Stage 2 instruction decoding abstraction (PRD §4.2, §12 Stage 2; ADR-0004).
//
// Internal interface: upper layers interact with InstructionDecoder and the
// project-owned metadata types below. Zydis is an implementation detail of
// the x64 backend and must never appear in this header or above it
// (ADR-0004 §A.2). The decoder never reads beyond the supplied byte range and
// never fetches process memory (ADR-0004 §B.4).
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"

namespace VeilHook
{

// Maximum x64 instruction length in bytes (Intel SDM). The project vocabulary
// fixes this so callers do not depend on a decoder implementation constant.
inline constexpr std::size_t kMaxInstructionLength = 15;

// Maximum number of explicit (visible) operands for project metadata.
inline constexpr std::size_t kMaxInstructionOperands = 5;

//------------------------------------------------------------------------------
// Instruction set / execution mode
//
// Separate from Architecture (ADR-0011 §1, ADR-0004 §A.1): an InstructionSet
// identifies the instruction set or execution mode used to decode target
// instructions. Only X64 has a backend in Stage 2; the remaining values exist
// so selection can fail explicitly instead of routing to the x64 decoder
// (ADR-0004 §A.2).
//------------------------------------------------------------------------------
enum class InstructionSet : std::uint8_t
{
  Unknown = 0,
  X64,
  X86,
  Arm64,
  Arm32,
};

//------------------------------------------------------------------------------
// Instruction encoding form
//------------------------------------------------------------------------------
enum class InstructionEncoding : std::uint8_t
{
  Legacy,
  Rex,
  ThreeDNow,
  Vex,
  Evex,
  Xop,
  Mvex,
};

//------------------------------------------------------------------------------
// Operand metadata (project-owned, independent of any decoder library)
//------------------------------------------------------------------------------
enum class OperandKind : std::uint8_t
{
  Register,
  Memory,
  Immediate,
  Pointer,
};

enum class OperandAccess : std::uint8_t
{
  None = 0,
  Read = 1U << 0,
  Write = 1U << 1,
  ConditionalRead = 1U << 2,
  ConditionalWrite = 1U << 3,
};

constexpr auto operator|(OperandAccess lhs, OperandAccess rhs) noexcept
    -> OperandAccess
{
  return static_cast<OperandAccess>(static_cast<std::uint8_t>(lhs) |
                                    static_cast<std::uint8_t>(rhs));
}

constexpr auto operator&(OperandAccess lhs, OperandAccess rhs) noexcept
    -> OperandAccess
{
  return static_cast<OperandAccess>(static_cast<std::uint8_t>(lhs) &
                                    static_cast<std::uint8_t>(rhs));
}

constexpr auto HasAccess(OperandAccess value, OperandAccess flag) noexcept
    -> bool
{ return (value & flag) == flag; }

struct MemoryOperand
{
  std::string_view segment;
  std::string_view base;
  std::string_view index;
  std::uint8_t scale = 1;
  bool has_displacement = false;
  std::int64_t displacement = 0;

  // True for a RIP-relative memory operand (mod=00, rm=101 in 64-bit mode).
  // absolute_address is computed as address + instruction length + displacement
  // and is valid only when rip_relative is true.
  bool rip_relative = false;
  std::uint64_t absolute_address = 0;

  // Location of the encoded displacement field within the instruction bytes
  // (byte offset and size) for RIP/EIP-relative operands. Relocation validates
  // this metadata before any rewrite; size is zero when the operand is not
  // IP-relative.
  std::uint8_t displacement_offset = 0;
  std::uint8_t displacement_size = 0;
};

struct Operand
{
  OperandKind kind = OperandKind::Register;
  std::uint16_t size_bits = 0;
  OperandAccess access = OperandAccess::None;

  // Register operand; empty otherwise.
  std::string_view register_name;

  // Memory operand; meaningful only when kind == OperandKind::Memory.
  MemoryOperand memory{};

  // Immediate operand; meaningful only when kind == OperandKind::Immediate.
  bool immediate_is_relative = false;
  bool immediate_is_signed = false;
  std::uint64_t immediate_value = 0;
};

//------------------------------------------------------------------------------
// Branch classification
//------------------------------------------------------------------------------
enum class BranchKind : std::uint8_t
{
  None,
  Conditional,
  Unconditional,
  Call,
  Return,
  Loop,
  Interrupt,
};

enum class BranchRange : std::uint8_t
{
  None,
  Short,
  Near,
  Far,
};

struct BranchInfo
{
  BranchKind kind = BranchKind::None;
  BranchRange range = BranchRange::None;

  // True when the branch target is encoded as a relative displacement from
  // the end of the instruction; target is then valid.
  bool relative = false;

  // True when the branch target comes from a register or memory operand.
  bool indirect = false;

  // Absolute target address for relative branches (address + length + disp).
  std::uint64_t target = 0;

  // Location of the encoded relative displacement field within the instruction
  // bytes (byte offset and size). Valid only when relative is true.
  std::uint8_t displacement_offset = 0;
  std::uint8_t displacement_size = 0;
};

//------------------------------------------------------------------------------
// Explicit unsupported-instruction classification
//
// An unsupported instruction is still decoded structurally so callers can
// report precisely why it cannot be relocated, but it is never classified as
// supported and must not be copied through as if relocation were safe
// (PRD §12 Stage 2; ADR-0004 §B.4).
//------------------------------------------------------------------------------
enum class UnsupportedReason : std::uint8_t
{
  None,
  UnknownInstruction,
  Trap,
  SystemTransfer,
  Io,
  LoopBranch,
  Transactional,
  FarTransfer,
  Privileged,
  UnsupportedEncoding,
};

struct DecodedInstruction
{
  std::uint64_t address = 0;
  std::uint8_t length = 0;
  std::array<std::byte, kMaxInstructionLength> raw{};
  InstructionEncoding encoding = InstructionEncoding::Legacy;
  std::string_view mnemonic;
  std::array<Operand, kMaxInstructionOperands> operands{};
  std::uint8_t operand_count = 0;
  BranchInfo branch{};
  bool has_rip_relative_operand = false;

  // Stage 8 analysis metadata (PRD §6.5; ADR-0015): one bit per 64-bit GPR
  // hardware number (0=rax ... 15=r15) for registers this instruction writes
  // (explicit destinations plus implicit writes: e.g. `cpuid` writes
  // rax/rbx/rcx/rdx, `mul` writes rdx:rax). `clobbers_analyzed` is false when
  // the backend cannot state the full written-register set; structural Safe
  // validation rejects such instructions, Unsafe admits them.
  std::uint16_t written_gpr_mask = 0;
  bool clobbers_analyzed = false;

  bool supported = false;
  UnsupportedReason unsupported_reason = UnsupportedReason::None;
};

//------------------------------------------------------------------------------
// Instruction-boundary analysis
//------------------------------------------------------------------------------
struct InstructionBoundary
{
  std::uint64_t address = 0;
  std::size_t offset = 0;
  std::uint8_t length = 0;
  bool has_rip_relative_operand = false;
  BranchKind branch = BranchKind::None;
  bool supported = false;
  UnsupportedReason unsupported_reason = UnsupportedReason::None;
};

struct BoundaryAnalysis
{
  std::vector<InstructionBoundary> instructions;
  std::size_t total_length = 0;
};

//------------------------------------------------------------------------------
// InstructionDecoder
//
// Architecture-independent decoding abstraction. Implementations must:
//   - decode only within the supplied std::span bounds;
//   - classify truncated input as DecodeTruncated (401) and invalid input as
//     DecodeFailed (400);
//   - treat address as the address of bytes[0] for relative and RIP-relative
//     interpretation;
//   - report unsupported instructions explicitly via supported /
//     unsupported_reason, never as silently copyable supported instructions;
//   - never change page protection or fetch process memory.
//------------------------------------------------------------------------------
class InstructionDecoder
{
 public:
  InstructionDecoder() = default;
  virtual ~InstructionDecoder() = default;

  InstructionDecoder(const InstructionDecoder&) = delete;
  auto operator=(const InstructionDecoder&) -> InstructionDecoder& = delete;
  InstructionDecoder(InstructionDecoder&&) = delete;
  auto operator=(InstructionDecoder&&) -> InstructionDecoder& = delete;

  // The instruction set / execution mode this decoder validates and decodes.
  [[nodiscard]] virtual auto Mode() const noexcept -> InstructionSet = 0;

  // Decodes one instruction starting at bytes[0]. The returned raw bytes are
  // an owned copy of bytes[0..length) and never extend past the supplied span.
  [[nodiscard]] virtual auto Decode(std::span<const std::byte> bytes,
                                    std::uint64_t address)
      -> Result<DecodedInstruction> = 0;

  // Decodes a contiguous instruction stream within the supplied span. Every
  // boundary is a real decoded instruction boundary; a trailing partial
  // instruction fails with DecodeTruncated, an invalid encoding with
  // DecodeFailed. Unsupported instructions are kept as boundary entries with
  // supported == false rather than omitted or invented.
  [[nodiscard]] virtual auto AnalyzeBoundaries(std::span<const std::byte> bytes,
                                               std::uint64_t address)
      -> Result<BoundaryAnalysis> = 0;
};

//------------------------------------------------------------------------------
// Decoder backend selection
//
// Explicit per-instruction-set selection (ADR-0004 §A.2). Requesting an
// instruction set without a backend returns UnsupportedArchitecture (201);
// requesting a backend that was not compiled into this configuration returns
// UnsupportedCapability (202). Neither falls back to the x64 decoder.
//------------------------------------------------------------------------------
[[nodiscard]] VEILHOOK_API auto CreateInstructionDecoder(InstructionSet set)
    -> Result<std::unique_ptr<InstructionDecoder>>;

// Creates the decoder backend compiled for this target. When no decoder
// backend is compiled (unsupported opt-in configuration), the returned decoder
// fails every operation with UnsupportedCapability rather than acting as a
// placeholder (PRD §10.3).
//
// VEILHOOK_API is required so internal test executables can reach the factory
// from the shared-library build; this header is not installed.
[[nodiscard]] VEILHOOK_API auto CreatePlatformInstructionDecoder()
    -> Result<std::unique_ptr<InstructionDecoder>>;

}  // namespace VeilHook

#endif  // VEILHOOK_INSTRUCTIONDECODER_HPP
