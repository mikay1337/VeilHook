// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_RELOCATION_HPP
#define VEILHOOK_RELOCATION_HPP

//==============================================================================
// Stage 3 x64 relocation and trampoline planning (PRD §12 Stage 3;
// ADR-0004).
//
// Internal interfaces only; no public header is added. Relocation operates on
// caller-supplied bounded bytes plus the target and trampoline addresses. It
// never reads process memory, changes protection, or calls Win32. The memory
// layer owns allocation, protection and cache maintenance; the trampoline
// layer composes these pieces and publishes only validated bytes.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "instruction/decoder/InstructionDecoder.hpp"

namespace VeilHook
{

// Maximum signed displacement representable by an x64 rel32 encoding.
inline constexpr std::int64_t kX64MaxRel32Displacement = 0x7FFFFFFFLL;
inline constexpr std::int64_t kX64MinRel32Displacement = -0x80000000LL;

// Unsigned bit patterns of the negative rel32 bounds, for wrap-around range
// checks against an unsigned delta (avoids signed/unsigned comparisons).
inline constexpr std::uint64_t kX64MinRel32AsUnsigned =
    static_cast<std::uint64_t>(kX64MinRel32Displacement);

// Maximum signed displacement representable by an x64 rel8 encoding.
inline constexpr std::int64_t kX64MaxRel8Displacement = 127;
inline constexpr std::int64_t kX64MinRel8Displacement = -128;

inline constexpr std::uint64_t kX64MinRel8AsUnsigned =
    static_cast<std::uint64_t>(kX64MinRel8Displacement);

//------------------------------------------------------------------------------
// Relocation request
//
// source_bytes is the bounded byte window beginning at source_address. It must
// cover at least minimum_displaced_size bytes; the displaced block ends on the
// first instruction boundary at or after that size. trampoline_address is the
// actual address the relocated stream will execute at, used to recompute every
// relative displacement before publication.
//------------------------------------------------------------------------------
// Output shape of a relocation plan (ADR-0015). `Trampoline` is the Stage 3
// artifact (relocated block + trailing continuation transfer); `InlineBlock`
// is the Stage 8 CodeBuilder inlined form (relocated block only, natural
// fall-through into the generated stream that follows it).
enum class RelocationMode : std::uint8_t
{
  Trampoline,
  InlineBlock,
};

struct RelocationRequest
{
  std::uint64_t source_address = 0;
  std::span<const std::byte> source_bytes;
  std::size_t minimum_displaced_size = 0;
  std::uint64_t trampoline_address = 0;
  RelocationMode mode = RelocationMode::Trampoline;
};

struct RelocatedInstruction
{
  std::size_t source_offset = 0;
  std::uint8_t source_length = 0;
  std::size_t relocated_offset = 0;
  std::uint8_t relocated_length = 0;
  BranchKind branch_kind = BranchKind::None;

  // True when a short branch was widened to a near rel32 encoding.
  bool promoted = false;

  // True when the source branch target lies inside the displaced block (or at
  // its end, which maps to the continuation transfer) rather than outside it.
  bool internal_branch_target = false;

  // True when the instruction has a relative branch operand or a RIP-relative
  // memory operand whose target the validator must verify.
  bool has_target = false;
  std::uint64_t target = 0;

  // True when a RIP-relative memory displacement was rewritten.
  bool rip_relative_rewritten = false;
};

struct RelocationPlan
{
  // RelocationRequest::mode; Trampoline plans end with the continuation
  // transfer, InlineBlock plans end at the fall-through end of the block.
  RelocationMode mode = RelocationMode::Trampoline;
  std::size_t displaced_size = 0;
  std::size_t continuation_offset = 0;
  std::size_t total_size = 0;
  std::uint64_t trampoline_address = 0;
  std::uint64_t continuation_target = 0;
  std::vector<std::byte> bytes;
  std::vector<RelocatedInstruction> instructions;
};

//------------------------------------------------------------------------------
// InstructionRelocator
//
// Architecture-specific relocation planning behind an explicit instruction-set
// mode. A backend returns only a validated plan: bytes, internal target
// mappings, RIP-relative rewrites and the continuation transfer have already
// passed validation before the plan is returned.
//------------------------------------------------------------------------------
class InstructionRelocator
{
 public:
  InstructionRelocator() = default;
  virtual ~InstructionRelocator() = default;

  InstructionRelocator(const InstructionRelocator&) = delete;
  auto operator=(const InstructionRelocator&) -> InstructionRelocator& = delete;
  InstructionRelocator(InstructionRelocator&&) = delete;
  auto operator=(InstructionRelocator&&) -> InstructionRelocator& = delete;

  [[nodiscard]] virtual auto Mode() const noexcept -> InstructionSet = 0;

  [[nodiscard]] virtual auto Plan(InstructionDecoder& decoder,
                                  const RelocationRequest& request)
      -> Result<RelocationPlan> = 0;
};

// Creates the relocation backend compiled for this target. Configurations
// without a compiled backend fail instead of returning a placeholder.
[[nodiscard]] VEILHOOK_API auto CreatePlatformRelocator()
    -> Result<std::unique_ptr<InstructionRelocator>>;

}  // namespace VeilHook

#endif  // VEILHOOK_RELOCATION_HPP
