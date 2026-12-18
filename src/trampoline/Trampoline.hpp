// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_TRAMPOLINE_HPP
#define VEILHOOK_TRAMPOLINE_HPP

//==============================================================================
// Stage 3 trampoline construction and lifetime (PRD §12 Stage 3; ADR-0004).
//
// A Trampoline is a move-only owning handle over executable memory allocated
// near the target so the continuation and rewritten branch displacements stay
// in rel32 range. Creation reads the displaced source bytes through
// MemoryOperations, plans and validates relocation, publishes the bytes under
// an explicit protection guard, restores executable protection and flushes the
// instruction cache. The trampoline is independent of any patch activation:
// building it never modifies the target bytes.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "memory/MemoryOperations.hpp"

namespace VeilHook
{

struct TrampolineRequest
{
  std::uint64_t target_address = 0;
  std::size_t minimum_displaced_size = 0;
};

class Trampoline
{
 public:
  Trampoline() = delete;
  ~Trampoline() = default;

  Trampoline(const Trampoline&) = delete;
  auto operator=(const Trampoline&) -> Trampoline& = delete;

  VEILHOOK_API Trampoline(Trampoline&& other) noexcept;
  VEILHOOK_API auto operator=(Trampoline&& other) noexcept -> Trampoline&;

  [[nodiscard]] VEILHOOK_API auto Release() noexcept -> Result<void>;

  [[nodiscard]] VEILHOOK_API auto valid() const noexcept -> bool;
  [[nodiscard]] VEILHOOK_API auto address() const noexcept -> std::uintptr_t;

  // Size of the validated generated code (relocated instructions plus the
  // continuation transfer), not the rounded allocation size.
  [[nodiscard]] VEILHOOK_API auto size() const noexcept -> std::size_t;
  [[nodiscard]] VEILHOOK_API auto target_address() const noexcept
      -> std::uint64_t;
  [[nodiscard]] VEILHOOK_API auto displaced_size() const noexcept
      -> std::size_t;

  // Byte offset within the trampoline of the trailing transfer.
  [[nodiscard]] VEILHOOK_API auto continuation_offset() const noexcept
      -> std::size_t;

  // Destination address of the continuation transfer
  // (target_address + displaced_size).
  [[nodiscard]] VEILHOOK_API auto continuation_address() const noexcept
      -> std::uint64_t;

  // The exact displaced source bytes this trampoline was planned from
  // (Stage 8: fed to emit_relocated_code(); ADR-0015). Guarantee: the bytes
  // are the validated input of the relocation plan, not a later re-read.
  [[nodiscard]] VEILHOOK_API auto displaced_bytes() const noexcept
      -> std::span<const std::byte>;

 private:
  friend VEILHOOK_API auto CreatePlatformTrampoline(
      InstructionDecoder& decoder, MemoryOperations& memory,
      const TrampolineRequest& request) -> Result<Trampoline>;

  Trampoline(Allocation allocation, std::uint64_t target_address,
             std::size_t displaced_size, std::size_t continuation_offset,
             std::uint64_t continuation_address, std::size_t code_size,
             std::vector<std::byte> displaced_bytes) noexcept;

  Allocation allocation_;
  std::uint64_t target_address_ = 0;
  std::size_t displaced_size_ = 0;
  std::size_t continuation_offset_ = 0;
  std::uint64_t continuation_address_ = 0;
  std::size_t code_size_ = 0;
  std::vector<std::byte> displaced_bytes_;
};

// Builds a validated x64 trampoline for the displaced block beginning at the
// request's target address. The target bytes are only read, never modified.
[[nodiscard]] VEILHOOK_API auto CreatePlatformTrampoline(
    InstructionDecoder& decoder, MemoryOperations& memory,
    const TrampolineRequest& request) -> Result<Trampoline>;

}  // namespace VeilHook

#endif  // VEILHOOK_TRAMPOLINE_HPP
