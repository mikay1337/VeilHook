// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_UNSUPPORTEDINSTRUCTIONDECODER_HPP
#define VEILHOOK_UNSUPPORTEDINSTRUCTIONDECODER_HPP

//==============================================================================
// Fallback decoder for configurations without a compiled decoder backend
// (Stage 2; ADR-0004, PRD §10.3).
//
// Every operation fails with UnsupportedCapability. This is an explicit
// capability failure, not a placeholder that appears to work.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <span>

#include "instruction/decoder/InstructionDecoder.hpp"

namespace VeilHook
{

class UnsupportedInstructionDecoder final : public InstructionDecoder
{
 public:
  [[nodiscard]] auto Mode() const noexcept -> InstructionSet override
  { return InstructionSet::Unknown; }

  auto Decode(std::span<const std::byte> /*bytes*/, std::uint64_t /*address*/)
      -> Result<DecodedInstruction> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no instruction decoder is compiled for this configuration");
  }

  auto AnalyzeBoundaries(std::span<const std::byte> /*bytes*/,
                         std::uint64_t /*address*/)
      -> Result<BoundaryAnalysis> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no instruction decoder is compiled for this configuration");
  }
};

}  // namespace VeilHook

#endif  // VEILHOOK_UNSUPPORTEDINSTRUCTIONDECODER_HPP
