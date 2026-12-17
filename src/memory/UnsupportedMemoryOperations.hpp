// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_UNSUPPORTEDMEMORYOPERATIONS_HPP
#define VEILHOOK_UNSUPPORTEDMEMORYOPERATIONS_HPP

//==============================================================================
// Fallback memory backend for configurations without a compiled backend
// (Stage 1; ADR-0003 item 1, PRD §10.3).
//
// Every operation fails with UnsupportedCapability. This is explicit
// capability failure, not a placeholder that appears to work.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <span>

#include "memory/MemoryOperations.hpp"

namespace VeilHook
{

class UnsupportedMemoryOperations final : public MemoryOperations
{
 public:
  auto Query(std::uintptr_t /*address*/) -> Result<MemoryRegionInfo> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no memory backend is compiled for this configuration");
  }

  auto Read(std::uintptr_t /*address*/, std::span<std::byte> /*out*/)
      -> Result<void> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no memory backend is compiled for this configuration");
  }

  auto Write(std::uintptr_t /*address*/, std::span<const std::byte> /*data*/)
      -> Result<void> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no memory backend is compiled for this configuration");
  }

  auto Protect(std::uintptr_t /*address*/, std::size_t /*size*/,
               PageProtection /*protection*/) -> Result<PageProtection> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no memory backend is compiled for this configuration");
  }

  auto Allocate(std::size_t /*size*/, std::size_t /*alignment*/)
      -> Result<Allocation> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no memory backend is compiled for this configuration");
  }

  auto AllocateExecutable(std::size_t /*size*/, std::size_t /*alignment*/)
      -> Result<Allocation> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no memory backend is compiled for this configuration");
  }

  auto AllocateNear(const NearAllocationRequest& /*request*/)
      -> Result<Allocation> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no memory backend is compiled for this configuration");
  }

  auto Free(std::uintptr_t /*base_address*/,
            std::size_t /*reserved_size*/) noexcept -> Result<void> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no memory backend is compiled for this configuration");
  }

  auto FlushInstructionCache(std::uintptr_t /*address*/, std::size_t /*size*/)
      -> Result<void> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no memory backend is compiled for this configuration");
  }
};

}  // namespace VeilHook

#endif  // VEILHOOK_UNSUPPORTEDMEMORYOPERATIONS_HPP
