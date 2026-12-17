// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_UNSUPPORTEDTHREADCOORDINATOR_HPP
#define VEILHOOK_UNSUPPORTEDTHREADCOORDINATOR_HPP

//==============================================================================
// Fallback thread-coordination backend for configurations without a compiled
// backend (Stage 4; ADR-0006, PRD §10.3).
//
// BeginCoordination fails with UnsupportedCapability. This is explicit
// capability failure, not a placeholder that appears to coordinate threads.
//==============================================================================

#include <span>

#include "synchronization/ThreadCoordinator.hpp"

namespace VeilHook
{

class UnsupportedThreadCoordinator final : public ThreadCoordinator
{
 public:
  auto BeginCoordination(std::span<const InstructionRange> /*protected_ranges*/)
      -> Result<CoordinationSession> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no thread coordinator is compiled for this configuration");
  }

  auto EndCoordination(CoordinationSession& /*session*/) noexcept
      -> Result<void> override
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "no thread coordinator is compiled for this configuration");
  }
};

}  // namespace VeilHook

#endif  // VEILHOOK_UNSUPPORTEDTHREADCOORDINATOR_HPP
