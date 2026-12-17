//==============================================================================
// Platform thread-coordinator backend selection (Stage 4; ADR-0006, ADR-0011).
//
// On the supported Windows x64 configuration the Win32 backend is created.
// Any other opt-in build receives the explicit UnsupportedThreadCoordinator,
// whose BeginCoordination fails with UnsupportedCapability rather than
// acting as a placeholder (PRD §10.3, mirroring PlatformMemory.cpp).
//==============================================================================

#include "synchronization/ThreadCoordinator.hpp"
#include "synchronization/UnsupportedThreadCoordinator.hpp"

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
#include "platform/windows/Win32ThreadCoordinator.hpp"
#endif

namespace VeilHook
{

auto CreatePlatformThreadCoordinator() -> std::unique_ptr<ThreadCoordinator>
{
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
  return win32::CreateWin32ThreadCoordinator();
#else
  return std::make_unique<UnsupportedThreadCoordinator>();
#endif
}

}  // namespace VeilHook
