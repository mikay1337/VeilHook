//==============================================================================
// Platform memory backend selection (Stage 1; ADR-0003, ADR-0011).
//
// On the supported Windows x64 configuration the Win32 backend is created.
// Any other opt-in build receives the explicit UnsupportedMemoryOperations
// backend, whose operations fail with UnsupportedCapability rather than
// acting as a placeholder (PRD §10.3).
//==============================================================================

#include "memory/MemoryOperations.hpp"
#include "memory/UnsupportedMemoryOperations.hpp"

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
#include "platform/windows/Win32Memory.hpp"
#endif

namespace VeilHook
{

auto CreatePlatformMemoryOperations() -> std::unique_ptr<MemoryOperations>
{
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
  return win32::CreateWin32MemoryOperations();
#else
  return std::make_unique<UnsupportedMemoryOperations>();
#endif
}

}  // namespace VeilHook
