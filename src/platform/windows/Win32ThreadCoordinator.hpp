// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_WIN32THREADCOORDINATOR_HPP
#define VEILHOOK_WIN32THREADCOORDINATOR_HPP

//==============================================================================
// Win32 thread-coordination helpers (Stage 4; ADR-0006).
//
// The only place outside Win32Memory.cpp that calls Win32 thread APIs, and
// only under src/platform/windows/ (PRD §10.3). The coordinator enumerates
// process threads with a ToolHelp snapshot, suspends every thread except the
// caller, cleans up (suspend/thread resumes, context reads, failures) to
// ThreadCoordinationFailed, and refuses to proceed while any suspended
// thread's instruction pointer lies inside a protected range.
//==============================================================================

#include <memory>

#include "synchronization/ThreadCoordinator.hpp"

namespace VeilHook::win32
{

// Creates the Windows x64 thread-coordination backend.
[[nodiscard]] auto CreateWin32ThreadCoordinator()
    -> std::unique_ptr<ThreadCoordinator>;

}  // namespace VeilHook::win32

#endif  // VEILHOOK_WIN32THREADCOORDINATOR_HPP
