//==============================================================================
// Win32 hardware-breakpoint backend (Stage 11; ADR-0010).
//
// Implements the per-thread debug-register lifecycle seam:
//   - CaptureCurrentThread opens an owning-thread handle (stable against
//     thread-id reuse) with context/suspend/synchronize rights;
//   - IsThreadExited detects an exited owner so its debug registers are treated
//     as already gone;
//   - ProgramThread writes DR0-DR3/DR7 directly on the current thread or via
//     SuspendThread -> GetThreadContext -> SetThreadContext -> ResumeThread for
//     another thread;
//   - ReleaseThread closes the captured handle.
//
// The handle is never duplicated or leaked; every suspend is paired with a
// resume on all paths through a small scope guard.
//==============================================================================

#include "breakpoint/HardwareBreakpointBackend.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include <cstdint>
#include <memory>
#include <utility>

namespace VeilHook::detail
{

namespace
{

constexpr auto kThreadAccess = THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                               THREAD_SUSPEND_RESUME |
                               THREAD_QUERY_INFORMATION | SYNCHRONIZE;

auto BackendFailure(std::string_view message, DWORD platform_code)
    -> std::unexpected<Error>
{
  return std::unexpected(
      Error{ErrorCode::BreakpointStateIndeterminate, message, platform_code});
}

// Resumes a cross-thread suspension exactly once on every exit path.
class SuspendGuard
{
 public:
  explicit SuspendGuard(HANDLE handle, bool suspended) noexcept
      : handle_(handle), suspended_(suspended)
  {
  }

  SuspendGuard(const SuspendGuard&) = delete;
  auto operator=(const SuspendGuard&) -> SuspendGuard& = delete;
  SuspendGuard(SuspendGuard&&) = delete;
  auto operator=(SuspendGuard&&) -> SuspendGuard& = delete;

  ~SuspendGuard()
  {
    if (suspended_ && handle_ != nullptr) { (void)::ResumeThread(handle_); }
  }

  [[nodiscard]] auto suspended() const noexcept -> bool { return suspended_; }
  auto Disarm() noexcept -> void { suspended_ = false; }

 private:
  HANDLE handle_ = nullptr;
  bool suspended_ = false;
};

class Win32HardwareBreakpointBackend final : public HardwareBreakpointBackend
{
 public:
  auto CaptureCurrentThread() -> Result<HardwareThreadIdentity> override
  {
    const auto thread_id = ::GetCurrentThreadId();
    HANDLE handle = ::OpenThread(kThreadAccess, FALSE, thread_id);
    if (handle == nullptr)
    {
      return BackendFailure(
          "could not open the calling thread for hardware breakpoints",
          ::GetLastError());
    }
    return HardwareThreadIdentity{.handle = handle, .thread_id = thread_id};
  }

  [[nodiscard]] auto CurrentThreadId() const noexcept -> std::uint64_t override
  { return ::GetCurrentThreadId(); }

  [[nodiscard]] auto IsThreadExited(
      const HardwareThreadIdentity& owner) const noexcept -> bool override
  {
    if (owner.handle == nullptr) { return true; }
    return ::WaitForSingleObject(owner.handle, 0) == WAIT_OBJECT_0;
  }

  auto ProgramThread(const HardwareThreadIdentity& owner,
                     const HardwareDebugProgram& program)
      -> Result<void> override
  {
    if (owner.handle == nullptr)
    {
      return BackendFailure("hardware breakpoint has no owning-thread handle",
                            0);
    }
    if (IsThreadExited(owner)) { return Ok(); }

    const bool is_self = owner.thread_id == ::GetCurrentThreadId();
    if (!is_self)
    {
      if (::SuspendThread(owner.handle) == static_cast<DWORD>(-1))
      {
        return BackendFailure(
            "could not suspend the hardware breakpoint owner thread",
            ::GetLastError());
      }
    }
    SuspendGuard suspend_guard(owner.handle, !is_self);

    CONTEXT context{};
    context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (::GetThreadContext(owner.handle, &context) == 0)
    {
      return BackendFailure(
          "could not read debug registers of the hardware breakpoint owner",
          ::GetLastError());
    }

    context.Dr0 = program.slots[0].enabled
                      ? static_cast<DWORD64>(program.slots[0].address)
                      : 0;
    context.Dr1 = program.slots[1].enabled
                      ? static_cast<DWORD64>(program.slots[1].address)
                      : 0;
    context.Dr2 = program.slots[2].enabled
                      ? static_cast<DWORD64>(program.slots[2].address)
                      : 0;
    context.Dr3 = program.slots[3].enabled
                      ? static_cast<DWORD64>(program.slots[3].address)
                      : 0;
    context.Dr6 = 0;
    context.Dr7 = EncodeDebugControl(program);

    if (::SetThreadContext(owner.handle, &context) == 0)
    {
      return BackendFailure(
          "could not write debug registers of the hardware breakpoint owner",
          ::GetLastError());
    }

    if (!is_self)
    {
      if (::ResumeThread(owner.handle) == static_cast<DWORD>(-1))
      {
        return BackendFailure(
            "could not resume the hardware breakpoint owner thread",
            ::GetLastError());
      }
      suspend_guard.Disarm();
    }
    return Ok();
  }

  auto ReleaseThread(HardwareThreadIdentity& owner) noexcept -> void override
  {
    if (owner.handle != nullptr)
    {
      (void)::CloseHandle(owner.handle);
      owner.handle = nullptr;
    }
    owner.thread_id = 0;
  }
};

}  // namespace

auto CreatePlatformHardwareBreakpointBackend()
    -> std::unique_ptr<HardwareBreakpointBackend>
{ return std::make_unique<Win32HardwareBreakpointBackend>(); }

}  // namespace VeilHook::detail
