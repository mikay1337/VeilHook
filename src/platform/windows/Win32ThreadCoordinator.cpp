//==============================================================================
// Win32 thread-coordination implementation (Stage 4; ADR-0006).
//
// Private to the Windows backend; only Win32 thread APIs in this file touch
// the OS (PRD §10.3). Strategy: enumerate the process's threads with a
// ToolHelp snapshot, open and suspend every thread except the caller, and
// refuse to proceed while any suspended thread's instruction pointer lies
// inside a protected range or the caller itself is executing inside one.
// Refusal is first-class: ThreadCoordinationFailed, never silent best
// effort (ADR-0006 items 2-3). Every partial suspension is rolled back on
// failure, and every suspended thread is resumed by RAII session release on
// success paths and failure paths alike (ADR-0006 item 4).
//
// Documented limitations (by design, not oversights; see
// docs/architecture/patch-transaction.md): a thread created after the
// snapshot is invisible to this window (the transaction revalidates bytes
// under coordination and the coordinator is a stop-the-window rendezvous,
// not a stop-the-world guarantee); loader activity and threads holding
// locks the caller needs are caller-responsibility hazards the refusal
// path exists for.
//==============================================================================

#include "platform/windows/Win32ThreadCoordinator.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
// clang-format off: Windows.h must precede TlHelp32.h (TlHelp32.h needs the
// Windows.h types); alphabetical order would reverse them and break clang.
// NOLINTNEXTLINE(llvm-include-order)  // deliberate order, see above
#include <Windows.h>
#include <TlHelp32.h>
#include <intrin.h>
// clang-format on

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace VeilHook::win32
{

namespace
{

constexpr auto kMaxInstructionRangeCount = std::size_t{64};
constexpr auto kCallerStackFrameBudget = std::size_t{32};

auto InAnyRange(std::span<const InstructionRange> ranges,
                std::uint64_t address) noexcept -> bool
{
  // NOLINTBEGIN(modernize-use-ranges,llvm-use-ranges)  // MSVC STL has no
  // std::ranges::any_of/all_of; iterator overloads are the portable form.
  return std::any_of(ranges.begin(), ranges.end(),
                     [address](const InstructionRange& range) -> bool
                     { return range.Contains(address); });
  // NOLINTEND(modernize-use-ranges,llvm-use-ranges)
}

// Validates a caller-supplied protected range set. An empty set, an
// overflowing range, or an implausible count is a refusal, not a silent
// "nothing to protect".
auto ValidateRanges(std::span<const InstructionRange> ranges) noexcept -> bool
{
  if (ranges.empty() || ranges.size() > kMaxInstructionRangeCount)
  {
    return false;
  }
  // NOLINTBEGIN(modernize-use-ranges,llvm-use-ranges)  // see InAnyRange
  return std::all_of(ranges.begin(), ranges.end(),
                     [](const InstructionRange& range) -> bool
                     {
                       return range.size != 0 &&
                              range.begin <=
                                  std::numeric_limits<std::uint64_t>::max() -
                                      static_cast<std::uint64_t>(range.size);
                     });
  // NOLINTEND(modernize-use-ranges,llvm-use-ranges)
}

auto CoordinationFailed(std::string_view message, std::uint32_t platform_code)
    -> std::unexpected<Error>
{
  return std::unexpected(
      Error{ErrorCode::ThreadCoordinationFailed, message, platform_code});
}

using WalkFrameChainFn = std::uint32_t (*)(void**, std::uint32_t,
                                           std::uint32_t);

// RtlWalkFrameChain from ntdll, resolved on every call so a single static
// initializer never blocks thread creation. Returns nullptr when unavailable
// (the caller then falls back to refusing only on the immediate return
// address).
auto ResolveWalkFrameChain() noexcept -> WalkFrameChainFn
{
  const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
  if (ntdll == nullptr) { return nullptr; }
  FARPROC candidate = ::GetProcAddress(ntdll, "RtlWalkFrameChain");
  // Via void*: FARPROC's generic signature mismatches every real prototype,
  // and older clang-cl (VS-bundled, runners) errors on the direct cast under
  // /WX (-Wcast-function-type-mismatch). The void* hop is the documented
  // GetProcAddress idiom and names the intended signature at the last cast.
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,bugprone-casting-through-void)
  return reinterpret_cast<WalkFrameChainFn>(reinterpret_cast<void*>(candidate));
}

// True when the calling thread's own return-address chain passes through a
// protected range: the caller is executing inside (or was called from) the
// code being patched, so coordinating would orphan the caller mid-patch.
auto CallerStackTouchesRange(std::span<const InstructionRange> ranges) noexcept
    -> bool
{
  // The immediate return address is available without any kernel support.
  // _ReturnAddress is an MSVC/clang-cl intrinsic (intrin.h).
  const auto immediate = reinterpret_cast<std::uintptr_t>(  // NOLINT
      _ReturnAddress());
  if (InAnyRange(ranges, static_cast<std::uint64_t>(immediate)))
  {
    return true;
  }
  const auto walk = ResolveWalkFrameChain();
  if (walk == nullptr) { return false; }
  std::array<void*, kCallerStackFrameBudget> frames{};
  const auto count =
      walk(frames.data(), static_cast<std::uint32_t>(frames.size()),
           /*Flags=*/0);
  for (std::uint32_t i = 0; i < count; ++i)
  {
    if (InAnyRange(ranges,
                   static_cast<std::uint64_t>(
                       reinterpret_cast<std::uintptr_t>(frames[i]))))  // NOLINT
    {
      return true;
    }
  }
  return false;
}

// Reads the instruction pointer of a suspended thread. CONTEXT_CONTROL is
// the minimal field set needed for Rip on x64.
auto ReadThreadRip(HANDLE thread) noexcept -> std::optional<std::uint64_t>
{
  CONTEXT context{};
  context.ContextFlags = CONTEXT_CONTROL;
  if (::GetThreadContext(thread, &context) == 0) { return std::nullopt; }
  return std::optional<std::uint64_t>{context.Rip};
}

}  // namespace

// Private backend bookkeeping for one session: the open thread handles.
// The session owns it type-erased (void* + deleter) per the core contract;
// the deleter casts it back and closes every open handle.
struct BackendState
{
  std::vector<HANDLE> handles;
};

auto DestroyBackendState(void* raw) noexcept -> void
{
  if (raw == nullptr) { return; }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  auto* state = reinterpret_cast<BackendState*>(raw);
  for (HANDLE handle : state->handles)
  {
    if (handle != nullptr) { ::CloseHandle(handle); }
  }
  delete state;  // NOLINT(cppcoreguidelines-owning-delete)
}

auto AsBackendState(void* raw) noexcept -> BackendState*
{
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  return reinterpret_cast<BackendState*>(raw);
}

namespace
{

class Win32ThreadCoordinator final : public ThreadCoordinator
{
 public:
  auto BeginCoordination(std::span<const InstructionRange> protected_ranges)
      -> Result<CoordinationSession> override
  {
    ++begin_calls_;
    if (!ValidateRanges(protected_ranges))
    {
      return CoordinationFailed("protected instruction ranges are invalid",
                                ERROR_INVALID_PARAMETER);
    }

    // Caller-in-target check (self check). Runs before any suspension so a
    // caller executing inside the patch range is refused with nothing held.
    if (CallerStackTouchesRange(protected_ranges))
    {
      return CoordinationFailed(
          "caller is executing inside the protected range", 0);
    }

    const DWORD pid = ::GetCurrentProcessId();
    const DWORD self_tid = ::GetCurrentThreadId();

    HANDLE snapshot = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, pid);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
      return CoordinationFailed("thread snapshot failed", ::GetLastError());
    }

    std::vector<DWORD> candidate_tids;
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    BOOL more = ::Thread32First(snapshot, &entry);
    while (more != FALSE)
    {
      if (entry.th32OwnerProcessID == pid && entry.th32ThreadID != self_tid)
      {
        candidate_tids.push_back(entry.th32ThreadID);
      }
      more = ::Thread32Next(snapshot, &entry);
    }
    const std::uint32_t snapshot_error =
        more == FALSE && ::GetLastError() != ERROR_NO_MORE_FILES
            ? ::GetLastError()
            : 0;
    ::CloseHandle(snapshot);
    if (snapshot_error != 0)
    {
      return CoordinationFailed("thread snapshot enumeration failed",
                                snapshot_error);
    }

    std::vector<HANDLE> handles;
    std::vector<CoordinatedThread> threads;
    handles.reserve(candidate_tids.size());
    threads.reserve(candidate_tids.size());

    auto rollback_partials = [&]() noexcept -> void
    {
      for (HANDLE handle : handles)
      {
        if (handle != nullptr) { ::ResumeThread(handle); }
      }
      for (HANDLE handle : handles)
      {
        if (handle != nullptr) { ::CloseHandle(handle); }
      }
    };

    for (const DWORD tid : candidate_tids)
    {
      HANDLE thread =
          ::OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, tid);
      if (thread == nullptr)
      {
        const std::uint32_t code = ::GetLastError();
        rollback_partials();
        return CoordinationFailed("OpenThread failed", code);
      }

      // Suspend first, then read the instruction pointer while suspended:
      // the pointer is stable and cannot race into the patched bytes.
      const DWORD previous = ::SuspendThread(thread);
      // Win32 reports failure as (DWORD)-1; the unsigned all-ones comparison
      // is the documented idiom.
      // NOLINTNEXTLINE(modernize-use-integer-sign-comparison)
      if (previous == static_cast<DWORD>(-1))
      {
        const std::uint32_t code = ::GetLastError();
        ::CloseHandle(thread);
        rollback_partials();
        return CoordinationFailed("SuspendThread failed", code);
      }

      const auto rip = ReadThreadRip(thread);
      if (!rip.has_value())
      {
        const std::uint32_t code = ::GetLastError();
        ::ResumeThread(thread);
        ::CloseHandle(thread);
        rollback_partials();
        return CoordinationFailed("GetThreadContext failed", code);
      }

      if (InAnyRange(protected_ranges, *rip))
      {
        ::ResumeThread(thread);
        ::CloseHandle(thread);
        rollback_partials();
        return CoordinationFailed(
            "suspended thread instruction pointer is inside the protected "
            "range",
            0);
      }

      handles.push_back(thread);
      threads.push_back(
          CoordinatedThread{.thread_id = static_cast<std::uint64_t>(tid),
                            .instruction_pointer = *rip});
    }

    // Publish the session. A failed construction must not leak suspended
    // threads: roll everything back and report the failure.
    auto* state = new (std::nothrow) BackendState;
    if (state == nullptr)
    {
      rollback_partials();
      return CoordinationFailed("session state allocation failed",
                                ERROR_NOT_ENOUGH_MEMORY);
    }
    state->handles = std::move(handles);

    std::unique_ptr<void, void (*)(void*) noexcept> owned(state,
                                                          &DestroyBackendState);
    auto session = CoordinationSession(
        this, std::move(threads), protected_ranges.size(), std::move(owned));
    return session;
  }

  auto EndCoordination(CoordinationSession& session) noexcept
      -> Result<void> override
  {
    ++end_calls_;
    auto owned = session.TakeBackendState();
    auto* state = AsBackendState(owned.get());
    if (state == nullptr) { return Ok(); }

    bool failed = false;
    std::uint32_t first_error = 0;
    for (HANDLE handle : state->handles)
    {
      if (handle == nullptr) { continue; }
      // ResumeThread reports the previous suspend count; -1 is failure.
      if (::ResumeThread(handle) == static_cast<DWORD>(-1))
      {
        if (!failed) { first_error = ::GetLastError(); }
        failed = true;
      }
    }
    if (failed)
    {
      // Handles stay with the session for the destructor retry (it closes
      // them through DestroyBackendState after one more resume attempt).
      // Re-attach so neither the threads nor the handles are leaked.
      session.RestoreBackendState(std::move(owned));
      return std::unexpected(Error{ErrorCode::ThreadCoordinationFailed,
                                   "ResumeThread failed", first_error});
    }
    return Ok();
  }

  [[nodiscard]] auto BeginCalls() const noexcept -> int { return begin_calls_; }
  [[nodiscard]] auto EndCalls() const noexcept -> int { return end_calls_; }

 private:
  int begin_calls_ = 0;
  int end_calls_ = 0;
};

}  // namespace

auto CreateWin32ThreadCoordinator() -> std::unique_ptr<ThreadCoordinator>
{ return std::make_unique<Win32ThreadCoordinator>(); }

}  // namespace VeilHook::win32
