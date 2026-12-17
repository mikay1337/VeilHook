// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_THREADCOORDINATOR_HPP
#define VEILHOOK_THREADCOORDINATOR_HPP

//==============================================================================
// Stage 4 thread coordination abstraction (PRD §7.5, §12 Stage 4; ADR-0006).
//
// Internal interface: the patch transaction coordinates threads only through
// ThreadCoordinator. Core code never calls Win32 thread APIs directly
// (PRD §10.3). A CoordinationSession owns the suspension bookkeeping for one
// coordinated window and resumes by scope guard on every exit path
// (ADR-0006 item 4).
//
// Strategy (Windows x64 backend): enumerate process threads with a ToolHelp
// snapshot, open and suspend every thread except the caller, and refuse to
// proceed while any suspended thread's instruction pointer lies inside the
// protected range (ADR-0006 items 2-3). Refusal is a first-class outcome:
// ThreadCoordinationFailed, never silent best effort. The documented
// limitations (thread creation races, loader activity, deadlock against a
// thread holding locks the caller needs) live in
// docs/architecture/patch-transaction.md and ADR-0006; they are deliberate
// safety semantics, not oversights.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"

namespace VeilHook
{

// One contiguous instruction range a transaction is about to modify (or whose
// entry it is about to redirect). A suspended thread whose instruction
// pointer lies in any of these ranges makes coordination refuse, because
// resuming it after the bytes change would execute destroyed code.
struct InstructionRange
{
  std::uint64_t begin = 0;  // Inclusive start address.
  std::size_t size = 0;     // Length in bytes; begin + size must not overflow.

  [[nodiscard]] constexpr auto End() const noexcept -> std::uint64_t
  { return begin + size; }

  [[nodiscard]] constexpr auto Contains(std::uint64_t address) const noexcept
      -> bool
  { return address >= begin && address < begin + size; }
};

// A thread that was suspended for one coordination window. thread_id is the
// operating-system thread identifier (opaque to the core; the Win32 backend
// supplies the Windows TID). instruction_pointer is the value observed while
// the thread was suspended and is diagnostics only.
struct CoordinatedThread
{
  std::uint64_t thread_id = 0;
  std::uint64_t instruction_pointer = 0;
};

class ThreadCoordinator;
class CoordinationSession;

//------------------------------------------------------------------------------
// ThreadCoordinator
//
// Suspends threads and hands back a session that owns the resume obligation.
// Implementations must:
//   - never suspend the calling thread;
//   - refuse (ThreadCoordinationFailed) rather than proceed when quiescence
//     cannot be established, including when a thread's instruction pointer
//     lies inside a protected range or when the caller itself is executing
//     inside one;
//   - resume every suspended thread on session release or destruction,
//     including on failure paths; resume failures are reported through the
//     session destructor bookkeeping, never silently swallowed.
//
// A coordinator is not required to be reentrant or thread-safe: the patch
// transaction serializes its own use.
//------------------------------------------------------------------------------
class VEILHOOK_API ThreadCoordinator
{
 public:
  ThreadCoordinator() = default;
  virtual ~ThreadCoordinator() = default;

  ThreadCoordinator(const ThreadCoordinator&) = delete;
  auto operator=(const ThreadCoordinator&) -> ThreadCoordinator& = delete;
  ThreadCoordinator(ThreadCoordinator&&) = delete;
  auto operator=(ThreadCoordinator&&) -> ThreadCoordinator& = delete;

  // Suspends every coordinator-managed thread except the caller and verifies
  // that no suspended thread executes inside `protected_ranges`. On refusal
  // (in-range instruction pointer, caller in range, suspend failure) every
  // partially suspended thread is resumed before the error is returned.
  [[nodiscard]] virtual auto BeginCoordination(
      std::span<const InstructionRange> protected_ranges)
      -> Result<CoordinationSession> = 0;

  // Resumes the threads owned by `session`. Returns an error (and keeps the
  // un-resumed threads tracked) when any resume fails, so the session stays
  // active and the call may be retried; the session destructor retries once
  // more and any remaining failure is recorded on the coordinator. Called by
  // CoordinationSession::Release and by its destructor; the transaction calls
  // Release explicitly at the Resume step.
  virtual auto EndCoordination(CoordinationSession& session) noexcept
      -> Result<void> = 0;
};

//------------------------------------------------------------------------------
// CoordinationSession
//
// Move-only owning handle over one coordination window. Destruction resumes
// the suspended threads through the coordinator. Explicit Release() resumes
// immediately and reports failure; it is what the transaction's Resume step
// uses so a resume failure surfaces as a step error instead of a destructor
// side effect. A moved-from or released session releases nothing.
//------------------------------------------------------------------------------
class VEILHOOK_API CoordinationSession
{
 public:
  CoordinationSession() = default;
  ~CoordinationSession() noexcept;

  CoordinationSession(const CoordinationSession&) = delete;
  auto operator=(const CoordinationSession&) -> CoordinationSession& = delete;

  CoordinationSession(CoordinationSession&& other) noexcept;
  auto operator=(CoordinationSession&& other) noexcept -> CoordinationSession&;

  // Resumes the suspended threads now. Idempotent: a second call succeeds
  // without touching the coordinator. On failure the session stays active so
  // the destructor retries and records the failure on the coordinator.
  [[nodiscard]] auto Release() noexcept -> Result<void>;

  // Backend construction: the only way a ThreadCoordinator implementation
  // builds a session. Public because friendship is not inherited by derived
  // backend classes; user code has no use for an uncoordinated session and
  // receives one only from BeginCoordination.
  //
  // `backend_state` is opaque backend bookkeeping (open thread handles and
  // any partially-cleaned state). The core interface never inspects it: a
  // backend allocates its own private struct, erases it to void*, and
  // supplies a deleter that casts it back and destroys it (the Win32 backend
  // and the test fakes both follow this pattern). Type-erasure is
  // deliberate: two backends compiled into one binary each define their own
  // state type, which a shared nested declaration could not express.
  CoordinationSession(
      ThreadCoordinator* coordinator, std::vector<CoordinatedThread> threads,
      std::size_t protected_range_count,
      std::unique_ptr<void, void (*)(void*) noexcept> backend_state) noexcept;

  [[nodiscard]] auto active() const noexcept -> bool;
  [[nodiscard]] auto coordinator() const noexcept -> ThreadCoordinator*;
  [[nodiscard]] auto threads() const noexcept
      -> const std::vector<CoordinatedThread>&;
  [[nodiscard]] auto protected_range_count() const noexcept -> std::size_t;

  // Backend state access for ThreadCoordinator implementations.
  // Public (not protected) because friendship does not extend to derived
  // backend classes, and a backend's EndCoordination must consume (and on
  // failure restore) its own state through the session.
  [[nodiscard]] auto TakeBackendState() noexcept
      -> std::unique_ptr<void, void (*)(void*) noexcept>;
  auto RestoreBackendState(
      std::unique_ptr<void, void (*)(void*) noexcept> state) noexcept -> void;

 private:
  static auto NullBackendDeleter(void* /*state*/) noexcept -> void {}

 protected:
  ThreadCoordinator* coordinator_ = nullptr;
  std::vector<CoordinatedThread> threads_;
  std::size_t protected_range_count_ = 0;
  std::unique_ptr<void, void (*)(void*) noexcept> backend_state_{
      nullptr, &NullBackendDeleter};
};

// Creates the thread-coordination backend compiled for this target. When no
// backend is compiled for the configuration (unsupported opt-in build), the
// returned coordinator fails every BeginCoordination with
// UnsupportedCapability rather than acting as a placeholder (PRD §10.3).
//
// The VEILHOOK_API on the class declarations above (not just here) is what
// lets the internal test executables -- compiled against the shared-library
// header -- reach these symbols through the DLL; this header is not
// installed.
[[nodiscard]] VEILHOOK_API auto CreatePlatformThreadCoordinator()
    -> std::unique_ptr<ThreadCoordinator>;

}  // namespace VeilHook

#endif  // VEILHOOK_THREADCOORDINATOR_HPP
