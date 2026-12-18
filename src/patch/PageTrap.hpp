//==============================================================================
// Stage 7 page-trap patch support (ADR-0013, Proposed).
//
// Internal interface for the PAGE_READWRITE + VEH page-trap strategy that
// replaces the former proven-layout "patchAbove" hotpatch. Three roles:
//
//   - PageProtectionManager: captures/validates the original protection of
//     every page a patch range touches, holds them at PAGE_READWRITE for
//     the duration of the commit, and restores/verifies the originals.
//   - PageRegistry: lock-free immutable page records the VEH handler reads
//     without allocation or blocking locks, published/retired with explicit
//     synchronization (epoch-deferred reclamation).
//   - VehHandlerManager + PageTrapHandler: one process-level vectored
//     handler that recognizes execute access violations on managed pages
//     and redirects the faulting thread through the ExecutionGate; every
//     other exception is forwarded untouched (EXCEPTION_CONTINUE_SEARCH).
//
// The execution gate is a separately executable stub owned by the manager:
// on trap, the handler parks the faulting context (general registers,
// flags, XMM0-15) in per-thread TLS frame storage, loads the gate record
// address into R10, and resumes at the gate. The gate waits lock-free
// until the transaction publishes (page executable again), restores the
// context, and returns to the exact faulting instruction (ADR-0013 §3.5
// transparent recovery). If the transaction fails, the gate transfers
// control to a deterministic failure stub instead of executing stale or
// half-patched bytes (ADR-0013 §6: failure is never success). Segment
// registers and MXCSR are not part of the parked set: they are not
// writable from user-mode CONTEXT on x64 and are unchanged by the gate
// path.
//
// This strategy is GATED: the public capability (PageTrapPatching) stays
// absent and patch_with_hotpatch()/patch_with_page_trap() remain refused
// until the gate's context preservation is proven and ADR-0013 accepted
// (ADR-0013 §7.4-7.5). The machinery below is exercised directly by the
// Stage 7 tests; public exposure is a one-line capability flip afterwards.
//==============================================================================

// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_PAGETRAP_HPP
#define VEILHOOK_PAGETRAP_HPP

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"
#include "memory/MemoryOperations.hpp"

namespace VeilHook
{

// Gate state word bits. GateData::state_word is the single word the
// execution gate polls; PageTrapRecord::state_word mirrors it for the
// handler's armed check. Values: 0 = disarmed, Armed = trap window open
// (page held PAGE_READWRITE), Resolved = protection restored (safe to
// resume), Failed = transaction failed (resume into the failure stub).
inline constexpr std::uint64_t kPageTrapArmed = 1ULL << 0;
inline constexpr std::uint64_t kPageTrapResolved = 1ULL << 1;
inline constexpr std::uint64_t kPageTrapFailed = 1ULL << 2;

//------------------------------------------------------------------------------
// GateData: per-managed-page execution-gate block (manager-owned).
//
// Layout is part of the gate stub contract (offsets are hard-coded in the
// generated poll stub):
//   +0  state_word          (polled by the gate)
//   +8  original_protection (Win32 PAGE_* bits, informational)
//   +16 failure_stub        (address the gate jumps to on Failed)
//   +24 fault_rip           (written by the handler before redirect;
//                            debugging/diagnostics; the restore tail
//                            returns via the parked frame slot)
//------------------------------------------------------------------------------
// alignas(16) pads the struct (MSVC C4324) because the atomics bring it
// to 40 bytes; the padding is harmless and intentional (cache-line
// friendliness for the gate poll). The MSVC warning is suppressed at
// every include site that needs it via the pragma below.
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)  // structure padded due to alignment
#endif
struct alignas(16) GateData
{
  std::atomic<std::uint64_t> state_word{0};
  std::uint64_t original_protection = 0;
  std::uint64_t failure_stub = 0;
  std::atomic<std::uint64_t> fault_rip{0};
  // Threads currently parked in (or about to enter) the gate polling this
  // block. GateData -- and its PageTrapRecord -- must not be reclaimed
  // while any thread may still poll it; the parked counter is the
  // authority (the handler-epoch counter alone cannot see threads that
  // already/proceed to poll, because they leave the handler immediately).
  std::atomic<std::uint64_t> parked_waiters{0};
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif

//------------------------------------------------------------------------------
// PageTrapRecord: one managed page's publishable state.
//
// Immutable after publication except for the state word. The VEH handler
// reads records lock-free; the state word is the only mutation, and the
// reclaimer only frees a record once no handler invocation can reference
// it (epoch rule, see PageTrapManager).
//------------------------------------------------------------------------------
struct PageTrapRecord
{
  std::uint64_t page_address = 0;  // 4 KiB-aligned managed page base.
  std::uint64_t gate_address = 0;  // Shared poll-stub entry.
  GateData* gate_data = nullptr;   // Per-page gate block (manager-owned).
  std::atomic<std::uint64_t> state_word{0};  // Mirror of the gate word.
  std::uint64_t original_protection = 0;     // Win32 PAGE_* bits.
};

//------------------------------------------------------------------------------
// PageTrapManager: owns the VEH handler registration, the page registry,
// the execution-gate stubs, and the handler epoch counters.
//
// The manager is intentionally leak-by-design at process scope (the
// registry singleton is never destroyed): a VEH handler must never point
// into freed code, and module unload with live trap state is refused by
// contract (ADR-0013 §10.8). Individual page records are reclaimed only
// once no handler invocation is in flight AND no thread is parked in the
// gate polling the record's GateData (GateData::parked_waiters); until
// then the memory stays valid. Records are never scored by age alone.
//------------------------------------------------------------------------------
class PageTrapManager
{
 public:
  // Declared here, defined in PageTrap.cpp (Impl is incomplete here).
  VEILHOOK_API PageTrapManager() noexcept;
  VEILHOOK_API ~PageTrapManager() noexcept;
  PageTrapManager(const PageTrapManager&) = delete;
  auto operator=(const PageTrapManager&) -> PageTrapManager& = delete;
  PageTrapManager(PageTrapManager&&) = delete;
  auto operator=(PageTrapManager&&) -> PageTrapManager& = delete;

  // The process-wide manager (one VEH handler per process). Leaked by
  // design; its state remains valid for the process life.
  [[nodiscard]] VEILHOOK_API static auto Instance() -> PageTrapManager&;

  // Registers the VEH handler (first call only; later calls succeed as
  // no-ops). Returns false only if registration fails.
  [[nodiscard]] VEILHOOK_API auto EnsureHandler() noexcept -> bool;

  // True once the VEH handler is registered.
  [[nodiscard]] auto handler_registered() const noexcept -> bool
  { return handler_registered_.load(std::memory_order_acquire); }

  // Testing/platform seam: the registered handler handle (nullptr until
  // EnsureHandler succeeds).
  [[nodiscard]] auto HandlerHandle() const noexcept -> void*
  { return handler_handle_.load(std::memory_order_acquire); }

  // Platform-backend seam: records the successful registration. Called by
  // the Win32 backend after AddVectoredExceptionHandler succeeds.
  auto SetHandlerRegistered(void* handle) noexcept -> void
  {
    handler_handle_.store(handle, std::memory_order_release);
    handler_registered_.store(handle != nullptr, std::memory_order_release);
  }

  // Handler epoch bracketing (platform backend): Enter before touching a
  // looked-up record, Leave after the redirect decision is complete.
  // Retirement reclamation keys off these counters.
  VEILHOOK_API auto EnterHandler() noexcept -> void;
  VEILHOOK_API auto LeaveHandler() noexcept -> void;

  // Publishes a record for `page_address` (4 KiB-aligned) and returns it.
  // Ensures the handler and gate arenas exist. Fails explicitly when the
  // page is already registered, the registry is full, or the gate cannot
  // be built (Safe mode rejects, ADR-0013 §7.5). The record starts
  // disarmed (state 0); ArmPageTraps opens the trap window.
  [[nodiscard]] VEILHOOK_API auto RegisterPage(
      std::uint64_t page_address, std::uint64_t original_protection)
      -> Result<PageTrapRecord*>;

  // Gate parking bracket (execution gate, via the platform backend): the
  // VEH handler increments parked_waiters before redirecting a thread to
  // the gate; the gate's restore tail decrements it (release) once the
  // thread has left the poll loop. Internal seam for Win32PageTrap.cpp;
  // also used by tests to simulate parked threads.
  VEILHOOK_API auto EnterGate(std::uint64_t page_address) const noexcept
      -> bool;
  VEILHOOK_API auto LeaveGate(std::uint64_t page_address) const noexcept
      -> bool;

  // Number of threads parked in the gate for `page_address`
  // (UINT64_MAX when unregistered).
  [[nodiscard]] VEILHOOK_API auto ParkedWaitersFor(
      std::uint64_t page_address) const noexcept -> std::uint64_t;

  // Retires the record for `page_address`: handler lookups stop seeing it
  // as an armed trap. Memory is reclaimed lazily once no handler
  // invocation is in flight and no thread is parked in the gate.
  // Returns false if the page was not registered.
  [[nodiscard]] VEILHOOK_API auto RetirePage(
      std::uint64_t page_address) noexcept -> bool;

  // Lock-free lookup for the VEH handler: the live record for `address`'s
  // page, or nullptr. Never allocates, never locks.
  [[nodiscard]] VEILHOOK_API auto Lookup(std::uint64_t address) const noexcept
      -> PageTrapRecord*;

  // Gate addresses for `page_address` (0 when unregistered).
  [[nodiscard]] VEILHOOK_API auto GateAddressFor(
      std::uint64_t page_address) const noexcept -> std::uint64_t;
  [[nodiscard]] VEILHOOK_API auto GateDataFor(
      std::uint64_t page_address) const noexcept -> std::uint64_t;

  // Sets the gate state word (release store; the gate's acquire poll makes
  // resumes happen-after the store). False when the page is unregistered.
  VEILHOOK_API auto SetGateState(std::uint64_t page_address,
                                 std::uint64_t state) const noexcept -> bool;

  // Reads the gate state word (UINT64_MAX when unregistered).
  [[nodiscard]] VEILHOOK_API auto GateStateFor(
      std::uint64_t page_address) const noexcept -> std::uint64_t;

  // Number of currently registered (non-retired) pages.
  [[nodiscard]] VEILHOOK_API auto RegisteredPageCount() const noexcept
      -> std::size_t;

  // Gate arena addresses after BuildPageTrapGateArenas succeeded:
  // {poll_entry, failure_entry}; {0, 0} before. Used by RegisterPage to
  // fill each record's gate_address/failure_stub.
  [[nodiscard]] VEILHOOK_API auto GateStubAddresses() const noexcept
      -> std::pair<std::uint64_t, std::uint64_t>;

  // Platform-backend seam: publishes the gate arena addresses (called
  // once by the arena builder after the stubs are written executable).
  VEILHOOK_API auto SetGateStubAddresses(std::uint64_t poll_entry,
                                         std::uint64_t failure_entry) noexcept
      -> void;

 private:
  // (ctor/dtor declared at the top of the public section; defined in
  // PageTrap.cpp where Impl is complete.)

  struct Impl;
  std::unique_ptr<Impl> impl_;

  std::atomic<void*> handler_handle_{nullptr};
  std::atomic<bool> handler_registered_{false};
  std::atomic<std::uint64_t> gate_poll_entry_{0};
  std::atomic<std::uint64_t> gate_failure_entry_{0};
};

// The process-wide page-trap manager (see PageTrapManager::Instance).
[[nodiscard]] VEILHOOK_API auto PageTrap() -> PageTrapManager&;

//------------------------------------------------------------------------------
// PageProtectionManager (ADR-0013 §4.1)
//------------------------------------------------------------------------------

// One page's captured protection, page-aligned. original_protection holds
// the Win32 PAGE_* bits verbatim (opaque outside the platform mapping).
struct PageProtectionSpan
{
  std::uint64_t page_address = 0;
  std::uint64_t original_protection = 0;
};

// Captures (queries) the protection of every page intersecting
// [address, address + size). Fails if any page cannot be queried, is not
// committed, or is guarded. An empty range captures nothing and succeeds.
[[nodiscard]] VEILHOOK_API auto CapturePageProtections(MemoryOperations& memory,
                                                       std::uint64_t address,
                                                       std::size_t size)
    -> Result<std::vector<PageProtectionSpan>>;

// Forces every captured page to PAGE_READWRITE and verifies by query-back.
// On partial failure the already-held pages are restored to their
// originals; if that restoration fails the error is
// MemoryProtectionRestoreFailed (indeterminate, ADR-0013 §6).
[[nodiscard]] VEILHOOK_API auto HoldPagesReadWrite(
    MemoryOperations& memory, std::span<const PageProtectionSpan> spans)
    -> Result<void>;

// Restores each captured page to its original protection, verified by
// query-back equality. First failure is returned distinctly.
[[nodiscard]] VEILHOOK_API auto RestorePageProtections(
    MemoryOperations& memory, std::span<const PageProtectionSpan> spans)
    -> Result<void>;

// True when [address, address + size) lies within one 4 KiB page.
// Overflow-safe.
[[nodiscard]] constexpr auto LiesOnSinglePage(std::uint64_t address,
                                              std::size_t size) noexcept -> bool
{
  if (size == 0) { return true; }
  if (address >
      static_cast<std::uint64_t>(std::numeric_limits<std::uint64_t>::max()) -
          size)
  {
    return false;
  }
  const std::uint64_t begin_page = address & ~std::uint64_t{0xFFF};
  const std::uint64_t end_page = (address + size - 1) & ~std::uint64_t{0xFFF};
  return begin_page == end_page;
}

//------------------------------------------------------------------------------
// Page-trap transaction helpers (ADR-0013 §4.6, §5)
//
// The patch transaction integrates the page trap around the existing ten
// steps without moving patching into the VEH handler: the handler only
// observes the armed record and redirects; every byte/protection change
// still runs on the patching thread under thread coordination.
//------------------------------------------------------------------------------

// Registers every span's page, holds all pages PAGE_READWRITE, then arms
// every gate (Armed). On any failure the partially armed pages are
// resolved (protection restored + Resolved) and their records retired;
// the failure error is returned. After success the caller owns the armed
// window and must Resolve or Fail exactly once.
[[nodiscard]] VEILHOOK_API auto ArmPageTraps(
    MemoryOperations& memory, std::span<const PageProtectionSpan> spans)
    -> Result<void>;

// Restores the original protection of every span page (verified), then
// publishes Resolved per page and retires the records. On restoration
// failure the affected pages' gates are set Failed (parked threads hit
// the failure stub) and MemoryProtectionRestoreFailed is returned --
// never success (ADR-0013 §6).
[[nodiscard]] VEILHOOK_API auto ResolvePageTraps(
    MemoryOperations& memory, std::span<const PageProtectionSpan> spans)
    -> Result<void>;

// Disarms every span page (state 0) without touching protection: used
// when a transaction fails before the commit window but after arming --
// parked threads are impossible there (the page was executable at arm
// time; any fault after arming means the caller must instead resolve or
// fail), so this only retires the trap. Records stay registered so the
// disarm is observable; Resolve/Fail paths retire them explicitly.
[[nodiscard]] VEILHOOK_API auto DisarmPageTraps(
    std::span<const PageProtectionSpan> spans) noexcept -> bool;

// Fails every span page's gate AND retires the records without touching
// protection (used when rollback cannot prove the page state). Parked
// threads decrement parked_waiters on their way to the failure stub, so
// the reclaimer still cannot free GateData under them; the ledger slot
// is only reusable once quiescent. The page VA must stay quarantined
// (process-lifetime reservation by the caller) so one runtime's failed
// gate can never be re-registered under a reused VA.
[[nodiscard]] VEILHOOK_API auto FailPageTraps(
    std::span<const PageProtectionSpan> spans) noexcept -> bool;

// Single-page convenience wrappers (tests, one-page targets).
[[nodiscard]] VEILHOOK_API auto ArmPageTrap(MemoryOperations& memory,
                                            std::uint64_t page_address,
                                            std::uint64_t original_protection)
    -> Result<void>;
[[nodiscard]] VEILHOOK_API auto ResolvePageTrap(
    MemoryOperations& memory, std::uint64_t page_address,
    std::uint64_t original_protection) -> Result<void>;

}  // namespace VeilHook

#endif  // VEILHOOK_PAGETRAP_HPP
