// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_BREAKPOINTREGISTRY_HPP
#define VEILHOOK_BREAKPOINTREGISTRY_HPP

//==============================================================================
// Stage 10 software-breakpoint registry and lifecycle (PRD §6.8, §12 Stage 10;
// ADR-0010).
//
// Separate from the hook registry: a breakpoint is a trigger mechanism, not a
// patch strategy, so it gets its own registry, its own ID type, and its own
// enable/disable path (single-byte 0xCC writes under thread coordination).
//
// Build prepares a one-instruction trampoline (relocated original instruction
// plus continuation transfer to site + instruction length) and reserves the
// BreakpointId without touching the site. Enable writes the 0xCC under
// coordination (protecting the site byte) and publishes the dispatch state.
// Disable restores the original byte under coordination. Remove disables (if
// enabled), retires the slot from lookup, and reclaims only once no handler
// invocation is in flight and no thread is executing inside the trampoline.
//
// The VEH handler reads BreakpointSlot records lock-free (fixed 256-slot
// array, state-word publication, handler-epoch reclamation -- the Stage 7
// pattern). The handler path performs NO allocation, NO blocking lock, and NO
// Win32 calls beyond editing the faulting CONTEXT; the user callback runs
// inline on the faulting thread through the Stage 9 RegisterHookThunk.
//==============================================================================

#include <atomic>
#include <cstdint>
#include <memory>

#include "VeilHook/Breakpoint.hpp"
#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "memory/MemoryOperations.hpp"
#include "synchronization/ThreadCoordinator.hpp"

namespace VeilHook::detail
{

// Slot states (lock-free publication):
//   Empty    -- never used or fully reclaimed.
//   Live     -- published; the handler may match it (armed gates the claim).
//   Retired  -- removed from lookup; reclaimed only after the handler epoch
//               and the trampoline range are proven quiescent.
inline constexpr std::uint64_t kBreakpointSlotEmpty = 0;
inline constexpr std::uint64_t kBreakpointSlotLive = 1;
inline constexpr std::uint64_t kBreakpointSlotRetired = 2;

// One registered software breakpoint. Immutable after publication except for
// the two atomic dispatch flags.
struct BreakpointSlot
{
  std::uintptr_t site_address = 0;
  std::uintptr_t trampoline_entry = 0;
  // Stage 9 bundle (control block + callable). `inflight` is incremented by
  // the VEH handler before the thunk runs and decremented exactly once by
  // the thunk's dispatch guard.
  void* register_bundle = nullptr;
  std::uintptr_t callback_address = 0;  // RegisterHookThunk<Callback>::Invoke
  std::uint8_t original_byte = 0;

  // True while our 0xCC byte is (or may still be) present at the site: the
  // handler claims a STATUS_BREAKPOINT at this site and redirects it to the
  // trampoline. Cleared only after the original byte is restored under
  // coordination, so a hit in the disable window is still claimed (never
  // forwarded as an unrelated exception) and simply skips the callback.
  std::atomic<bool> armed{false};

  // True while a hit should invoke the user callback. Cleared at the start
  // of Disable so hits racing the byte restore are redirected without
  // dispatching (disable-window semantics, ADR-0010 §2.5).
  std::atomic<bool> dispatching{false};
};

// One registry slot (lock-free publication cell).
struct BreakpointRegistrySlot
{
  std::atomic<BreakpointSlot*> record{nullptr};
  std::atomic<std::uint64_t> state{kBreakpointSlotEmpty};
};

// The breakpoint registry of the current runtime instance (one per loaded
// library; leaked process-lifetime like the page-trap manager so the VEH
// handler never points into freed code -- ADR-0010 §4).
class VEILHOOK_API BreakpointRegistry
{
 public:
  BreakpointRegistry();
  BreakpointRegistry(const BreakpointRegistry&) = delete;
  auto operator=(const BreakpointRegistry&) -> BreakpointRegistry& = delete;
  BreakpointRegistry(BreakpointRegistry&&) = delete;
  auto operator=(BreakpointRegistry&&) -> BreakpointRegistry& = delete;
  ~BreakpointRegistry();

  // Reserves and prepares a new breakpoint (ADR-0010 §3). Does not write the
  // 0xCC byte. Atomic under the registry mutex: exactly one concurrent build
  // for a site wins.
  [[nodiscard]] auto Build(const BreakpointBuildRequest& request) noexcept
      -> Result<BreakpointId>;

  [[nodiscard]] auto Enable(BreakpointId id) noexcept -> Result<void>;
  [[nodiscard]] auto Disable(BreakpointId id) noexcept -> Result<void>;
  [[nodiscard]] auto Remove(BreakpointId id) noexcept -> Result<void>;

  // Lock-free lookup for the VEH handler: the live slot whose site matches
  // `address`, or nullptr. Never allocates, never locks. The returned record
  // stays valid until the registry reclaims it, which the handler-epoch rule
  // prevents while any invocation that could have matched is in flight.
  [[nodiscard]] auto Lookup(std::uintptr_t address) const noexcept
      -> BreakpointSlot*;

  // Handler epoch bracketing (platform backend): Enter before Lookup, Leave
  // after the redirect decision is complete. Reclamation keys off the counter.
  auto EnterHandler() const noexcept -> void;
  auto LeaveHandler() const noexcept -> void;

  // True once the VEH handler is registered.
  [[nodiscard]] auto handler_registered() const noexcept -> bool;

  // Testing/platform seam: the registered handler handle (nullptr until
  // registration succeeds).
  [[nodiscard]] auto HandlerHandle() const noexcept -> void*;

  // Platform-backend seam: records the successful registration. Called by
  // the Win32 backend after AddVectoredExceptionHandler succeeds.
  auto SetHandlerRegistered(void* handle) const noexcept -> void;

  // Ensures the VEH handler is registered (idempotent). Returns false only
  // if registration fails.
  [[nodiscard]] auto EnsureHandler() noexcept -> bool;

  // Test seam: backend overrides. Production passes null and the registry
  // creates the platform backends. A test that rolls the registry back to
  // its initial state must reset these to null.
  void SetBackendsForTesting(std::unique_ptr<MemoryOperations> memory,
                             std::unique_ptr<InstructionDecoder> decoder,
                             std::unique_ptr<ThreadCoordinator> coordinator);

  // Test seam: drop every entry and release its resources. Only for tests
  // that fully disable/remove first; entries release trampolines and bundles.
  void ResetForTesting() noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// The registry of the current runtime instance (one per loaded library).
[[nodiscard]] VEILHOOK_API auto BreakpointRegistryInstance() noexcept
    -> BreakpointRegistry&;

// Platform-backend seam (defined in Win32SoftwareBreakpoint.cpp on the
// supported configuration; a failing stub otherwise). Registers the single
// process VEH handler for software breakpoints and records it via
// SetHandlerRegistered. Returns false only if registration fails.
auto RegisterSoftwareBreakpointHandler(BreakpointRegistry& registry) noexcept
    -> bool;

}  // namespace VeilHook::detail

#endif  // VEILHOOK_BREAKPOINTREGISTRY_HPP
