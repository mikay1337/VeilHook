// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_HOOKREGISTRY_HPP
#define VEILHOOK_HOOKREGISTRY_HPP

//==============================================================================
// Stage 5 hook registry and lifecycle (PRD §6.7, §8; ADR-0005, ADR-0008,
// ADR-0012).
//
// Internal implementation behind the public free functions in
// include/VeilHook/Hook.hpp. One registry instance exists per loaded library
// (runtime instance): a function-local static. Independent static copies or
// separate loaded modules do not share it -- no process-wide guarantee is
// claimed (ADR-0012 §2).
//
// Entry states:
//   Prepared    -- reserved by build(); trampoline, detour stub and patch
//                  plan prepared; target unpatched; ownership held.
//   Enabled     -- patch committed and verified; active state published
//                  only after verification (ADR-0005 item 6).
//   Quarantined -- an indeterminate patch outcome: the target state is not
//                  known to match either bytes; ownership is retained and
//                  never silently released (ADR-0012 §3.1). Lifecycle calls
//                  on a quarantined entry report HookInvalid.
//
// Lifecycle transitions run the Stage 4 transactions (activation / disable)
// and publish through the transaction's publication sink, so "published
// after verification" is structural, not a convention. Removal of an
// enabled hook runs the disable transaction first; reclamation (trampoline
// and stub release) happens only after the entry is unpatched and the
// trampoline range has been coordinated -- a thread still executing inside
// the trampoline defers reclamation with ReclamationDeferred (ADR-0008).
//
// Every transition holds the registry mutex for its whole duration: only
// one build/enable transaction may own a target address at a time
// (PRD §6.7). The mutex is never held across a user callback -- callbacks
// are the detour's own code, invoked by the hooked target, not by the
// registry.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "memory/MemoryOperations.hpp"
#include "patch/PatchTransaction.hpp"
#include "synchronization/ThreadCoordinator.hpp"
#include "trampoline/Trampoline.hpp"

namespace VeilHook::detail
{

// One registered hook. Owns its trampoline and detour stub for the registry
// entry's lifetime; the patch plan is pure data referencing them.
struct HookEntry
{
  enum class State : std::uint8_t
  {
    Prepared,
    Enabled,
    Quarantined,
  };

  HookId id = kInvalidHookId;
  State state = State::Prepared;

  std::optional<Trampoline> trampoline;
  // Detached stub allocation entry point (the address the patch's rel32
  // jump targets). Owned through `detour_allocation`; released only after
  // the entry is unpatched and reclamation is provably safe.
  std::optional<Allocation> detour_allocation;
  std::uintptr_t detour_address = 0;

  // Prepared at build time so activation is a transaction over existing
  // resources (PRD §7.2 item 13). Regenerated only if a re-enable finds the
  // stored plan's pre-state no longer matches the target (an external
  // writer); the transaction itself then reports PatchTargetModified.
  PatchPlan plan{};

  // Owned callable storage handed over by the builder (Stage 6 capturing
  // callables); the deleter runs when the entry is finally reclaimed.
  void* callable_storage = nullptr;
  void (*destroy_callable_storage)(void*) noexcept = nullptr;

  // Stage 6 owned bundle (capturing callable / HookContext). Stable heap
  // allocation whose head is the HookControl block. The detour stub loads
  // this pointer into r10; the thunk only reads it while the hook remains
  // registered and enabled (RemoveHook refuses with ReclamationDeferred
  // while a dispatch is in flight).
  void* owned_bundle = nullptr;
  void (*destroy_owned_bundle)(void*) noexcept = nullptr;

  // Stage 8 generated-code hook (ADR-0015). When set, `detour_allocation`
  // holds the validated user-generated body instead of the synthesized stub
  // jumps above; the trampoline is still created for call_original /
  // GetOriginal. The entry keeps the deleter for the erased callback
  // storage (the user's `void(CodeBuilder&)` callable), destroyed on final
  // reclamation.
  bool is_code_hook = false;
  void* code_callback_storage = nullptr;
  void (*destroy_code_callback_storage)(void*) noexcept = nullptr;

  // Stage 9 register hook (ADR-0016). When set, `detour_allocation` holds the
  // generated save/call/restore detour; `register_bundle` is the control
  // block + callable. Removed only after inflight drains and the detour range
  // is coordinated, exactly like an owned hook.
  bool is_register_hook = false;
  void* register_bundle = nullptr;
  void (*destroy_register_bundle)(void*) noexcept = nullptr;

  [[nodiscard]] auto entry_address() const noexcept -> std::uintptr_t
  { return trampoline.has_value() ? trampoline->address() : 0; }
};

// The runtime-instance hook registry. All public entry points serialize on
// the Impl mutex; `entries` is keyed by HookId (target address).
//
// VEILHOOK_API on the class (following the Stage 1/3/4 internal-header
// pattern) so the internal test executables can reach the testing seam
// through the shared-library build; this header is not installed.
//
// Methods are noexcept: the .cpp facade converts allocation failure into
// InternalInvariantViolated (mirroring MemoryOperations::ChangeProtection)
// and delegates the real work to Impl, which is defined in the .cpp.
class VEILHOOK_API HookRegistry
{
 public:
  HookRegistry();
  HookRegistry(const HookRegistry&) = delete;
  auto operator=(const HookRegistry&) -> HookRegistry& = delete;
  HookRegistry(HookRegistry&&) = delete;
  auto operator=(HookRegistry&&) -> HookRegistry& = delete;
  ~HookRegistry();

  // Reserve-and-prepare a new hook (ADR-0012 §3). Atomic under the registry
  // mutex: exactly one concurrent build for an address wins.
  [[nodiscard]] auto Build(const HookBuildRequest& request) const noexcept
      -> Result<HookId>;

  [[nodiscard]] auto Enable(HookId id) const noexcept -> Result<void>;
  [[nodiscard]] auto Disable(HookId id) const noexcept -> Result<void>;
  [[nodiscard]] auto Remove(HookId id) const noexcept -> Result<void>;
  [[nodiscard]] auto EnableAll() const noexcept -> Result<void>;
  [[nodiscard]] auto DisableAll() const noexcept -> Result<void>;

  // Checked trampoline-entry lookup behind GetOriginal<Fn>.
  [[nodiscard]] auto OriginalEntry(HookId id) const noexcept
      -> Result<std::uintptr_t>;

  // Test seam: backend overrides. Production passes null and the registry
  // creates the platform backends. A test that rolls the registry back to
  // its initial state must reset these to null.
  void SetBackendsForTesting(
      std::unique_ptr<MemoryOperations> memory,
      std::unique_ptr<InstructionDecoder> decoder,
      std::unique_ptr<ThreadCoordinator> coordinator) const;

  // Test seam: drop every entry and release its resources. Only for tests
  // that fully unpatch first via the public lifecycle; the destructor of
  // the entries releases trampoline/stub allocations.
  void ResetForTesting() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// The registry of the current runtime instance (one per loaded library).
[[nodiscard]] VEILHOOK_API auto Registry() noexcept -> HookRegistry&;

}  // namespace VeilHook::detail

#endif  // VEILHOOK_HOOKREGISTRY_HPP
