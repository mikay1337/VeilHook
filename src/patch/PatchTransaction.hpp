// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_PATCHTRANSACTION_HPP
#define VEILHOOK_PATCHTRANSACTION_HPP

//==============================================================================
// Stage 4 patch transaction (PRD §7.4, §12 Stage 4; ADR-0005, ADR-0006).
//
// Internal interface: a patch is a plan plus a transaction. The plan is pure
// data (target, original bytes, replacement bytes, strategy). The transaction
// applies it through ten explicit, individually observable steps: prepare,
// snapshot, coordinate, revalidate, commit, flush, verify, publish, resume,
// and rollback on failure (ADR-0005 items 1-2, 6).
//
// Safety semantics implemented here:
//   - Revalidation is mandatory and separate from the snapshot (it catches an
//     external writer between preparation and commit, ADR-0005 item 3).
//   - Nothing is published before verification: the publication sink is only
//     invoked after the committed bytes are re-read and compared.
//   - Rollback failure is a distinct outcome: RollbackFailed /
//     TargetStateIndeterminate are never reported as ordinary failure, and
//     once the commit window has opened a failure is not dressed as success
//     (ADR-0005 item 4, PRD §7.4).
//   - Strategy selection is explicit: the five-byte coldpatch jump is the
//     only plan this stage builds; hotpatch layouts are rejected with
//     PatchLayoutNotHotpatchable until a later stage proves them compatible
//     (ADR-0005 item 5).
//
// The transaction writes only through MemoryOperations, coordinates only
// through ThreadCoordinator and publishes only through the caller's sink.
// It never interprets callback signatures (PRD §10.3) and makes no public
// API claims.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "memory/MemoryOperations.hpp"
#include "synchronization/ThreadCoordinator.hpp"
#include "trampoline/Trampoline.hpp"

namespace VeilHook
{

//------------------------------------------------------------------------------
// Patch strategy
//
// ColdPatch is the five-byte near rel32 jump written over ordinary
// prologue bytes. HotPatch would require a two-byte short-jump slot followed
// by five-byte alignment padding (MSVC /hotpatch layout); Stage 4 does not
// prove that layout, so plans requesting it are rejected explicitly rather
// than silently downgraded (ADR-0005 item 5, PRD §11.2).
//------------------------------------------------------------------------------
enum class PatchStrategy : std::uint8_t
{
  ColdPatch,
  HotPatch,
};

[[nodiscard]] VEILHOOK_API auto Name(PatchStrategy strategy) noexcept
    -> std::string_view;

//------------------------------------------------------------------------------
// PatchPlan
//
// Pure data describing one patch. `original_bytes` is the snapshot of the
// displaced block taken at preparation time; `replacement_bytes` is the
// committed transfer to the trampoline (a five-byte E9 rel32 jump for a
// coldpatch). `displaced_size` (>= replacement size) is the number of bytes
// the trampoline continues from, i.e. the restored region on rollback.
//
// The trampoline is referenced, not owned: the owning hook (Stage 5) keeps
// the Trampoline handle alive for the transaction's lifetime. A plan built
// from an invalid trampoline fails its Prepare step.
//------------------------------------------------------------------------------
struct PatchPlan
{
  std::uint64_t target_address = 0;

  // Snapshot of the displaced block, taken at preparation time. Its size is
  // displaced_size; rollback and revalidation compare against it.
  std::vector<std::byte> original_bytes;

  // Transfer bytes written over the head of the block (the five-byte E9
  // rel32 jump for a coldpatch). Never longer than the displaced block.
  std::vector<std::byte> replacement_bytes;

  std::size_t displaced_size = 0;
  PatchStrategy strategy = PatchStrategy::ColdPatch;
  std::uint64_t trampoline_address = 0;
};

//------------------------------------------------------------------------------
// Transaction phases
//
// The ten steps of PRD §7.4 in order, plus a terminal RolledBack marker.
// Each phase is individually failure-injectable (see TransactionControls).
//------------------------------------------------------------------------------
enum class TransactionPhase : std::uint8_t
{
  Prepare,
  Snapshot,
  Coordinate,
  Revalidate,
  Commit,
  Flush,
  Verify,
  Publish,
  Resume,
  Rollback,
  Committed,
  RolledBack,
};

[[nodiscard]] VEILHOOK_API auto Name(TransactionPhase phase) noexcept
    -> std::string_view;

//------------------------------------------------------------------------------
// PatchOutcome
//
// The terminal classification of one transaction. Indeterminate means the
// target's state is not known to match either the original or the committed
// bytes; callers must not continue as if nothing happened (ADR-0005 item 4).
//------------------------------------------------------------------------------
enum class PatchOutcome : std::uint8_t
{
  Committed,
  RolledBack,
  Indeterminate,
};

[[nodiscard]] VEILHOOK_API auto Name(PatchOutcome outcome) noexcept
    -> std::string_view;

struct PatchResult
{
  PatchOutcome outcome = PatchOutcome::RolledBack;
  TransactionPhase last_phase = TransactionPhase::Prepare;
  // Default-constructed (Succeeded) error for a committed result.
  Error error;

  // True when the rollback itself did not fully restore the target or a
  // publication step failed after bytes were committed: the target state is
  // indeterminate and the caller must not proceed as if nothing happened.
  [[nodiscard]] constexpr auto IsIndeterminate() const noexcept -> bool
  { return outcome == PatchOutcome::Indeterminate; }
};

//------------------------------------------------------------------------------
// Publication sink
//
// Invoked exactly once, during the Publish step, after Verify. This is the
// registry/dispatcher publication point of PRD §7.4 step 8: Stage 5's hook
// registry will install its dispatcher state here. Stage 4 has no registry,
// so the default sink is a no-op and tests supply a recording sink to prove
// the publish-before/after ordering against verification.
//------------------------------------------------------------------------------
using PublicationSink = std::function<Result<void>()>;

//------------------------------------------------------------------------------
// TransactionControls
//
// Test seam evaluated at every phase boundary. Failure injection is a Stage 4
// acceptance criterion (ADR-0005 item 2): injecting an error at a phase makes
// the transaction behave exactly as if that phase's work had failed, with the
// error code preserved. Production passes a default-constructed control; the
// coordinator, memory and sink failures are injected through their own fakes.
//------------------------------------------------------------------------------
struct TransactionControls
{
  // When set, the phase finishes with this error instead of doing its work.
  // The transaction still rolls back whenever the commit window is open.
  std::function<std::optional<Error>(TransactionPhase)> inject_failure;

  // Optional observer invoked on entering each phase, including Rollback
  // (a no-op by default). Tests use it to assert step order and
  // publish-after-verify.
  std::function<void(TransactionPhase)> on_phase;

  // When false (test seam), the Coordinate step runs without a coordinator:
  // the transaction refuses with ThreadCoordinationFailed rather than
  // silently skipping coordination in Safe mode (PRD §11.2). Default: use
  // the supplied coordinator; a null coordinator refuses the same way.
  bool use_coordinator = true;
};

//------------------------------------------------------------------------------
// TransactionRequest
//------------------------------------------------------------------------------
struct TransactionRequest
{
  PatchPlan plan{};
  // Empty function by default: a transaction with no sink still publishes
  // (the Publish step is observed but does nothing).
  PublicationSink publish;
  TransactionControls controls{};
};

// Builds the coldpatch plan for a target whose trampoline already exists.
// Reads the displaced block through `memory`, derives the instruction-
// boundary displaced size from `minimum_displaced` (the five-byte jump), and
// rejects unreachable trampolines. The trampoline bytes must already be
// published (Stage 3); this function never writes trampoline memory and never
// modifies the target bytes. HotPatch strategy is rejected with
// PatchLayoutNotHotpatchable explicitly -- never silently downgraded.
[[nodiscard]] VEILHOOK_API auto BuildColdPatchPlan(
    InstructionDecoder& decoder, MemoryOperations& memory,
    std::uint64_t target_address, std::size_t minimum_displaced,
    const Trampoline& trampoline, PatchStrategy strategy) -> Result<PatchPlan>;

// Executes one patch transaction against `plan`. The plan is copied into the
// request so the caller keeps its own pure data. On success the target holds
// the replacement bytes, the instruction cache has been flushed, the bytes
// have been verified, and `publish` has run exactly once. On any failure the
// original bytes and protections are restored where possible; rollback
// failure is reported distinctly (Indeterminate outcome).
[[nodiscard]] VEILHOOK_API auto ExecutePatchTransaction(
    MemoryOperations& memory, ThreadCoordinator* coordinator,
    const TransactionRequest& request) -> Result<PatchResult>;

//------------------------------------------------------------------------------
// Disable transaction (Stage 4 scope: the mirror of activation)
//
// Restores the original displaced bytes and reports unpublished state
// through the sink. Only the byte-restoration steps run here: snapshot,
// coordinate, commit (original bytes), flush and unpublish, with the same
// rollback-on-failure semantics as activation. The tombstone/registry side
// of disabling arrives with Stage 5's lifecycle; Stage 4 proves the
// transactional mechanics.
//------------------------------------------------------------------------------
[[nodiscard]] VEILHOOK_API auto ExecuteDisableTransaction(
    MemoryOperations& memory, ThreadCoordinator* coordinator,
    const PatchPlan& plan, const PublicationSink& unpublish,
    const TransactionControls& controls = {}) -> Result<PatchResult>;

}  // namespace VeilHook

#endif  // VEILHOOK_PATCHTRANSACTION_HPP
