//==============================================================================
// Stage 4 patch transaction (PRD §7.4, §12 Stage 4; ADR-0005, ADR-0006).
//
// Ten explicit steps: prepare, snapshot, coordinate, revalidate, commit,
// flush, verify, publish, resume, and rollback on failure. The commit window
// opens at commit and closes at verify: any failure after the first byte is
// written must roll back or be reported indeterminate. Publication happens
// only after verification (ADR-0005 item 6).
//==============================================================================

#include "patch/PatchTransaction.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <optional>
#include <ranges>
#include <span>
#include <utility>
#include <vector>

#include "instruction/relocation/Relocation.hpp"
#include "patch/PageTrap.hpp"

namespace VeilHook
{

VEILHOOK_API auto Name(PatchStrategy strategy) noexcept -> std::string_view
{
  switch (strategy)
  {
    case PatchStrategy::ColdPatch: return "ColdPatch";
    case PatchStrategy::PageTrap: return "PageTrap";
  }
  return "Unknown";
}

VEILHOOK_API auto Name(TransactionPhase phase) noexcept -> std::string_view
{
  switch (phase)
  {
    case TransactionPhase::Prepare: return "Prepare";
    case TransactionPhase::Snapshot: return "Snapshot";
    case TransactionPhase::Coordinate: return "Coordinate";
    case TransactionPhase::Revalidate: return "Revalidate";
    case TransactionPhase::Commit: return "Commit";
    case TransactionPhase::Flush: return "Flush";
    case TransactionPhase::Verify: return "Verify";
    case TransactionPhase::Publish: return "Publish";
    case TransactionPhase::Resume: return "Resume";
    case TransactionPhase::Rollback: return "Rollback";
    case TransactionPhase::Committed: return "Committed";
    case TransactionPhase::RolledBack: return "RolledBack";
  }
  return "Unknown";
}

VEILHOOK_API auto Name(PatchOutcome outcome) noexcept -> std::string_view
{
  switch (outcome)
  {
    case PatchOutcome::Committed: return "Committed";
    case PatchOutcome::RolledBack: return "RolledBack";
    case PatchOutcome::Indeterminate: return "Indeterminate";
  }
  return "Unknown";
}

namespace
{

constexpr auto kPatchJumpSize = std::size_t{5};

// rel32 reachability for the five-byte coldpatch jump: the displacement is
// signed 32-bit measured from the end of the jump instruction.
auto FitsRel32(std::uint64_t from_end, std::uint64_t target) noexcept -> bool
{
  const auto delta = target - from_end;
  return delta <= static_cast<std::uint64_t>(kX64MaxRel32Displacement) ||
         delta >= kX64MinRel32AsUnsigned;
}

auto WriteBytes(MemoryOperations& memory, std::uintptr_t address,
                std::span<const std::byte> data) -> Result<void>
{
  auto changed = memory.ChangeProtection(
      address, data.size(), PageProtection::Read | PageProtection::Write);
  if (!changed) { return std::unexpected(changed.error()); }
  auto guard = std::move(*changed);

  auto written = memory.Write(address, data);
  if (!written)
  {
    auto write_error = written.error();
    auto restored = guard.restore();
    if (!restored) { return std::unexpected(restored.error()); }
    return std::unexpected(write_error);
  }

  auto restored = guard.restore();
  if (!restored) { return std::unexpected(restored.error()); }
  return memory.FlushInstructionCache(address, data.size());
}

auto ReadEquals(MemoryOperations& memory, std::uintptr_t address,
                std::span<const std::byte> expected) -> Result<bool>
{
  std::vector<std::byte> actual(expected.size());
  auto read = memory.Read(address, actual);
  if (!read) { return std::unexpected(read.error()); }
  return std::memcmp(actual.data(), expected.data(), expected.size()) == 0;
}

struct TransactionState
{
  CoordinationSession session{};
  bool commit_window_open = false;
  bool commit_completed = false;
};

// Runs one phase body unless failure injection replaces it. `work` is only
// invoked when no injected error applies.
template <typename Work>
auto RunPhase(TransactionPhase phase, const TransactionControls& controls,
              Work&& work) -> Result<void>
{
  if (controls.on_phase) { controls.on_phase(phase); }
  if (controls.inject_failure)
  {
    if (const auto injected = controls.inject_failure(phase))
    {
      return std::unexpected(*injected);
    }
  }
  return std::invoke(std::forward<Work>(work));
}

// Restores the transaction's pre-state bytes (the displaced block as it was
// before the commit: originals for activation, patched bytes for disable)
// and flushes. Returns Ok only when the bytes are provably back (re-read
// comparison) -- anything else is a rollback failure whose caller classifies
// it indeterminate.
// The address the plan's block image starts at: the entry for both
// coldpatch and page-trap plans (ADR-0013: no padding slot). The
// patch_above_address field is retained at the target for shape
// compatibility only.
auto BlockAddress(const PatchPlan& plan) -> std::uint64_t
{
  (void)plan;
  return plan.target_address;
}

// Writes the plan's block image (a full block-length span) in commit order.
// A plan with ordered write segments writes them one at a time; a plan
// without segments writes one contiguous block (coldpatch and page-trap).
auto WriteBlock(MemoryOperations& memory, std::uint64_t block_address,
                std::span<const std::byte> block_image, const PatchPlan& plan)
    -> Result<void>
{
  if (!plan.write_segments.empty())
  {
    // Validate every segment against the block image before touching
    // memory: `WriteBlock` is also called with mirrored (reversed-order)
    // segment lists from the disable and rollback paths, so nothing here
    // may assume declaration order -- in particular not `front()`/`back()`
    // for coverage. An out-of-range segment is an internal inconsistency
    // and must fail without having written anything through this call.
    for (const auto& segment : plan.write_segments)
    {
      if (segment.block_offset > block_image.size() ||
          segment.bytes.size() > block_image.size() - segment.block_offset)
      {
        return Fail(ErrorCode::InternalInvariantViolated,
                    "patch write segment lies outside the block image");
      }
    }

    for (const auto& segment : plan.write_segments)
    {
      if (segment.bytes.empty()) { continue; }
      auto written = WriteBytes(
          memory,
          static_cast<std::uintptr_t>(block_address + segment.block_offset),
          std::span<const std::byte>(segment.bytes));
      if (!written) { return written; }
    }

    // Any block byte outside the declared segments is written after the
    // declared segments, in increasing offset order, so the committed
    // image is the full post-state block. Coverage is the union of the
    // segment ranges (never derived from the last segment: declaration
    // order is reversed on the disable/rollback paths, where a
    // `back()`-derived offset would point at the first segment and the
    // trailing write would overwrite just-restored bytes with the
    // post-state image -- re-installing the patch being removed).
    std::vector<bool> covered(block_image.size(), false);
    for (const auto& segment : plan.write_segments)
    {
      for (std::size_t i = segment.block_offset;
           i < segment.block_offset + segment.bytes.size(); ++i)
      {
        covered[i] = true;
      }
    }
    std::size_t index = 0;
    while (index < covered.size())
    {
      if (covered[index])
      {
        ++index;
        continue;
      }
      const std::size_t begin = index;
      while (index < covered.size() && !covered[index]) { ++index; }
      auto written =
          WriteBytes(memory, static_cast<std::uintptr_t>(block_address + begin),
                     block_image.subspan(begin, index - begin));
      if (!written) { return written; }
    }
    return Ok();
  }
  return WriteBytes(memory, static_cast<std::uintptr_t>(block_address),
                    block_image);
}

auto Rollback(MemoryOperations& memory, const PatchPlan& plan,
              std::span<const std::byte> pre_state_bytes) -> Result<void>
{
  const auto block = BlockAddress(plan);
  // Mirror the commit order on restore: the entry segment first, then the
  // above-jump, so a concurrent entrant during rollback still lands whole.
  PatchPlan mirrored = plan;
  if (!plan.write_segments.empty())
  {
    std::vector<PatchPlan::WriteSegment> reversed;
    reversed.reserve(plan.write_segments.size());
    for (auto it = plan.write_segments.rbegin();
         it != plan.write_segments.rend(); ++it)
    {
      reversed.push_back(PatchPlan::WriteSegment{
          .block_offset = it->block_offset,
          .bytes = std::vector<std::byte>(
              pre_state_bytes.begin() +
                  static_cast<std::ptrdiff_t>(it->block_offset),
              pre_state_bytes.begin() +
                  static_cast<std::ptrdiff_t>(it->block_offset +
                                              it->bytes.size()))});
    }
    mirrored.write_segments = std::move(reversed);
  }
  auto restored = WriteBlock(memory, block, pre_state_bytes, mirrored);
  if (!restored) { return restored; }
  auto verified =
      ReadEquals(memory, static_cast<std::uintptr_t>(block), pre_state_bytes);
  if (!verified) { return std::unexpected(verified.error()); }
  if (!*verified)
  {
    return Fail(ErrorCode::RollbackFailed,
                "rollback verification read-back mismatch");
  }
  return Ok();
}

auto ValidatePlan(const PatchPlan& plan) -> Result<void>
{
  if (plan.target_address == 0)
  {
    return Fail(ErrorCode::MemoryRangeInvalid, "patch target is required");
  }
  if (plan.strategy != PatchStrategy::PageTrap)
  {
    if (plan.displaced_size == 0 ||
        plan.original_bytes.size() != plan.displaced_size)
    {
      return Fail(ErrorCode::RelocationFailed,
                  "patch plan displaced block is inconsistent");
    }
    if (plan.replacement_bytes.empty() ||
        plan.replacement_bytes.size() > plan.displaced_size)
    {
      return Fail(ErrorCode::RelocationFailed,
                  "patch replacement does not fit the displaced block");
    }
  }
  if (plan.target_address >
      std::numeric_limits<std::uint64_t>::max() - plan.displaced_size)
  {
    return Fail(ErrorCode::MemoryRangeInvalid,
                "patch target range overflows the address space");
  }
  const auto pagetrap = plan.strategy == PatchStrategy::PageTrap;
  if (pagetrap)
  {
    // A page-trap plan patches at the entry like a coldpatch (ADR-0013):
    // the displaced block and replacement head must be consistent, and
    // the transaction arms every intersecting page itself at commit time.
    // Hand-built plans that do not carry the entry block are refused --
    // the former padding-slot block shape is no longer a strategy.
    if (plan.displaced_size == 0 ||
        plan.original_bytes.size() != plan.displaced_size ||
        plan.replacement_bytes.empty() ||
        plan.replacement_bytes.size() > plan.displaced_size)
    {
      return Fail(ErrorCode::PatchLayoutNotHotpatchable,
                  "page-trap plan does not carry the entry block");
    }
  }
  // Segment layouts are validated against the block image before any
  // memory traffic: every segment must be non-empty and lie inside the
  // block, and segments must not overlap (the transaction writes them
  // verbatim in order, so an overlap would let a later write clobber an
  // earlier one).
  if (!plan.write_segments.empty())
  {
    const std::size_t block_size = plan.original_bytes.size();
    for (const auto& segment : plan.write_segments)
    {
      if (segment.bytes.empty() || segment.block_offset > block_size ||
          segment.bytes.size() > block_size - segment.block_offset)
      {
        return Fail(ErrorCode::InternalInvariantViolated,
                    "patch write segment is empty or outside the block "
                    "image");
      }
    }
    for (std::size_t i = 0; i < plan.write_segments.size(); ++i)
    {
      for (std::size_t j = i + 1; j < plan.write_segments.size(); ++j)
      {
        const auto& first = plan.write_segments[i];
        const auto& second = plan.write_segments[j];
        if (first.block_offset < second.block_offset + second.bytes.size() &&
            second.block_offset < first.block_offset + first.bytes.size())
        {
          return Fail(ErrorCode::InternalInvariantViolated,
                      "patch write segments overlap");
        }
      }
    }
    (void)pagetrap;
  }
  if (plan.trampoline_address == 0)
  {
    return Fail(ErrorCode::RelocationFailed, "patch plan has no trampoline");
  }
  if (!FitsRel32(plan.target_address + kPatchJumpSize, plan.trampoline_address))
  {
    return Fail(ErrorCode::RelocationOutOfRange,
                "trampoline is not reachable by a rel32 patch jump");
  }
  return Ok();
}

enum class Direction : std::uint8_t
{
  Activate,
  Disable,
};

auto RunTransaction(MemoryOperations& memory, ThreadCoordinator* coordinator,
                    const PatchPlan& plan, const PublicationSink& publish,
                    const TransactionControls& controls, Direction direction)
    -> Result<PatchResult>
{
  auto failed = [](Error error, TransactionPhase phase,
                   PatchOutcome outcome) -> Result<PatchResult>
  {
    return PatchResult{.outcome = outcome, .last_phase = phase, .error = error};
  };

  // Prepare: validate the plan before any memory traffic. A rejected plan
  // has touched nothing: no rollback, no publication, no coordination.
  auto prepared =
      RunPhase(TransactionPhase::Prepare, controls,
               [&]() -> Result<void> { return ValidatePlan(plan); });
  if (!prepared)
  {
    return failed(prepared.error(), TransactionPhase::Prepare,
                  PatchOutcome::RolledBack);
  }

  const auto block = static_cast<std::uintptr_t>(BlockAddress(plan));
  TransactionState state;

  // Direction state: activation moves originals -> replacement, disable
  // moves replacement -> originals. Snapshot, revalidate and rollback all
  // compare/commit against the pre-state, verify against the post-state.
  //
  // The block image starts at BlockAddress(plan): the entry for both
  // strategies (ADR-0013 removed the patch-above slot). original_bytes is
  // the whole displaced block and replacement_bytes overlays its head;
  // both directions are the same block swap with the order mirrored on
  // rollback.
  const auto block_address = BlockAddress(plan);

  // Page-trap window state (Stage 7, ADR-0013). Declared before the
  // rollback path so every failure after arming can close the window:
  // restore the verified original protection, then publish the gate
  // outcome. `trap_armed` is set only after ArmPageTraps succeeds; the
  // window is closed exactly once by resolve/fail/disarm below.
  std::vector<PageProtectionSpan> trap_spans;
  bool trap_armed = false;
  std::vector<std::byte> pre_state_block;
  std::vector<std::byte> post_state_block;
  if (direction == Direction::Activate)
  {
    pre_state_block = plan.original_bytes;
    post_state_block = plan.original_bytes;
    std::ranges::copy(plan.replacement_bytes, post_state_block.begin());
  }
  else
  {
    pre_state_block = plan.original_bytes;
    std::ranges::copy(plan.replacement_bytes, pre_state_block.begin());
    post_state_block = plan.original_bytes;
  }

  // The ordered write plan for this direction: activation writes the
  // declared segments in order. Rollback and disable restore the
  // pre-state with the mirrored order, so a thread entering mid-restore
  // still lands whole at either the original or the detour.
  // WriteBlock writes each segment's bytes verbatim, and the declared
  // segment bytes are the *patched* form. For the disable direction the
  // restore must write the original form, so slice the segments from the
  // post-state image (reversed order) instead of reusing the plan's bytes.
  PatchPlan directional_plan = plan;
  if (direction == Direction::Disable && !plan.write_segments.empty())
  {
    std::vector<PatchPlan::WriteSegment> mirrored;
    mirrored.reserve(plan.write_segments.size());
    for (auto it = plan.write_segments.rbegin();
         it != plan.write_segments.rend(); ++it)
    {
      mirrored.push_back(PatchPlan::WriteSegment{
          .block_offset = it->block_offset,
          .bytes = std::vector<std::byte>(
              post_state_block.begin() +
                  static_cast<std::ptrdiff_t>(it->block_offset),
              post_state_block.begin() +
                  static_cast<std::ptrdiff_t>(it->block_offset +
                                              it->bytes.size()))});
    }
    directional_plan.write_segments = std::move(mirrored);
  }

  // One rollback path for every failure after Prepare (PRD §7.4 step 10).
  // state.commit_window_open decides whether target bytes must be restored
  // (re-read verified) or whether the failure happened entirely before any
  // write. A rollback failure is reported distinctly -- Indeterminate with
  // the rollback error preserved as diagnostic -- never as ordinary failure.
  // Closes an armed page-trap window during rollback. Protection is
  // restored (verified) first; the gate state is then published so parked
  // threads resume only into an executable page. A restoration failure
  // fails the gates (parked threads hit the deterministic failure stub)
  // and is reported distinctly -- never rolled-back success (ADR-0013 §6).
  auto close_trap_window = [&](bool fail_gates) -> Result<void>
  {
    if (!trap_armed) { return Ok(); }
    trap_armed = false;
    if (fail_gates)
    {
      (void)FailPageTraps(trap_spans);
      return Ok();
    }
    auto restored = RestorePageProtections(memory, trap_spans);
    if (!restored)
    {
      (void)FailPageTraps(trap_spans);
      return std::unexpected(restored.error());
    }
    auto& manager = PageTrap();
    for (const auto& span : trap_spans)
    {
      (void)manager.SetGateState(span.page_address, kPageTrapResolved);
      (void)manager.RetirePage(span.page_address);
    }
    return Ok();
  };

  auto do_rollback = [&](Error cause,
                         TransactionPhase phase) -> Result<PatchResult>
  {
    if (!state.commit_window_open)
    {
      if (controls.on_phase) { controls.on_phase(TransactionPhase::Rollback); }
      // No byte was written, but a page-trap window may be armed
      // (revalidate failure after ArmPageTraps): close it so no page is
      // left PAGE_READWRITE and no record leaks. Threads parked in the
      // gate resume with the original bytes once protection is back.
      auto closed = close_trap_window(false);
      if (state.session.active())
      {
        // Best-effort release; the session destructor retries and records
        // any failure on the coordinator. The cause error is authoritative.
        auto released = state.session.Release();
        if (!released)
        {
          // Intentional best-effort: see comment above.
          (void)released.error();
        }
      }
      if (!closed)
      {
        // Protection could not be restored: the page state is
        // indeterminate even though no bytes were written (ADR-0013 §6).
        return PatchResult{.outcome = PatchOutcome::Indeterminate,
                           .last_phase = TransactionPhase::Rollback,
                           .error = closed.error()};
      }
      return failed(cause, phase, PatchOutcome::RolledBack);
    }

    if (controls.on_phase) { controls.on_phase(TransactionPhase::Rollback); }
    auto rolled_back =
        Rollback(memory, plan, std::span<const std::byte>(pre_state_block));
    if (!rolled_back)
    {
      // Byte rollback failed: the byte state is indeterminate. Parked
      // threads must never resume into unknown bytes, so fail the gates
      // (they hit the deterministic failure stub) before reporting.
      if (auto closed = close_trap_window(true); !closed) { /* best effort */ }
      if (state.session.active())
      {
        auto released = state.session.Release();
        if (!released) { (void)released.error(); }
      }
      return PatchResult{.outcome = PatchOutcome::Indeterminate,
                         .last_phase = TransactionPhase::Rollback,
                         .error = rolled_back.error()};
    }
    // Bytes are back. Close the trap window too: on restoration failure
    // the outcome is Indeterminate, never RolledBack success (§6).
    if (auto closed = close_trap_window(false); !closed)
    {
      if (state.session.active())
      {
        auto released = state.session.Release();
        if (!released) { (void)released.error(); }
      }
      return PatchResult{.outcome = PatchOutcome::Indeterminate,
                         .last_phase = TransactionPhase::Rollback,
                         .error = closed.error()};
    }
    if (state.session.active())
    {
      if (auto released = state.session.Release(); !released)
      {
        return PatchResult{.outcome = PatchOutcome::Indeterminate,
                           .last_phase = TransactionPhase::Resume,
                           .error = released.error()};
      }
    }
    return PatchResult{.outcome = PatchOutcome::RolledBack,
                       .last_phase = TransactionPhase::Rollback,
                       .error = cause};
  };

  // Snapshot: re-read the displaced block now, before coordination. The
  // pre-state was captured at BuildColdPatchPlan time; the snapshot step
  // proves the live bytes still match it (they are revalidated again under
  // coordination, step 4). For a disable this expects the patched bytes.
  auto snapshot =
      RunPhase(TransactionPhase::Snapshot, controls,
               [&]() -> Result<void>
               {
                 auto equal = ReadEquals(memory, block, pre_state_block);
                 if (!equal) { return std::unexpected(equal.error()); }
                 if (!*equal)
                 {
                   return Fail(ErrorCode::PatchTargetModified,
                               "target bytes differ from the plan snapshot");
                 }
                 return Ok();
               });
  if (!snapshot)
  {
    return do_rollback(snapshot.error(), TransactionPhase::Snapshot);
  }

  // Coordinate: Safe mode requires quiescence. Without a coordinator this is
  // a refusal, never a silent downgrade (PRD §11.2).
  auto coordinated = RunPhase(
      TransactionPhase::Coordinate, controls,
      [&]() -> Result<void>
      {
        if (!controls.use_coordinator || coordinator == nullptr)
        {
          return Fail(ErrorCode::ThreadCoordinationFailed,
                      "no thread coordinator is available in Safe mode");
        }
        const auto begin = BlockAddress(plan);
        const InstructionRange range{
            .begin = begin,
            .size = (plan.target_address - begin) + plan.displaced_size};
        const std::array<InstructionRange, 1> ranges{range};
        auto session = coordinator->BeginCoordination(ranges);
        if (!session) { return std::unexpected(session.error()); }
        state.session = std::move(*session);
        return Ok();
      });
  if (!coordinated)
  {
    return do_rollback(coordinated.error(), TransactionPhase::Coordinate);
  }

  // Page trap (Stage 7, ADR-0013 §5 steps 3-6): register the affected
  // pages, then -- under coordination, before any byte is written -- hold
  // every page at PAGE_READWRITE and arm the execution gate, so a thread
  // that slips past coordination faults into the gate instead of
  // executing torn bytes. The protection snapshot describes the pages as
  // they are at commit time. Every failure path below closes the window
  // via do_rollback/close_trap_window.
  if (plan.strategy == PatchStrategy::PageTrap)
  {
    const auto captured = CapturePageProtections(memory, plan.target_address,
                                                 plan.displaced_size);
    if (!captured)
    {
      return do_rollback(captured.error(), TransactionPhase::Revalidate);
    }
    trap_spans = *captured;
    auto armed = ArmPageTraps(memory, trap_spans);
    if (!armed)
    {
      return do_rollback(armed.error(), TransactionPhase::Revalidate);
    }
    trap_armed = true;
  }

  // Revalidate: separately from the snapshot -- mandatory, and done under
  // coordination so a concurrent external writer cannot interleave.
  // For a PageTrap plan the re-read must happen while the page is held
  // RW (reads still work); the arm above precedes this step's existing
  // comparison, which now runs under the trap window.
  auto revalidated = RunPhase(
      TransactionPhase::Revalidate, controls,
      [&]() -> Result<void>
      {
        auto equal = ReadEquals(memory, block, pre_state_block);
        if (!equal) { return std::unexpected(equal.error()); }
        if (!*equal)
        {
          return Fail(ErrorCode::PatchTargetModified,
                      "target bytes changed between snapshot and commit");
        }
        return Ok();
      });
  if (!revalidated)
  {
    return do_rollback(revalidated.error(), TransactionPhase::Revalidate);
  }

  // Commit: write the post-state block (activation: replacement head;
  // disable: full originals) through the ordered segment writer.
  const std::span<const std::byte> commit_bytes =
      std::span<const std::byte>(post_state_block);
  auto committed = RunPhase(TransactionPhase::Commit, controls,
                            [&]() -> Result<void>
                            {
                              state.commit_window_open = true;
                              auto written =
                                  WriteBlock(memory, block_address,
                                             commit_bytes, directional_plan);
                              if (!written)
                              {
                                return std::unexpected(written.error());
                              }
                              state.commit_completed = true;
                              return Ok();
                            });
  if (!committed)
  {
    // The window opened before the write: a torn or partial commit is
    // possible, so rollback runs and its outcome classifies the result.
    state.commit_window_open = true;
    return do_rollback(committed.error(), TransactionPhase::Commit);
  }

  // Flush: WriteBytes already flushed as part of the write strategy; this
  // phase is the explicit maintenance step of PRD §7.4 step 6. The second
  // flush is harmless and makes the step individually failure-injectable.
  auto flushed = RunPhase(TransactionPhase::Flush, controls,
                          [&]() -> Result<void>
                          {
                            auto result = memory.FlushInstructionCache(
                                block, commit_bytes.size());
                            if (!result)
                            {
                              return std::unexpected(result.error());
                            }
                            return Ok();
                          });
  if (!flushed)
  {
    return do_rollback(flushed.error(), TransactionPhase::Flush);
  }

  // Verify: re-read committed bytes from the target and byte-compare.
  const std::span<const std::byte> expected_verify =
      std::span<const std::byte>(post_state_block);
  auto verified = RunPhase(TransactionPhase::Verify, controls,
                           [&]() -> Result<void>
                           {
                             auto equal =
                                 ReadEquals(memory, block, expected_verify);
                             if (!equal)
                             {
                               return std::unexpected(equal.error());
                             }
                             if (!*equal)
                             {
                               return Fail(ErrorCode::PatchVerificationFailed,
                                           "committed bytes do not verify");
                             }
                             return Ok();
                           });
  if (!verified)
  {
    return do_rollback(verified.error(), TransactionPhase::Verify);
  }

  // Page trap resolve (Stage 7, ADR-0013 §5 steps 10-11): restore the
  // original executable protection of every page and verify it BEFORE
  // publishing, so a hook is never reported enabled while its page is
  // still PAGE_READWRITE (§6). On restoration failure the gates are set
  // Failed (parked threads hit the failure stub, never stale bytes) and
  // the outcome is Indeterminate via do_rollback.
  if (plan.strategy == PatchStrategy::PageTrap)
  {
    auto resolved = ResolvePageTraps(memory, trap_spans);
    if (!resolved)
    {
      return do_rollback(resolved.error(), TransactionPhase::Verify);
    }
    trap_armed = false;
  }

  // Publish: only now (after verification) does the sink run -- exactly once.
  auto published = RunPhase(TransactionPhase::Publish, controls,
                            [&]() -> Result<void>
                            {
                              if (publish) { return publish(); }
                              return Ok();
                            });
  if (!published)
  {
    // Published state could not be installed although bytes are committed:
    // roll back (bytes) and report the publication error. If the rollback
    // itself fails the outcome is indeterminate via do_rollback.
    return do_rollback(published.error(), TransactionPhase::Publish);
  }

  // Resume: release coordinated threads explicitly so a resume failure
  // surfaces as a step result instead of a destructor side effect.
  auto resumed =
      RunPhase(TransactionPhase::Resume, controls,
               [&]() -> Result<void> { return state.session.Release(); });
  if (!resumed)
  {
    // The commit succeeded and published: report indeterminate (threads may
    // still be suspended), never ordinary success. The retry is best-effort;
    // the original resume error stays authoritative.
    auto retried = state.session.Release();
    if (!retried) { (void)retried.error(); }
    return PatchResult{.outcome = PatchOutcome::Indeterminate,
                       .last_phase = TransactionPhase::Resume,
                       .error = resumed.error()};
  }

  // Success. A disable transaction ends in the RolledBack state (bytes
  // restored); activation ends Committed. last_phase is the terminal marker.
  return PatchResult{.outcome = PatchOutcome::Committed,
                     .last_phase = direction == Direction::Activate
                                       ? TransactionPhase::Committed
                                       : TransactionPhase::RolledBack,
                     .error = {}};
}

}  // namespace

namespace
{

// Derives the displaced block size from the live instruction boundaries:
// start at the caller minimum and extend only past truncation, mirroring
// the trampoline source walk so plan and trampoline agree. Shared by the
// coldpatch and page-trap plan builders (both are keyed to the entry).
auto DeriveDisplacedBlock(InstructionDecoder& decoder, MemoryOperations& memory,
                          std::uint64_t target_address,
                          std::size_t minimum_displaced)
    -> Result<std::vector<std::byte>>
{
  std::vector<std::byte> window(minimum_displaced);
  auto read = memory.Read(static_cast<std::uintptr_t>(target_address), window);
  if (!read) { return std::unexpected(read.error()); }

  std::size_t offset = 0;
  while (offset < minimum_displaced)
  {
    auto decoded =
        decoder.Decode(std::span<const std::byte>(window).subspan(offset),
                       target_address + offset);
    if (!decoded)
    {
      if (decoded.error().Code() != ErrorCode::DecodeTruncated)
      {
        return std::unexpected(decoded.error());
      }
      if (window.size() - offset >= kMaxInstructionLength)
      {
        return std::unexpected(decoded.error());
      }
      std::byte next{};
      auto extended = memory.Read(
          static_cast<std::uintptr_t>(target_address + window.size()),
          std::span<std::byte>(&next, 1));
      if (!extended) { return std::unexpected(extended.error()); }
      window.push_back(next);
      continue;
    }
    if (decoded->length == 0 || decoded->length > kMaxInstructionLength ||
        decoded->length > window.size() - offset)
    {
      return Fail(ErrorCode::InternalInvariantViolated,
                  "decoder returned an instruction outside the bounded source");
    }
    offset += decoded->length;
  }

  window.resize(offset);
  return window;
}

auto EncodeRel32Jump(std::uint64_t from_end, std::uint64_t destination)
    -> std::vector<std::byte>
{
  const auto delta = static_cast<std::int64_t>(destination - from_end);
  std::uint32_t displacement_bits = 0;
  std::memcpy(&displacement_bits,
              reinterpret_cast<const std::byte*>(&delta),  // NOLINT
              sizeof(displacement_bits));
  std::vector<std::byte> jump(kPatchJumpSize);
  jump[0] = std::byte{0xE9};
  std::memcpy(jump.data() + 1,
              reinterpret_cast<const std::byte*>(&displacement_bits),  // NOLINT
              sizeof(displacement_bits));
  return jump;
}

}  // namespace

VEILHOOK_API auto BuildColdPatchPlan(
    InstructionDecoder& decoder, MemoryOperations& memory,
    std::uint64_t target_address, std::size_t minimum_displaced,
    const Trampoline& trampoline, PatchStrategy strategy) -> Result<PatchPlan>
{
  if (strategy == PatchStrategy::PageTrap)
  {
    return Fail(ErrorCode::PatchLayoutNotHotpatchable,
                "use BuildPageTrapPlan for the page-trap strategy");
  }
  if (strategy != PatchStrategy::ColdPatch)
  {
    return Fail(ErrorCode::PatchStrategyUnavailable,
                "unsupported patch strategy");
  }
  if (!trampoline.valid())
  {
    return Fail(ErrorCode::RelocationFailed, "trampoline is invalid");
  }
  if (trampoline.target_address() != target_address ||
      trampoline.address() == 0)
  {
    return Fail(ErrorCode::RelocationFailed,
                "trampoline does not match the patch target");
  }
  if (minimum_displaced < kPatchJumpSize)
  {
    return Fail(ErrorCode::RelocationFailed,
                "coldpatch minimum displaced size is five bytes");
  }
  if (decoder.Mode() != InstructionSet::X64)
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "coldpatch planning requires an x64 instruction decoder");
  }
  if (target_address == 0 ||
      target_address >
          std::numeric_limits<std::uint64_t>::max() - kPatchJumpSize)
  {
    return Fail(ErrorCode::MemoryRangeInvalid, "patch target is invalid");
  }

  auto window =
      DeriveDisplacedBlock(decoder, memory, target_address, minimum_displaced);
  if (!window) { return std::unexpected(window.error()); }
  const auto displaced = window->size();

  if (displaced < kPatchJumpSize)
  {
    return Fail(ErrorCode::RelocationFailed,
                "displaced block is smaller than the patch jump");
  }
  if (trampoline.displaced_size() != displaced)
  {
    return Fail(ErrorCode::RelocationFailed,
                "trampoline displaced size does not match the plan");
  }

  // The five-byte E9 rel32 jump from target to the trampoline.
  const auto trampoline_address =
      static_cast<std::uint64_t>(trampoline.address());
  const auto from_end = target_address + kPatchJumpSize;
  if (!FitsRel32(from_end, trampoline_address))
  {
    return Fail(ErrorCode::RelocationOutOfRange,
                "trampoline is not reachable by a rel32 coldpatch jump");
  }
  auto replacement = EncodeRel32Jump(from_end, trampoline_address);

  return PatchPlan{.target_address = target_address,
                   .original_bytes = std::move(*window),
                   .replacement_bytes = std::move(replacement),
                   .displaced_size = displaced,
                   .strategy = PatchStrategy::ColdPatch,
                   .trampoline_address = trampoline_address,
                   .patch_above_address = target_address,
                   .write_segments = {}};
}

VEILHOOK_API auto BuildPageTrapPlan(InstructionDecoder& decoder,
                                    MemoryOperations& memory,
                                    std::uint64_t target_address,
                                    std::size_t minimum_displaced,
                                    const Trampoline& trampoline)
    -> Result<PatchPlan>
{
  // ADR-0013: the page-trap plan is the coldpatch encoding with the
  // PAGE_READWRITE+VEH window; no entry-padding layout is proven or
  // required. Page validation (committed, uncaptured/guarded pages) runs
  // at transaction time (CapturePageProtections inside RunTransaction).
  if (!trampoline.valid())
  {
    return Fail(ErrorCode::RelocationFailed, "trampoline is invalid");
  }
  if (trampoline.target_address() != target_address ||
      trampoline.address() == 0)
  {
    return Fail(ErrorCode::RelocationFailed,
                "trampoline does not match the patch target");
  }
  if (minimum_displaced < kPatchJumpSize)
  {
    return Fail(ErrorCode::RelocationFailed,
                "page-trap minimum displaced size is five bytes");
  }
  if (decoder.Mode() != InstructionSet::X64)
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "page-trap planning requires an x64 instruction decoder");
  }
  if (target_address == 0 ||
      target_address >
          std::numeric_limits<std::uint64_t>::max() - kPatchJumpSize)
  {
    return Fail(ErrorCode::MemoryRangeInvalid, "patch target is invalid");
  }

  auto displaced_window =
      DeriveDisplacedBlock(decoder, memory, target_address, minimum_displaced);
  if (!displaced_window) { return std::unexpected(displaced_window.error()); }
  const auto displaced = displaced_window->size();
  if (displaced < kPatchJumpSize || trampoline.displaced_size() != displaced)
  {
    return Fail(ErrorCode::RelocationFailed,
                "trampoline displaced size does not match the page-trap plan");
  }

  const auto trampoline_address =
      static_cast<std::uint64_t>(trampoline.address());
  const auto from_end = target_address + kPatchJumpSize;
  if (!FitsRel32(from_end, trampoline_address))
  {
    return Fail(ErrorCode::RelocationOutOfRange,
                "trampoline is not reachable by a rel32 page-trap jump");
  }
  auto replacement = EncodeRel32Jump(from_end, trampoline_address);

  return PatchPlan{.target_address = target_address,
                   .original_bytes = std::move(*displaced_window),
                   .replacement_bytes = std::move(replacement),
                   .displaced_size = displaced,
                   .strategy = PatchStrategy::PageTrap,
                   .trampoline_address = trampoline_address,
                   .patch_above_address = target_address,
                   .write_segments = {}};
}

VEILHOOK_API auto ExecutePatchTransaction(MemoryOperations& memory,
                                          ThreadCoordinator* coordinator,
                                          const TransactionRequest& request)
    -> Result<PatchResult>
{
  return RunTransaction(memory, coordinator, request.plan, request.publish,
                        request.controls, Direction::Activate);
}

VEILHOOK_API auto ExecuteDisableTransaction(MemoryOperations& memory,
                                            ThreadCoordinator* coordinator,
                                            const PatchPlan& plan,
                                            const PublicationSink& unpublish,
                                            const TransactionControls& controls)
    -> Result<PatchResult>
{
  return RunTransaction(memory, coordinator, plan, unpublish, controls,
                        Direction::Disable);
}

}  // namespace VeilHook
