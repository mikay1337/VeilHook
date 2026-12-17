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

namespace VeilHook
{

VEILHOOK_API auto Name(PatchStrategy strategy) noexcept -> std::string_view
{
  switch (strategy)
  {
    case PatchStrategy::ColdPatch: return "ColdPatch";
    case PatchStrategy::HotPatch: return "HotPatch";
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
auto Rollback(MemoryOperations& memory, const PatchPlan& plan,
              std::span<const std::byte> pre_state_bytes) -> Result<void>
{
  auto restored =
      WriteBytes(memory, static_cast<std::uintptr_t>(plan.target_address),
                 pre_state_bytes);
  if (!restored) { return restored; }
  auto verified =
      ReadEquals(memory, static_cast<std::uintptr_t>(plan.target_address),
                 pre_state_bytes);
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
  if (plan.target_address >
      std::numeric_limits<std::uint64_t>::max() - plan.displaced_size)
  {
    return Fail(ErrorCode::MemoryRangeInvalid,
                "patch target range overflows the address space");
  }
  if (plan.strategy == PatchStrategy::HotPatch)
  {
    return Fail(ErrorCode::PatchLayoutNotHotpatchable,
                "hotpatch layout is not proven in this stage");
  }
  if (plan.trampoline_address == 0)
  {
    return Fail(ErrorCode::RelocationFailed, "patch plan has no trampoline");
  }
  if (!FitsRel32(plan.target_address + kPatchJumpSize, plan.trampoline_address))
  {
    return Fail(ErrorCode::RelocationOutOfRange,
                "trampoline is not reachable by a rel32 coldpatch jump");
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

  const auto target = static_cast<std::uintptr_t>(plan.target_address);
  TransactionState state;

  // Direction state: activation moves originals -> replacement, disable
  // moves replacement -> originals. Snapshot, revalidate and rollback all
  // compare/commit against the pre-state, verify against the post-state.
  // The pre-state is the full displaced block: originals for activation;
  // for disable, the replacement head with the displaced tail untouched
  // (those bytes never change in either direction).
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

  // One rollback path for every failure after Prepare (PRD §7.4 step 10).
  // state.commit_window_open decides whether target bytes must be restored
  // (re-read verified) or whether the failure happened entirely before any
  // write. A rollback failure is reported distinctly -- Indeterminate with
  // the rollback error preserved as diagnostic -- never as ordinary failure.
  auto do_rollback = [&](Error cause,
                         TransactionPhase phase) -> Result<PatchResult>
  {
    if (!state.commit_window_open)
    {
      if (controls.on_phase) { controls.on_phase(TransactionPhase::Rollback); }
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
      return failed(cause, phase, PatchOutcome::RolledBack);
    }

    if (controls.on_phase) { controls.on_phase(TransactionPhase::Rollback); }
    auto rolled_back = Rollback(memory, plan, pre_state_block);
    if (!rolled_back)
    {
      if (state.session.active())
      {
        auto released = state.session.Release();
        if (!released) { (void)released.error(); }
      }
      return PatchResult{.outcome = PatchOutcome::Indeterminate,
                         .last_phase = TransactionPhase::Rollback,
                         .error = rolled_back.error()};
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
                 auto equal = ReadEquals(memory, target, pre_state_block);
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
        const InstructionRange range{.begin = plan.target_address,
                                     .size = plan.displaced_size};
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

  // Revalidate: separately from the snapshot -- mandatory, and done under
  // coordination so a concurrent external writer cannot interleave.
  auto revalidated = RunPhase(
      TransactionPhase::Revalidate, controls,
      [&]() -> Result<void>
      {
        auto equal = ReadEquals(memory, target, pre_state_block);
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
  // disable: full originals). The whole displaced block is written so the
  // head and tail are consistent with the verified pre-state.
  const std::span<const std::byte> commit_bytes =
      std::span<const std::byte>(post_state_block);
  auto committed = RunPhase(TransactionPhase::Commit, controls,
                            [&]() -> Result<void>
                            {
                              state.commit_window_open = true;
                              auto written =
                                  WriteBytes(memory, target, commit_bytes);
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
                                target, commit_bytes.size());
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
                                 ReadEquals(memory, target, expected_verify);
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

VEILHOOK_API auto BuildColdPatchPlan(
    InstructionDecoder& decoder, MemoryOperations& memory,
    std::uint64_t target_address, std::size_t minimum_displaced,
    const Trampoline& trampoline, PatchStrategy strategy) -> Result<PatchPlan>
{
  if (strategy == PatchStrategy::HotPatch)
  {
    return Fail(ErrorCode::PatchLayoutNotHotpatchable,
                "hotpatch layout is not proven in this stage");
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

  // Derive the displaced block size from the live instruction boundaries:
  // start at the caller minimum and extend only past truncation, mirroring
  // the trampoline source walk so plan and trampoline agree.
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

  const auto displaced = offset;
  window.resize(displaced);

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
  const auto delta = static_cast<std::int64_t>(
      static_cast<std::uint64_t>(trampoline_address - from_end));
  std::uint32_t displacement_bits = 0;
  std::memcpy(&displacement_bits,
              reinterpret_cast<const std::byte*>(&delta),  // NOLINT
              sizeof(displacement_bits));
  std::vector<std::byte> replacement(kPatchJumpSize);
  replacement[0] = std::byte{0xE9};
  std::memcpy(replacement.data() + 1,
              reinterpret_cast<const std::byte*>(&displacement_bits),  // NOLINT
              sizeof(displacement_bits));

  return PatchPlan{.target_address = target_address,
                   .original_bytes = std::move(window),
                   .replacement_bytes = std::move(replacement),
                   .displaced_size = displaced,
                   .strategy = PatchStrategy::ColdPatch,
                   .trampoline_address = trampoline_address};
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
