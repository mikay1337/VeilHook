# VeilHook — Patch Transaction

Status: **Implemented (Stage 4 prototype)**
Owner approval: approved (2026-12-18); ADR-0005 / ADR-0006 are **Accepted**

This document records the safety assumptions of the Stage 4 patch transaction
and thread-coordination prototype, and the limitations that remain open for
Stage 5 and beyond (PRD §7.4, §7.5, §12 Stage 4; ADR-0005, ADR-0006). It is the
"written down and reviewed" assumptions deliverable of the Stage 4 acceptance
criteria. The safety model itself lives in `safety-model.md`; this document is
the mechanism.

## 1. The transaction

A patch is a **plan** — `PatchPlan` in `src/patch/PatchTransaction.hpp`: pure
data (target address, snapshot of the displaced block, replacement bytes,
strategy, trampoline address; the trampoline is referenced, not owned). The
**transaction** applies it through ten explicit, individually observable steps:

| # | Step | What must be true after it |
|---|---|---|
| 1 | Prepare | The plan validates (range, sizes, strategy, trampoline reachability). No memory traffic yet. |
| 2 | Snapshot | The live bytes still equal the pre-state captured at plan build. |
| 3 | Coordinate | The coordinator has quiesced other threads, or refused. |
| 4 | Revalidate | The live bytes still equal the pre-state, **under coordination**. |
| 5 | Commit | The post-state block is written (protection → RW, write, → RX, flush). The commit window opens here. |
| 6 | Flush | The instruction cache has been flushed for the committed range. |
| 7 | Verify | The committed bytes re-read from the target match the post-state. |
| 8 | Publish | The publication sink has run exactly once (Stage 5's registry hook point). |
| 9 | Resume | The coordinated threads are released. |
| 10 | Rollback | On failure after the commit window opened: the pre-state is restored and re-read verified, or the outcome is Indeterminate. |

Direction matters: activation moves `originals → replacement + tail`;
disable moves `replacement head + tail → originals`. Snapshot, revalidate
and rollback compare against the **pre-state** of the chosen direction;
verify compares against the **post-state**.

### Outcomes

`PatchResult::outcome` distinguishes the terminal state:

- **Committed** — bytes installed, verified, published, threads resumed.
  A disable transaction also reports `Committed` (the unpatch committed);
  its terminal `last_phase` is `RolledBack` to mark the restored state.
- **RolledBack** — failure before or during the commit window, with the
  pre-state provably restored. The original cause error is preserved.
- **Indeterminate** — the rollback itself failed, or a resume failed after
  commit+publish. The target's state is unknown; the caller must not proceed
  as if nothing happened. `IsIndeterminate()` is the fast check.

The commit window opens at the first byte write and closes at verify. A
failure with the window open always runs rollback; a rollback failure is
reported with the **rollback** error (`RollbackFailed` on read-back mismatch,
or the memory error), never dressed as the primary cause.

### Failure injection

`TransactionControls` is the Stage 4 acceptance seam: `inject_failure` makes
a phase fail exactly as if its work had failed, error code preserved;
`on_phase` observes phase order (including Rollback). The coordinator, memory
and sink fakes inject their own failures through their interfaces. Tests
cover every phase.

## 2. The coordinator (Windows x64)

`ThreadCoordinator` (`src/synchronization/ThreadCoordinator.hpp`) is the core
abstraction; `Win32ThreadCoordinator` (`src/platform/windows/`) is the only
Win32 implementation. Strategy:

1. Validate the protected ranges (non-empty, bounded, no overflow).
2. Refuse if the **caller's own** execution is inside a protected range
   (`_ReturnAddress` + dynamic `RtlWalkFrameChain`; no link dependency).
3. Snapshot the process's threads (ToolHelp), open and suspend every thread
   except the caller.
4. Read each suspended thread's `Rip` (`GetThreadContext`, `CONTEXT_CONTROL`)
   and **refuse** if any lies inside a protected range.
5. Any refusal or failure resumes every partially suspended thread before
   returning `ThreadCoordinationFailed`.

`CoordinationSession` owns the resume obligation (RAII): `Release()` resumes
explicitly (the transaction's Resume step); the destructor retries on every
exit path. A failed `Release` keeps the session active so the retry works.
Backend state is type-erased (`void*` + deleter) because two backends in one
binary define different state types.

Without a coordinator, or with one that refuses, the transaction returns
`ThreadCoordinationFailed`. Safe mode never proceeds silently (PRD §11.2).

## 3. Assumptions and limitations

These are deliberate, documented semantics — not oversights. Each is a
candidate Stage 5+ hardening item.

- **Thread creation races.** A thread created after the ToolHelp snapshot is
  invisible to the coordination window and may run during the commit. The
  window is a stop-the-window rendezvous, not a stop-the-world guarantee.
  Revalidation under coordination narrows (does not close) the race.
- **Loader activity / deadlock.** Suspending a thread that holds the loader
  lock (or any lock the caller needs) can deadlock the caller against it.
  The caller must not coordinate while such a thread may be in loader code;
  Safe mode's refusal path exists for conditions it *can* detect (in-range
  Rip, caller in range), not for lock analysis.
- **Caller-stack detection is heuristic.** `_ReturnAddress` covers the
  immediate caller; `RtlWalkFrameChain` (Flag 0, frame-pointer walk) covers
  the chain only when frame pointers are intact. Tail calls and optimized
  frames may miss an in-range caller. The check is defense-in-depth on top
  of the Rip check, not a proof.
- **Rip read is point-in-time per thread.** Threads are suspended one at a
  time; a thread suspended early cannot move, so its Rip stays valid.
- **Commit is not atomic.** The five-byte `E9 rel32` write is not guaranteed
  atomic against a concurrent reader that slips past coordination. Safe
  mode relies on quiescence; it does not claim atomicity. (ADR-0005 open
  question, still open.)
- **No time bound.** Threads are held for the duration of the transaction;
  there is no watchdog or timeout. A hung coordinator backend hangs the
  transaction. Bounded-wait enforcement is a Stage 5+ candidate.
- **Publication is a sink, not a registry.** Stage 4 has no hook registry or
  dispatcher; the sink is the seam. Publish-after-verify ordering is tested,
  but nothing consumes the published state yet.
- **Hotpatch is rejected, never downgraded.** `PatchStrategy::HotPatch`
  fails with `PatchLayoutNotHotpatchable` (501) until a later stage proves
  the MSVC `/hotpatch` layout (ADR-0005 item 5).

## 4. What Stage 5 must add

- The registry/dispatcher publication behind the sink, with in-flight
  dispatch protection during `disable()` (ADR-0006 item 5).
- A lifecycle decision for threads created during the window: second
  snapshot pass, or the documented acceptance above.
- Coordination time bounding / deadlock evidence against loader-held locks.
- Atomicity evidence (or a documented torn-read window) for the commit.
