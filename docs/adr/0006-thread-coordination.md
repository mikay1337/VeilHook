# ADR 0006 — Thread coordination

- Status: **Accepted**
- Date: 2026-12-15
- Last revised: 2026-12-18
- Stage: 4
- Owner approval: approved (2026-12-18)

## Context

Patching executable code while other threads may execute it is the core
correctness problem of an inline hooking library (PRD §7.5). PRD §12 Stage 4
requires a Windows x64 thread coordination prototype and requires Safe mode to
reject conditions it cannot establish. PRD §11.2 forbids claiming safety that was
not tested.

## Proposed decision

1. **Coordination is a backend responsibility**, expressed through
   `ThreadCoordinator`, not scattered through the patch engine.
2. **The strategy is documented and tested, not assumed.** Candidate techniques
   for Windows x64 (thread suspension, a guard-page/trap-based rendezvous, or
   requiring a single-threaded activation window) each have different failure
   modes; the chosen one must come with tests that demonstrate quiescence.
3. **Refusal is a first-class outcome.** If quiescence cannot be established,
   activation fails with `ThreadCoordinationFailed`. It does not proceed "best
   effort".
4. **Resume is guaranteed by scope.** Coordinated threads are released by RAII on
   every exit path, including failure paths.
5. **In-flight dispatch is not interrupted by removal.** `disable()` stops new
   dispatches; it does not free memory that a suspended or running thread may
   return into.

## Open questions requiring prototype evidence

- Whether suspension alone is sufficient on Windows x64, or whether instruction
  pointer inspection is required.
- How to avoid deadlock when a suspended thread holds a lock the coordinator
  needs.
- What the observable contract is for threads created after coordination begins.

## Consequences if accepted

This is the highest-risk decision in the project. Getting it wrong produces
intermittent corruption that no amount of unit testing finds, which is why it is
a prototype stage with explicit acceptance criteria rather than a step inside
Stage 5.

## Implementation note (Stage 4, 2026-12-18)

Implemented as proposed (`ThreadCoordinator` in
`src/synchronization/`, `Win32ThreadCoordinator` in
`src/platform/windows/`); see `docs/architecture/patch-transaction.md` §2-3
and `docs/implementation/stage-reports/stage-4.md`. Status: **Accepted** by
the owner on 2026-12-18, with Stage 4 signed off the same day; hosted CI
run `50142298572` (`a8757a5`) was still running its `clang-tidy` job at
the time of approval — the other eight jobs had passed — and its final
conclusion is recorded in the stage report. Evidence gathered:

- Suspension **plus** instruction-pointer inspection is required and
  implemented: ToolHelp snapshot, suspend all but the caller, `Rip` checked
  against protected ranges, caller-stack check via `_ReturnAddress` /
  `RtlWalkFrameChain`. Refusal (`ThreadCoordinationFailed`) is first-class;
  partial suspensions always roll back; resume is scope-guarded (item 4).
- Quiescence is demonstrated by test (frozen counter while coordinated,
  resume on release and on scope exit; `./tests/test_thread_coordination`).
- Still open: threads created after the snapshot are invisible to the
  window (documented limitation, not fixed); no defense against a suspended
  thread holding the loader lock (deadlock hazard documented); no in-flight
  dispatch guarantee yet (item 5 awaits Stage 5's registry/dispatcher).
