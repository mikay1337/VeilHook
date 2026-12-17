# Stage 4 — Patch transaction and Windows x64 thread-coordination prototype

- Status: **complete and signed off by owner (2026-12-18)**
- Date: 2026-12-18
- Branch: `v2` (based on Stage 3 sign-off state `6ddad5e`). Implementation
  `8151d10`, plus the `clang-cl` CI fix `a8757a5` described in §5.
- Scope: PRD §12 Stage 4 only. ADR-0005 and ADR-0006 are **Accepted**
  (owner approval 2026-12-18). No hook registry, dispatcher, or public API
  work was started (Stage 5).

This report records what was built, the commands that were run with their real
exit statuses, and what is still unresolved.

---

## 1. What Stage 4 required

From PRD §12 Stage 4, §7.4, §7.5, and ADR-0005/0006 (contract in §C–§E):

- Patch plan representation (pure data: target, original bytes, replacement
  bytes, strategy, trampoline reference).
- Snapshot and mandatory revalidation as separate steps.
- A documented Windows x64 thread-coordination strategy with tests
  demonstrating quiescence (not assumptions).
- Safe commit and rollback; instruction-cache maintenance; target-bytes
  verification.
- Failure injection at every transaction phase.
- Tests: concurrent calls during enable/disable; threads with instruction
  pointers in/near patch/trampoline ranges; thread creation/exit races;
  caller executing within target during enable/disable; rollback after each
  injected failure; external byte modification between build and enable;
  deadlock/timeout tests.
- Acceptance: safety assumptions written down and reviewed; Safe mode
  rejects uncoordinatable conditions; rollback outcomes distinguishable,
  including indeterminate state.

Architecture boundaries preserved:

- Core never calls Win32 directly; the Win32 coordinator lives under
  `src/platform/windows/`; the transaction writes only through
  `MemoryOperations`, coordinates only through `ThreadCoordinator`, and
  publishes only through the caller's sink.
- No new public API and no new error codes; the existing 500-series codes
  are reused (`PatchStrategyUnavailable` 500,
  `PatchLayoutNotHotpatchable` 501, `PatchVerificationFailed` 502,
  `PatchTargetModified` 503, `ThreadCoordinationFailed` 504,
  `RollbackFailed` 505, `TargetStateIndeterminate` 506 — 506 is carried by
  the `Indeterminate` outcome rather than a raised error).
- `Capability::InlineColdPatch` (bit 16) and `Capability::ThreadCoordination`
  (bit 18) are advertised only now that the transaction and coordinator are
  implemented and tested; `InlineHotPatch` stays rejected until a later
  stage proves the MSVC `/hotpatch` layout (ADR-0005 item 5).

---

## 2. Verification environment

- Windows x64, MSVC (VS 18 Insiders) and clang-cl, via `vcvars64.bat`.
- Five CMake presets: `msvc-x64-debug`, `msvc-x64-release`,
  `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`.
- `clang-format 22.1.3` and `clang-tidy 22.1.3` locally (CI pins 22.1.8).

---

## 3. What was built

| Area | Files |
| --- | --- |
| Patch plan + transaction | `src/patch/PatchTransaction.hpp`, `src/patch/PatchTransaction.cpp` |
| Coordination abstraction | `src/synchronization/ThreadCoordinator.hpp`, `ThreadCoordinator.cpp`, `PlatformThreadCoordinator.cpp`, `UnsupportedThreadCoordinator.hpp` |
| Win32 coordinator backend | `src/platform/windows/Win32ThreadCoordinator.hpp`, `Win32ThreadCoordinator.cpp` (ToolHelp snapshot; suspend/Rip check; caller-stack check) |
| Capability | `src/platform.cpp` (advertises `InlineColdPatch` + `ThreadCoordination` on supported builds) |
| Build wiring | `CMakeLists.txt` (patch/synchronization sources always; `Win32ThreadCoordinator.cpp` only on supported configuration) |
| Documentation | `docs/architecture/patch-transaction.md` (assumptions + limitations), this report, roadmap/ADR updates |

### Transaction semantics

Ten explicit, individually observable steps (ADR-0005 items 1-2, 6):
prepare, snapshot, coordinate, revalidate, commit, flush, verify, publish,
resume, rollback-on-failure. Revalidation is mandatory and separate from the
snapshot (item 3) and runs **under coordination**. Publication runs exactly
once, only after verification (item 6). A disable transaction is the mirror
(same steps, pre-state = patched bytes, post-state = originals) with honest
rollback to the patched state on failure.

The commit window opens at the first replacement-byte write and closes at
verify. Rollback failure is a distinct outcome (item 4):
`PatchOutcome::Indeterminate` with the rollback error preserved as
diagnostic, never reported as ordinary failure. A resume failure after
commit+publish is likewise Indeterminate. `BuildColdPatchPlan` derives the
instruction-boundary displaced size, encodes the five-byte `E9 rel32` jump,
and rejects unreachable trampolines; `HotPatch` is rejected with
`PatchLayoutNotHotpatchable`, never silently downgraded (item 5).

### Coordination semantics

ToolHelp snapshot enumeration, suspend every thread except the caller,
refuse with `ThreadCoordinationFailed` if any suspended thread's `Rip`
(`CONTEXT_CONTROL`) is inside a protected range, or if the caller's own
return-address chain touches one (`_ReturnAddress` + dynamic
`RtlWalkFrameChain`, no link dependency). Partial suspensions always roll
back. `CoordinationSession` is RAII: `Release()` resumes explicitly and
reports failure; the destructor retries on every exit path (ADR-0006 item
4). Backend state is type-erased (`void*` + deleter) because two backends in
one binary define different state types. Without a coordinator the
transaction refuses — never a silent downgrade (PRD §11.2).

---

## 4. Tests and evidence

| Test executable | Coverage |
| --- | --- |
| `test_patch_transaction` | Real backend: full activation through the transaction (execute through the patch, phase-order assert publish-after-verify, disable restores bytes); hotpatch rejection; null-coordinator refusal. Fake backend: injected failure at **every** phase with byte-exact rollback verification and outcome classification; rollback-write failure → Indeterminate with the replacement still resident; external modification between build and enable → `PatchTargetModified` (503); tamper between snapshot and revalidate; coordinator refusal and resume-failure classification; memory-step failures; disable failure rolls back to the patched state. |
| `test_thread_coordination` | Real backend: spinner-thread quiescence (counter freezes while coordinated, advances after release); RAII resume on scope exit; refusal when a thread's Rip is inside the range (partially suspended spinner proven resumed); refusal when the caller is inside the range; invalid-range refusal (empty, zero-size, overflowing); concurrent observer threads during coordination. |
| `test_platform` | Capability expectations updated: `InlineColdPatch` + `ThreadCoordination` advertised on the supported configuration; hotpatch/hook bits still absent. |
| Existing 13 suites | Unchanged, still passing. |

Thread creation/exit races during the window are **documented limitations**
(`docs/architecture/patch-transaction.md` §3), not attempted guarantees —
the snapshot window is a stop-the-window rendezvous. Deadlock/timeout
coverage is the bounded-wait test discipline (every wait is deadline-bounded;
a failed resume cannot hang the test process), not a coordinator watchdog.

---

## 5. Commands run and results

All commands were run locally under `vcvars64.bat`:

- `cmake --preset <preset> && cmake --build --preset <preset> && ctest --preset <preset>`
  - `msvc-x64-debug`: 15/15 passed
  - `msvc-x64-release`: 15/15 passed
  - `msvc-x64-shared`: 16/16 passed (includes `test_export`)
  - `clang-cl-x64-debug`: 15/15 passed
  - `msvc-x64-asan`: 15/15 passed
- `clang-format --dry-run --Werror` over the Stage 4 file set: clean (exit 0).
- `clang-tidy -p out/build/msvc-x64-debug` (CI arguments) over `src,tests`
  except `test_export.cpp`: clean (exit 0).
- `clang-tidy -p out/build/msvc-x64-shared` on `tests/test_export.cpp`:
  clean (exit 0).

Hosted CI run `50137267390` on `8151d10` failed only its
`clang-cl-x64-debug` job at build time: the VS-bundled older `clang-cl` on
the runner flagged the direct `FARPROC` cast in
`Win32ThreadCoordinator.cpp` as `-Wcast-function-type-mismatch`, an error
under `/WX` (local LLVM 22.1.3 did not). Fixed in `a8757a5` by routing the
cast through `void*` (with the tidy suppression extended to
`bugprone-casting-through-void`), re-verified locally in the
`clang-cl-x64-debug` and `msvc-x64-debug` presets plus format and tidy.

Hosted CI run `50142298572` on `a8757a5` was still in progress at the time
of owner approval: eight of nine jobs had passed (all five build presets,
`clang-format`, `gate`, `gate-x86`) while the `clang-tidy` job's
"Run clang-tidy" step was still running. The owner approved ADR-0005/0006
and signed off Stage 4 on 2026-12-18 with that pending noted here; the
run's final conclusion is recorded in §7 below and must not be read
backwards into the approval time.

---

## 6. Unresolved items

- None blocking sign-off. Owner review is complete (2026-12-18);
  ADR-0005/0006 are **Accepted** with `Owner approval: approved
  (2026-12-18)`.
- Documented limitations carried forward (see `patch-transaction.md` §3-4):
  thread creation during the window, loader-lock deadlock hazards, caller-
  stack heuristic limits, non-atomic commit, no coordination time bound,
  publication as a test seam rather than a registry.
- Stage 5 (hook registry/dispatcher, lifecycle) has not been started; the
  publication sink is where it plugs in.
- True atomicity of the five-byte commit (ADR-0005 open question) and
  bounded coordination time (ADR-0006 open questions) remain open.

---

## 7. Hosted CI final conclusion (to be filled in after run completion)

Pending — run `50142298572` (`a8757a5`) had not completed when Stage 4 was
signed off (see §5). Fill in its final conclusion here once it finishes; do
not amend the approval date or wording above.
