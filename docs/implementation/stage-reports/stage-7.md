# Stage 7 — ADR-0013 PAGE_READWRITE + VEH page-trap patching (gated)

- Status: **complete and signed off by owner (2026-12-18)** — ADR-0013 is
  **Accepted**; the strategy remains deliberately gated at the public
  surface (see §6)
- Date: 2026-12-18
- Branch: `v2` @ `463321f` (implementation), `a044fbb` (this report),
  `d934077` (audit fixes + examples), `1b47179` (tidy fix, local only).
  Hosted CI run `50289579817` on `d934077` passed all five build
  presets, clang-format, and both negative-gate jobs; its clang-tidy
  job failed on one readability finding fixed in `1b47179` (local tidy
  exit 0; hosted rerun pending — see §7). The earlier patch-above
  implementation was superseded and is not in this history as the
  Stage 7 strategy.
- Scope: ADR-0013 only. No Unsafe mode, no code/register/breakpoint
  targets, no chains/`call_next()`, no automatic fallback to
  patch-above or coldpatch, no post-snapshot thread guarantees beyond
  what the gate itself proves.

This report records what was built, the commands run with their real
exit statuses, the defects found while proving the gate live, and what
is still unresolved. It mirrors the Stage 6 report structure.

---

## 1. What Stage 7 required

ADR-0013 replaces the prior patch-above hotpatch with page-granularity
trap patching:

- `PAGE_EXECUTE_READ` is the normal state; `PAGE_READWRITE` only for the
  duration of a patch transaction.
- Patch transactions and VEH execution-fault recovery are separate
  responsibilities. The VEH handler performs no allocation, no blocking
  lock, no arbitrary patching, no callbacks, and no complex logging.
- Page protection is captured, validated, and restored per page,
  including page-boundary and shared-page cases. A page left
  `PAGE_READWRITE` must never be reported as a successful enable.
- Transparent recovery must preserve GP registers, RFLAGS, the faulting
  stack pointer and contents, SIMD/FPU state, RIP, and control-flow
  semantics.
- `Succeeded`/`Committed`, `RolledBack`, `Failed`, and `Indeterminate`
  remain distinct; failed protection restoration is never success.
- Safe mode rejects any configuration whose page state, registry
  lifetime, rollback, or execution recovery cannot be proven. No
  silent downgrade.

Owner decision recorded before implementation: build the full page-trap
machinery and tests, but keep the public capability absent and make the
public builders fail explicitly until the ExecutionGate proof is
accepted. ADR-0013 §2 authorizes investigation; it does not prove
transparent recovery — that proof is what this stage produced, and
owner approval of the ADR is still the gate for exposure.

---

## 2. Verification environment

- Windows x64, MSVC (VS 18 Insiders) and clang-cl, via
  `vcvarsall.bat x64`.
- Five CMake presets: `msvc-x64-debug`, `msvc-x64-release`,
  `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`.
- `clang-format` and `clang-tidy` locally.

---

## 3. What was built

| Area | Files |
| --- | --- |
| Gate + VEH backend | `src/platform/windows/Win32PageTrap.cpp` — poll stub, context-restore tail, failure stub in one manager-owned executable arena; VEH handler |
| Page protection / registry | `src/patch/PageTrap.hpp`, `src/patch/PageTrap.cpp` — `PageProtectionManager` helpers, `PageRegistry`/`PageTrapManager`, arm/resolve/fail/disarm |
| Transaction integration | `src/patch/PatchTransaction.cpp/.hpp` — `PatchStrategy::PageTrap`, `BuildPageTrapPlan` (entry 5-byte `E9` jump, no padding layout), arm-before-revalidate, resolve-before-publish, both rollback branches close the trap window |
| Registry routing | `src/hook/HookRegistry.cpp` — entry-jump retarget for both strategies, capability gate for `PatchKind::PageTrap` |
| Public surface | `include/VeilHook/Hook.hpp` — `PatchKind::PageTrap` canonical, `PatchKind::Hotpatch` deprecated alias, `patch_with_page_trap()` canonical, `patch_with_hotpatch()` deprecated alias; `include/VeilHook/Platform.hpp` — `Capability::PageTrapPatching` (bit 19, never advertised while gated), `InlineHotPatch = 0` deprecated |
| Platform | `src/platform.cpp` — `PageTrapPatching` deliberately absent |
| Build wiring | `CMakeLists.txt` — `PageTrap.cpp`, `Win32PageTrap.cpp` |
| Tests | `tests/test_hook_stage7.cpp` (new, 14 cases) |
| Documentation | ADR-0013, this report |

Preserved from the superseded patch-above work: the nonvolatile-RDI
regression (now against the page-trap trampoline), OriginalView
lifetime coverage, patch-transaction tests, `WriteBlock`
bounds/overlap/coverage validation, thread-coordination tests, and the
rollback/failure-injection infrastructure (single-shot protect
injection in the Stage 7 tests).

### ExecutionGate design (as implemented)

- **Arena layout.** One contiguous manager-owned executable page holds
  the poll stub, the restore tail, and the failure stub, so every
  inter-stub displacement is known before any address exists.
- **Poll stub.** `R10 = GateData*`. Spins while the state word is
  `Armed` (or disarmed); `Resolved` jumps to the restore tail; `Failed`
  jumps through `[r10+16]` to the failure stub (`ud2` — deterministic
  death, never stale bytes).
- **Parked frame.** The faulting context is parked in a per-thread TLS
  buffer (`GateFrameStorage::words[48]`, 368 bytes + slack), *never* on
  the faulting stack. Slots: RAX..R11 at +0..+88, RFLAGS +96, XMM0–15
  at +104..+360, fault RIP +360. The faulting stack is bit-identical
  after recovery (ADR-0013 §3.5).
- **Waiter authority.** `GateData::parked_waiters` (incremented by the
  handler before redirect, decremented by the restore tail's first
  step) is the reclamation authority: a record is reclaimed only when
  handler invocations have drained to the retirement epoch **and**
  `parked_waiters == 0`. The handler-epoch counter alone cannot see
  threads already polling in the gate.
- **Arm ordering.** `ArmPageTraps` registers all pages, arms all gates,
  then holds all pages — closing the multi-page window where a held
  page with a disarmed gate would spin forever.
- **Failure semantics.** Restoration failure publishes `Failed` and
  returns `MemoryProtectionRestoreFailed`; the transaction reports
  `Indeterminate`. `FailPageTraps` retires the record (slot reuse is
  gated on quiescence); the page VA stays quarantined by the caller for
  the process lifetime.

### Handler constraints

The VEH handler filters on `STATUS_ACCESS_VIOLATION` with access kind 8
(DEP execute), looks the page up lock-free, parks the context, and
returns `EXCEPTION_CONTINUE_EXECUTION` only for an armed managed page.
Everything else — non-DEP violations, unmanaged pages, disarmed
records — is forwarded untouched via `EXCEPTION_CONTINUE_SEARCH`. No
allocation, no blocking lock, no Win32 call in the handler path; the
registry is read lock-free under the epoch protocol.

### Bugs found and fixed during bring-up

Each was localized with live fault-context probes and byte dumps, then
the probes were removed:

- **ModRM `0xBC` ≠ R11.** The restore tail's first load used ModRM
  `0xBC` (mod=disp32, reg=111) which decodes as `mov r15, [rsp+360]`,
  not `mov r11, ...`; `push r11` then pushed the parked R11 value and
  the victim resumed into garbage. Correct reg field for R11 via
  REX.R is `0x9C` (10 011 100). A comment at the emission site records
  the arithmetic so it is not re-chased.
- **Parked frame on the faulting stack corrupts the dispatcher.** The
  original `F = faulting_rsp - 496` placement overwrote live
  exception-dispatch and handler frames (proven: invalid instruction in
  a system DLL at deep rsp with the context still holding `0xCC` fill).
  Fixed by moving the frame into per-thread TLS storage, which removed
  the stack-limit check entirely. The pre-switch parked-R11 load now
  stages through R10 (`mov r10, [rsp+8+88]`) instead of any fixed
  `[rsp-400]` distance load, since TLS-to-faulting-stack distance is
  arbitrary.
- **REX encoding family.** Loads to r8–r11 need `4C` (W+R, B=0 or the
  SIB base `rsp` becomes `r12`); `mov r11, r10` needs `4D` (B extends
  the r/m field); the step-1 load needs W or the RIP truncates to 32
  bits; `mov rsp, [rsp]` is `48 8B 24 24` (reg=rsp), not `48 8B 04 24`
  (`mov rax, [rsp]` — proven by the fault context showing
  `rax = saved_rsp`); XMM8–15 restores need REX.R with reg = N&7.
- **VEH test-design defects (test-side, not library).** clang-cl's
  SEH `__except` under `/EHsc` never lands (proven by a standalone
  repro: MSVC catches, clang-cl dies with `0xC0000005`). The forwarding
  test therefore uses a last-in-chain observer VEH (§4). Two further
  traps were found live and fixed: fault sites must not themselves
  execute on non-executable or armed pages, and a DEP fault's
  `CONTEXT.Rip` is the call *target*, not the call site — the observer
  resumes at an explicit address for the DEP part. A hard fault-count
  guard (`TerminateProcess(0xE001)` past 100) turns any future skip
  regression into a fast crash instead of a hang.

---

## 4. Tests and evidence

`tests/test_hook_stage7.cpp` — 14 cases / 284 assertions (Debug):

| Case | Coverage |
| --- | --- |
| capture/hold/restore preserves original protection | capture → hold (`PAGE_READWRITE`, non-executable) → restore (executable, non-writable); code still callable |
| capture spans page boundaries and multiple pages | range straddling a boundary spans exactly two pages; overflow rejected; two-page allocation required for committed page 2 |
| restore failure is distinct, never success | injected restore failure classifies distinctly, never reports success |
| partial hold failure rolls back held pages | second page's hold fails; first page returns to original — the rollback set includes the just-changed current span |
| registry registration, duplicates, retire and reclaim | duplicate refusal; retired record with parked waiters is **not** reclaimed until drained (`active == 0 && parked == 0`) |
| page-trap capability is gated off at the public surface | `PageTrapPatching` absent; `patch_with_page_trap()`/`patch_with_hotpatch()` refused with `PatchLayoutNotHotpatchable` |
| gate parks a trapped thread and resumes it resolved | live victim parks in the gate (`parked_waiters >= 1`), resolve restores protection and resumes with registers/RFLAGS/RIP intact; waiter count returns to 0 |
| gate fails a trapped thread deterministically on failure | `FailPageTraps` publishes `Failed` and retires the record; the `ud2` death is covered by construction (§6 note) |
| handler forwards non-DEP and unmanaged faults | observer VEH (registered first ⇒ runs last in the LIFO chain) sees kind-1 write AV on an unmanaged read-only page and kind-8 DEP on an unmanaged RW page — a claimed fault would redirect into the gate and never reach the observer |
| gate parks two threads concurrently and resumes both | two victims park in the same gate (per-thread TLS frames do not collide); both resume with result 42 |
| restoration failure while parked fails the gate | simulated parked waiter + injected restore failure ⇒ `MemoryProtectionRestoreFailed`, gate publishes `Failed` (never `Resolved`), record retained until the waiter drains |
| page-trap transaction activates, disables, restores | full ten-step transaction through the public registry path |
| publish failure rolls back bytes and protection | transaction-level rollback on publish failure |
| page-trap trampoline preserves nonvolatile RDI | carried-over ABI regression: `8B FF` destroys RDI, the entry jump preserves the sentinel through the trampoline and the retained `OriginalView` after disable |

Existing suites (`test_hook`, `test_patch_transaction`,
`test_platform`, Stage 5/6, trampoline, thread coordination, decoder,
etc.) updated where the rename required it (`PatchStrategy::HotPatch`
→ `PageTrap`; the vacuous `Capability::InlineHotPatch == 0` asserted by
value, since `HasCapability` on a zero bit is trivially true) and still
passing.

---

## 5. Commands run and results

All commands run locally (under `vcvarsall.bat x64` where needed):

- `cmake --build --preset <preset> && ctest --preset <preset>`
  - `msvc-x64-debug`: 18/18 passed
  - `msvc-x64-release`: 18/18 passed
  - `msvc-x64-shared`: 19/19 passed (includes `test_export`)
  - `clang-cl-x64-debug`: 18/18 passed
  - `msvc-x64-asan`: 18/18 passed
- Direct Stage 7 binary (Debug): 14 cases / 284 assertions passed.
- `clang-format --dry-run --Werror` over the touched C++ file set:
  clean (0 violations). (`CMakeLists.txt` is not a C++ file and is
  excluded, as in CI — formatting it as C++ would corrupt it.)
- `clang-tidy -p out/build/msvc-x64-debug` on `Win32PageTrap.cpp`,
  `PageTrap.cpp`, `PatchTransaction.cpp`, `tests/test_hook_stage7.cpp`:
  0 diagnostics on the touched files. (The `/Zc:preprocessor`
  unused-argument note is a clang-driver/MSVC-flag mismatch in the
  local harness, not a finding on project code.)
- `git diff --check`: clean (exit 0; line-ending warnings only).

---

## 6. Unresolved items

- **ADR-0013 is Accepted (owner approval 2026-12-18); the strategy stays
  gated.** `Capability::PageTrapPatching` is not advertised and
  `PatchKind::PageTrap` builds fail explicitly. Exposure is a one-line
  capability flip once the residual §8 gaps below are closed — not done
  here, and acceptance does not claim those gaps are closed.
- **Hosted CI is verified for `d934077` except clang-tidy.** Run
  `50289579817` passed all five build presets, clang-format, and both
  negative-gate jobs; the clang-tidy job failed on one
  `readability-enum-initial-value` finding in `Hook.hpp`, fixed locally
  in `1b47179` (local tidy exit 0 on both database invocations). The
  hosted rerun on `1b47179` is pending (not pushed).
- **Live failure-stub death is covered by construction, not by a crash
  test.** A thread released through `Failed` hits the `ud2` stub and
  kills the test process by design; the suite proves the state
  publication, classification, and waiter-drain halves live (fail-gate
  and restoration-failure cases) rather than executing the death.
- **ADR §8 gaps carried forward:** handler registration/deregistration
  lifecycle on unload (manager is leak-by-design; module-unload refusal
  is contractual, ADR §10.8); concurrent VEH invocations beyond the
  two-thread gate proof; thread churn during the trap window;
  transaction failure at *every* stage (covered at protection,
  publish, and rollback points, not exhaustively); multi-runtime VEH
  ownership in one process (records are per-runtime-instance by
  design, ADR §4.2).
- **`LeaveGate` on retired records:** manager `LeaveGate` uses the
  live-only lookup, so a retired record's waiters are drained by the
  restore tail decrementing its own `GateData*` (the gate does this by
  offset, not via the manager). Tests drain `GateData` directly to
  mirror that; the contract is documented in `PageTrap.hpp`.
- Deferred by design: Unsafe mode, code/register/breakpoint targets,
  chains/`call_next()`, automatic patch-strategy selection, batch
  failing-`HookId` reporting, quarantine-resolution API. The
  thread-coordinator limitations (post-snapshot thread creation,
  loader-lock hazards) are unchanged; the gate does not claim to fix
  them (ADR §7.2).

---

## 7. Hosted CI final conclusion

Run `50289579817` on `d934077` (https://github.com/mikay1337/VeilHook/actions/runs/50289579817):
all five build presets (msvc-x64-debug, msvc-x64-release,
msvc-x64-shared incl. export, clang-cl-x64-debug, msvc-x64-asan),
clang-format, and both negative-gate jobs **passed**; the clang-tidy
job **failed** (exit code 1) on a single finding —
`readability-enum-initial-value` on `PatchKind` in
`include/VeilHook/Hook.hpp` — reproduced locally with the exact CI
invocation and fixed in `1b47179` by giving `Cold`/`PageTrap` explicit
values (local clang-tidy exit 0 on both the debug- and
shared-database invocations). The hosted rerun on `1b47179` is pending
push; no green hosted tidy is claimed until it runs.
