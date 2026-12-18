# Stage 5 — First Safe inline function hook

- Status: **complete and signed off by owner (2026-12-18)**
- Date: 2026-12-18
- Branch: `v2` (based on Stage 4 sign-off state `2d8ccde`). Documentation
  scope-removal `cc51268`, then implementation `acd9cae`. Hosted CI run
  `50178168099` on `acd9cae` passed all nine jobs (see §7).
- Scope: PRD §12 Stage 5 (§6.7, §8) only. ADR-0008 and ADR-0012 are
  **Accepted** (owner approval 2026-12-18); ADR-0007 and ADR-0009 remain
  **Rejected** intact. No capturing lambdas / `HookContext<Fn>` (Stage 6), no
  hotpatch (Stage 7), no code/register/breakpoint targets.

This report records what was built, the commands that were run with their real
exit statuses, and what is still unresolved. It mirrors the structure of the
Stage 4 report.

---

## 1. What Stage 5 required

From PRD §12 Stage 5, §6.7 and §8, and ADR-0008/0012 (contract in §C–§E):

- `HookBuilder` minimal implementation: typed function source (deduced
  signature) and raw address with an explicit signature; `CreateFunctionHook`
  for function pointers and non-capturing callables; Coldpatch + inline jump
  only.
- MinHook-style identity: `HookId` is `std::uintptr_t` (the target address,
  `0` invalid — no generation tag) with free lifecycle functions
  `EnableHook(id)`, `DisableHook(id)`, `RemoveHook(id)`, `EnableAll()`,
  `DisableAll()` and `GetOriginal<Fn>(id)`. No handle and no destructor-based
  cleanup; callers must `RemoveHook` every built hook, including before module
  unload.
- `build()` prepares a disabled entry (trampoline, detour stub, patch plan)
  and atomically reserves the `HookId` in the current runtime instance's hook
  table without patching the target; a same-address second build fails with
  `HookAlreadyExists` and never overwrites the existing owner.
- Deterministic batch operations: registry order, attempt all, keep prior
  successes, return the first error, stop immediately on an indeterminate
  outcome; batch is not atomic.
- Acceptance: one Safe inline function hook works on the documented subset;
  no activation during build; duplicate refusal; lifecycle/batch/removal do
  not release in-use resources; stale-ID/ABA behavior and runtime-instance
  scope documented.

Architecture boundaries preserved:

- The registry drives the Stage 4 transactions (`ExecutePatchTransaction` /
  `ExecuteDisableTransaction`) and publishes only through the transaction's
  publication sink, so "no active state before verification" (ADR-0005) stays
  structural.
- No new error codes were added; the existing 600-series lifecycle codes are
  used (`HookAlreadyExists` 600, `HookNotFound` 601, `HookAlreadyEnabled`
  602, `HookNotEnabled` 603, `HookInvalid` 605, `ReclamationDeferred` 608).
- `Capability::FunctionHook` (bit 24, defined in Stage 0) is advertised only
  on the supported configuration; `InlineHotPatch` remains absent.
- One hook table per loaded runtime instance: a function-local static
  registry. No process-wide, cross-module, or independent-static-copy
  guarantee is claimed (ADR-0012 §2).

---

## 2. Verification environment

- Windows x64, MSVC (VS 18 Insiders) and clang-cl, via `vcvars64.bat`.
- Five CMake presets: `msvc-x64-debug`, `msvc-x64-release`,
  `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`.
- `clang-format 22.1.3` and `clang-tidy 22.1.3` locally (CI pins tidy 22.1.8).

---

## 3. What was built

| Area | Files |
| --- | --- |
| Public API | `include/VeilHook/Hook.hpp` — `HookId`, `kInvalidHookId`, `OriginalView<Fn>`, `EnableHook`/`DisableHook`/`RemoveHook`/`EnableAll`/`DisableAll`, `GetOriginal<Fn>`, `HookBuilder`, `TypedHookBuilder<Fn>`, `CreateFunctionHook`, signature-compat traits |
| Registry + lifecycle | `src/hook/HookRegistry.hpp`, `src/hook/HookRegistry.cpp` — per-instance `HookRegistry` (pimpl), entry states, detour-stub builder, Stage 4 transaction wiring, deterministic sorted batch |
| Capability | `src/platform.cpp` (advertises `FunctionHook` on supported builds) |
| Umbrella header | `include/VeilHook/VeilHook.hpp` includes `Hook.hpp` |
| Build wiring | `CMakeLists.txt` (hook sources always; `Hook.hpp` in the public header list), `tests/CMakeLists.txt` registers `test_hook` |
| Documentation | PRD §6.7/§8/Stage 5, ADR-0008/0012 (Proposed/pending), public-api/safety-model/overview, roadmap checkbox update, this report |

### Detour design

The Stage 4 plan's replacement jump is retargeted (`RetargetPlanToStub`) from
the trampoline to a **detached stub**: a 12-byte absolute jump
(`mov rax, imm64; jmp rax`) allocated near the target so the 5-byte rel32
coldpatch jump reaches it, while the callback itself may live anywhere. The
trampoline is reached only through `GetOriginal<Fn>` / `call_original`. The
stub clobbers `rax`; Stage 6 removes even that. Patching the test binary's own
functions was not attempted (the enable transaction would coordinate the
process against itself — it would refuse via the caller-in-range check), so
execution coverage uses controlled executable pages.

### Lifecycle semantics

- **Build** validates the documented subset (Safe, coldpatch, inline jump;
  Unsafe → `UnsupportedCapability`, Hotpatch → `PatchLayoutNotHotpatchable`),
  prepares trampoline/stub/plan, then atomically reserves the id under the
  registry mutex. It does not patch the target.
- **Enable/Disable** run the Stage 4 transactions; the registry mutex is held
  for the whole transition and entries sort by `HookId` for deterministic
  batch order.
- **Verified rollback** during enable releases the reservation (and the
  retained callable storage, if any); rebuild is allowed afterwards.
- **Indeterminate outcome** quarantines the entry (ownership retained, never
  silently released); lifecycle calls on it report `HookInvalid`.
- **Remove** of an enabled hook runs the disable transaction first, then
  coordinates the trampoline range via `ThreadCoordinator::BeginCoordination`;
  a refusal defers reclamation with `ReclamationDeferred` and keeps ownership
  and the id non-reusable (ADR-0008).
- **`GetOriginal<Fn>(id)`** returns a checked `Result<OriginalView<Fn>>`,
  callable in prepared/disabled/enabled states. Batch operations skip hooks
  already in the requested state.

Lifecycle error mapping (implementation): `0` or quarantined → `HookInvalid`
(605); unknown → `HookNotFound` (601); already-enabled single →
`HookAlreadyEnabled` (602); not-enabled single → `HookNotEnabled` (603).

### Noexcept facade

Public registry methods are `noexcept`; the `.cpp` facade mirrors
`MemoryOperations::ChangeProtection`: `Impl` bodies (which may allocate)
run inside a `Guarded` try/catch that converts resource exhaustion into
`InternalInvariantViolated`. Early cleanup relies on
`Allocation`/`Trampoline`/`ProtectionGuard` destructors, which record release
failures on the backend — an allocation failure cannot leak silently.

---

## 4. Tests and evidence

| Test executable | Coverage |
| --- | --- |
| `test_hook` (11 cases, 197 assertions) | Real backend against controlled executable pages: build reserves without activation (bytes/behavior unchanged, `GetOriginal` prepared-callable); duplicate build refused and never overwrites, rebuild after completed removal reuses the id value (documented ABA); concurrent duplicate builds have exactly one winner (8 threads); enable executes the replacement callback and `GetOriginal` returns the original result; disable restores bytes and detour; remove of enabled hook restores; `GetOriginal` callable while disabled; verified rollback during enable releases the reservation and allows rebuild; `EnableAll`/`DisableAll` operate on the whole table and skip already-in-state hooks; invalid/unknown/already-state error mapping; typed-source signature deduction (compile-time) and signature-compatibility checks; hotpatch and Unsafe requests fail explicitly; `FunctionHook` advertised, `InlineHotPatch` absent. |
| `test_platform` | Capability expectations updated: `FunctionHook` advertised on the supported configuration; hotpatch and other interception bits still absent. |
| Existing 15 suites | Unchanged, still passing. |

---

## 5. Commands run and results

All commands were run locally (under `vcvars64.bat` where needed):

- `cmake --preset <preset> && cmake --build --preset <preset> && ctest --preset <preset>`
  - `msvc-x64-debug`: 16/16 passed
  - `msvc-x64-release`: 16/16 passed
  - `msvc-x64-shared`: 17/17 passed (includes `test_export`)
  - `clang-cl-x64-debug`: 16/16 passed
  - `msvc-x64-asan`: 16/16 passed
- `clang-format --dry-run --Werror` over the Stage 5 file set: clean (exit 0).
- `clang-tidy -p out/build/msvc-x64-debug` (CI arguments: `--extra-arg=-Wno-unused-command-line-argument`
  and `-header-filter`) over `src,tests` except `test_export.cpp`: clean (exit 0).
- `clang-tidy -p out/build/msvc-x64-shared` on `tests/test_export.cpp`:
  clean (exit 0, included in the five-preset run above).
- `git diff --check` over the change set: clean (exit 0).

Hosted CI run `50178168099` on `acd9cae` (pushed after the local verification
above) passed all nine jobs; see §7 for the final conclusion.

---

## 6. Unresolved items

- Owner review complete (2026-12-18): Stage 5 signed off and ADR-0008/0012
  **Accepted** with `Owner approval: approved (2026-12-18)`. ADR-0007/0009
  remain **Rejected**.
- Batch callers cannot identify the failing `HookId` in the existing `Error`
  shape (PRD §8 table, open item 12) — the first error's code/message is
  returned without the id. Completion/retry reporting for deferred
  reclamation is likewise not yet defined; `ReclamationDeferred` retains the
  entry and the id stays non-reusable until a later retry API.
- Deferred by design: capturing lambdas and `HookContext<Fn>` /
  `call_original()` (Stage 6), hotpatch (Stage 7), code/register/
  breakpoint targets (later stages). In-callback lifecycle calls for the same
  hook are refused by the coordinator's caller-in-range check; Stage 6 keeps
  lifecycle on normal threads with no self-disable API (owner decision,
  2026-12-18).
- The Stage 4 documented limitations (thread creation during the window,
  loader-lock hazards, non-atomic commit, callback/loader-lock hazards) are
  carried forward unchanged; see `docs/architecture/patch-transaction.md` §3.

---

## 7. Hosted CI final conclusion

Hosted CI run [`50178168099`](https://github.com/mikay1337/VeilHook/actions/runs/50178168099)
on `acd9cae` — **Success**: all nine jobs passed (five preset build/test
jobs, clang-format, clang-tidy, x86 rejection, unsupported-configuration
rejection), total duration 4m 51s. The stage was signed off with this run
complete; no local result in §5 was amended.
