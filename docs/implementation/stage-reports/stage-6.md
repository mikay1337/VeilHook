# Stage 6 — Capturing lambda, `HookContext`, and single-hook callback lifetime

- Status: **complete and signed off by owner (2026-12-18)** — ADR-0008 and
  ADR-0012 are **Accepted** (owner approval 2026-12-18)
- Date: 2026-12-18
- Branch: `v2` (based on Stage 5 sign-off `cbf36ae`, which is ahead of
  `origin/v2` and pushed together with this stage). Implementation and this
  report are pushed in one commit (`6972266`); hosted CI run `50192567321`
  on that commit passed all nine jobs (see §7).
- Scope: PRD §12 Stage 6 (§6.4, §8.1, §11.2) only. ADR-0008 and ADR-0012 are
  **Accepted** (owner approval 2026-12-18); ADR-0007 and ADR-0009 remain
  **Rejected** intact. No hotpatch (Stage 7), no code/register/breakpoint
  targets, no Unsafe mode, no callback chains / `call_next()`.

This report records what was built, the commands that were run with their real
exit statuses, and what is still unresolved. It mirrors the structure of the
Stage 5 report.

---

## 1. What Stage 6 required

From PRD §12 Stage 6, §6.4 and §8.1, and ADR-0008/0012 §5:

- Capturing-lambda ownership: a callback with captured state survives the
  builder scope that produced it; the hook owns the callable. Move-only
  callables are supported (owned by move into the hook's storage).
- `HookContext<Fn>` with `call_original()` only (no `call_next()`, no
  chains). The context is a borrowed view valid only during the callback
  invocation that received it.
- In-flight callback and trampoline lifetime across callback-bound paths
  under concurrent lifecycle stress: no executable memory or callback state
  is freed while in-flight execution can still reach it (ADR-0008).
- Acceptance: duplicate same-address rejection holds under concurrent
  callback/lifecycle stress and never overwrites the existing patch;
  original-call semantics are deterministic for the single hook; in-flight
  callbacks retain valid callback and trampoline state; single-hook stress
  tests pass under available sanitizer tooling.

Owner decision (2026-12-18), superseding the PRD text that still described a
self-disable operation: **there is no `request_disable_self()` API and no
deferred-removal epilogue finalization**. A patch/disable transaction must
never run on a dispatching thread — the thread coordinator refuses a caller
whose return chain passes through the hooked target, which is always the case
inside a callback. Lifecycle operations run on normal threads, and
`RemoveHook` returns `ReclamationDeferred` while a callback is in flight; the
caller retries after calls drain. Two earlier models (flag+bypass
self-disable, defer+thunk-finalizes) were implemented first and deleted after
crashing for exactly this reason; the rationale is recorded in ADR-0012 §5.

Architecture boundaries preserved:

- The Stage 5 contract is unchanged: `HookId` is the raw target address
  (`std::uintptr_t`, `0` invalid, no generation tag), no handle and no
  destructor-based cleanup, one hook table per runtime instance, no
  same-address multihook.
- No new error codes were added; lifecycle uses the existing 600-series codes
  (`HookAlreadyExists` 600, `HookNotFound` 601, `HookInvalid` 605,
  `ReclamationDeferred` 606).
- Safe coldpatch inline-jump only; hotpatch remains Stage 7. The subclass
  signature subset for owned dispatch is unchanged from the Stage 5 plan:
  arithmetic/enum/pointer arguments and return, floating point via XMM,
  maximum 12 arguments; by-value aggregates larger than 8 bytes and
  hidden-return-pointer structs are rejected at compile time.

---

## 2. Verification environment

- Windows x64, MSVC (VS 18 Insiders) and clang-cl, via `vcvars64.bat`.
- Five CMake presets: `msvc-x64-debug`, `msvc-x64-release`,
  `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`.
- `clang-format` and `clang-tidy` locally (CI pins tidy 22.1.8).

---

## 3. What was built

| Area | Files |
| --- | --- |
| Public API | `include/VeilHook/Hook.hpp` — `HookContext<Fn>` (`call_original()` only), `detail::HookControl`, owned bundle (`OwnedHookBundleBase` / `OwnedHookBundle<Callable, Fn>`), `OwnedThunk<Callable, Fn>::Invoke`, signature traits (arity, argument-class mask), builder routing to the owned heap bundle |
| Registry + lifecycle | `src/hook/HookRegistry.hpp`, `src/hook/HookRegistry.cpp` — owned detour stub codegen (`BuildOwnedDetourStub`), in-flight counter protocol, `Remove` inflight deferral |
| Build wiring | `tests/CMakeLists.txt` registers `test_hook_stage6` |
| Tests | `tests/test_hook_stage6.cpp` (new, 10 cases / 158 assertions) |
| Documentation | PRD §6.4/§8.1/§12 Stage 6/§13.2, ADR-0008/0012, roadmap Stage 6 checklist, stage-5 report follow-up note, this report |

### Owned dispatch design

A non-empty or context-taking callable is routed to an **owned heap bundle**
instead of the Stage 5 direct path (function pointers and empty non-capturing
callables still take the direct path). The bundle's head is the
`HookControl` block (`inflight`, `trampoline_entry`, `hook_id`), followed by
the callable body; the callable is destroyed only at final reclamation, never
while a dispatch could still reach it.

The detached stub loads the bundle pointer into `r10` and jumps to a generated
register-rotation shim. The shim:

1. saves original `a0` (in `rcx`) to `r11`,
2. allocates its frame with a single `sub rsp, F` (no push — the epilogue
   `ret` must pop the original caller return address; `F` is sized to hold
   the 32-byte shadow space plus one slot per thunk stack argument, keeping
   every slot strictly below the caller return-address cell),
3. increments `inflight` with a locked increment through `r10` — before the
   thunk is entered, so `RemoveHook` can never observe zero while a dispatch
   is between stub entry and thunk entry,
4. rotates GP registers (original `a0..a2` into the thunk's `rdx`/`r8`/`r9`),
   XMM registers for floating-point arguments, and stack arguments
   (`a4..` copied down), spilling original `a3` (`r9`) before the rotation
   clobbers it,
5. sets `rcx` to the bundle pointer and calls the typed thunk as
   `(bundle, original args...)`.

The thunk constructs a `DispatchGuard` whose destructor performs the single
`inflight` decrement for the dispatch — exactly once, with no registry call
and no lock held — then invokes the callable (with a `HookContext<Fn>` when
the signature requests one). A throwing callback terminates: unwinding across
the synthetic detour frame is undefined (ADR-0008 policy).

### Lifecycle semantics

- **Build** for an owned callable allocates the bundle, moves the callable
  into it, and prepares the owned stub alongside the trampoline and patch
  plan; it still does not patch the target and still reserves the `HookId`
  atomically (duplicate builds fail with `HookAlreadyExists`).
- **Enable/Disable** run the Stage 4 transactions from normal threads, as in
  Stage 5. Dispatches after disable take the original path; in-flight
  callbacks are unaffected.
- **Remove** first runs the disable transaction if enabled, then checks the
  bundle's `inflight` counter: while any dispatch is in flight it returns
  `ReclamationDeferred` (606) and keeps ownership and the id non-reusable.
  After the calls drain, a retried `RemoveHook` completes reclamation:
  trampoline-range coordination, bundle destruction, stub release. There is
  no epilogue finalization and no deferred-completion callback.

### Bugs found and fixed during bring-up

Two shim defects were localized with a standalone reproducer and byte dumps
(decoded with an independent disassembler):

- **Frame sizing**: with a fixed 40-byte frame, the thunk stack slot for the
  fifth argument landed on the caller return-address cell; the epilogue
  `ret` then jumped into the argument value. Fixed by sizing the frame from
  the argument count (see above) and recomputing both displacement families
  from it.
- **XMM move encoding**: `EmitMovXmmReg` had its ModRM fields reversed and a
  base REX that forced REX.R on every move, so `movaps xmm1, xmm0` was
  emitted as `movaps xmm9, xmm0`. Fixed; the floating-point case passes in
  Release where the optimized thunk homes the value from `xmm1`.

An earlier hypothesis that the GP register-move REX bits were swapped was
disproven on re-decode (`4d 89 c1` really is `mov r9, r8`) and is recorded
here so it is not re-chased.

---

## 4. Tests and evidence

| Test executable | Coverage |
| --- | --- |
| `test_hook_stage6` (10 cases, 158 assertions) | Real backend against controlled executable pages: captured state survives builder scope destruction; `call_original()` bypasses the callback and adds (+5); `DisableHook` from a normal thread stops dispatches and re-enable restores them; move-only capturing callable owned by the hook; six-argument signature survives the GP/stack rotation (210 / 2100); floating-point argument survives the XMM rotation; recursive calls through the hooked target; `RemoveHook` during a callback returns `ReclamationDeferred` and a retry after drain completes removal (id then reports `HookNotFound`); concurrent calls under enable/disable churn (6 threads × 400 calls, 40 churn cycles, only legal results observed); duplicate builds during callback/lifecycle stress never win and never overwrite (4 threads × 60 attempts). |
| `test_hook` (Stage 5, 11 cases, 197 assertions) | Unchanged regression guard; still passing. |
| Existing 15 suites | Unchanged, still passing. |

---

## 5. Commands run and results

All commands were run locally (under `VsDevCmd.bat` where needed):

- `cmake --build --preset <preset> && ctest --preset <preset>`
  - `msvc-x64-debug`: 17/17 passed
  - `msvc-x64-release`: 17/17 passed (stage6 suite additionally repeated 3×)
  - `msvc-x64-shared`: 18/18 passed (includes `test_export`)
  - `clang-cl-x64-debug`: 17/17 passed
  - `msvc-x64-asan`: `test_hook_stage6` passed via ctest (the ASan binary
    does not launch standalone; ctest sets the runtime environment)
- `clang-format --dry-run --Werror` over the touched C++ file set: clean
  (exit 0). (`tests/CMakeLists.txt` is not a C++ file and is excluded, as in
  CI.)
- `clang-tidy -p out/build/msvc-x64-debug` with the CI arguments
  (`--extra-arg=-Wno-unused-command-line-argument` and the
  `-header-filter` over `include|src|tests`) on `src/hook/HookRegistry.cpp`
  and `tests/test_hook_stage6.cpp`: clean (0 errors). Findings fixed along
  the way included const-correctness, trailing return types, a missing
  destructor on the move-only test callable, and targeted `NOLINT`
  suppressions for the intentional integer-to-pointer trampoline casts.
- `git diff --check` over the change set: clean (exit 0; line-ending warnings
  only).

---

## 6. Unresolved items

- **Owner sign-off — granted 2026-12-18.** Stage 6 is signed off on the
  evidence in §4–§5 and the hosted CI result (§7).
- Batch callers cannot identify the failing `HookId` in the existing `Error`
  shape (first error's code/message only) — unchanged from Stage 5.
  Indeterminate transaction outcomes still quarantine the entry with no
  resolution API; completion feedback for other deferred paths remains open.
- Deferred by design: hotpatch (Stage 7), Unsafe mode, code/register/
  breakpoint targets (later stages). The Stage 4 documented limitations
  (thread creation during the window, loader-lock hazards, non-atomic commit,
  callback/loader-lock hazards) are carried forward unchanged; see
  `docs/architecture/patch-transaction.md` §3.

---

## 7. Hosted CI final conclusion

**Passed.** Run `50192567321` on `6972266` (branch `v2`), pushed together
with the Stage 5 sign-off commit: all five build presets
(`msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`,
`clang-cl-x64-debug`, `msvc-x64-asan`), clang-format, clang-tidy, `gate`,
and `gate-x86` — 9/9 jobs green.
