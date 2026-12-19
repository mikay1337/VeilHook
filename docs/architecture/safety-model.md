# VeilHook — Safety Model

Status: **Implemented for v1.0.0 release readiness** (Stages 0–11 implemented
and tested, signed off except Stage 3 owner sign-off pending; Stage 13
release-readiness review pending)
Owner approval of this revision: pending with the Stage 13 release review

This document defines what "safe" means in VeilHook: which guarantees the
library makes, what the caller must supply, and where the boundary between the
two lies. The PRD (`docs/PRD.md`) is authoritative. If this document disagrees
with it, the PRD wins.

## 1. Safety modes

VeilHook exposes two modes per operation (PRD §6.1, §11.2):

| Mode | Library guarantees | Caller guarantees |
|---|---|---|
| **Safe** | Byte validation, relocation correctness, rollback on failure, coordinated activation, refusal when preconditions cannot be established | Nothing beyond a valid function pointer and a documented calling convention |
| **Unsafe** | The operation is performed with reduced analysis; diagnostics are still returned; internal structural checks still run | The caller asserts the preconditions whose checks were bypassed |

Rules:

1. Safe never silently degrades to Unsafe. An operation that cannot satisfy Safe
   preconditions **fails** with a specific `ErrorCode`.
2. Unsafe is opt-in per operation (`.unsafe()` on the builder), not per process.
3. Both modes use the same error model, so a caller can inspect an Unsafe
   failure without parsing text.
4. **Current scope:** explicit Unsafe is implemented for generated-code hooks
   (`CreateCodeHook`), where ABI/clobber analysis is relaxed while terminal
   flow and stack-balance validation remain enforced. Unsafe requests for
   plain function hooks, register hooks, and breakpoints are rejected with
   structured errors rather than silently using a reduced-validation path.

## 2. What Safe means for an inline patch

A patch is a transaction (PRD §7.4; ADR-0005, ADR-0006). Safe mode requires all
of the following before bytes are written:

1. **Source validation.** The address is in this process, mapped, executable,
   and on a real instruction boundary. Pre-existing unexpected target bytes (for
   example a debugger `0xCC` or another patch) are rejected during build or
   revalidation.
2. **Decode validation.** Every displaced instruction decodes, is relocatable,
   and produces a trampoline no larger than the allocated space. Unsupported
   encodings/patterns fail with a structured relocation error.
3. **Layout validation.** The selected patch strategy's requirements are met.
   `InlineColdPatch` is the advertised strategy; `PageTrapPatching` is gated and
   `InlineHotPatch` is absent, so a page-trap/hotpatch request fails explicitly
   and is never silently downgraded to coldpatch.
4. **Revalidation.** The target bytes are re-read immediately before commit and
   compared with the snapshot. A mismatch aborts (`PatchTargetModified`).
5. **Thread coordination.** The Windows x64 backend suspends/checks other
   threads and refuses (`ThreadCoordinationFailed`) when a precondition cannot
   be established, including when the caller itself is inside a protected
   range.
6. **Verification.** The committed bytes and the resulting page protection are
   read back and checked (`PatchVerificationFailed`).

If any step after the write fails, Safe mode restores the original bytes and
protections and verifies the restoration. If that restoration also fails, the
result is `RollbackFailed`/`TargetStateIndeterminate` — never an ordinary
failure, because the target may now be in an unknown state. A hook whose
transaction ends indeterminate is quarantined and is not silently reusable.

Generated code is validated before publication: emitted length/decoding,
terminal control flow, stack balance, callee-saved discipline and continuation
address must pass the configured mode's checks. No patch may be committed using
unvalidated generated code.

## 3. What Safe does not mean

Safe does **not** mean "cannot crash". It means "does not knowingly proceed
while a required precondition is known to be false". Specifically:

- Safe cannot protect against a third-party patch installed between revalidation
  and commit by another thread if coordination could not detect or stop it.
- The five-byte `E9 rel32` commit is not atomic against an uncoordinated reader
  that slips past the coordination window.
- Thread creation races, loader-lock deadlock hazards, heuristic caller-stack
  detection, and the absence of a coordination watchdog remain documented
  limitations of the Windows x64 coordinator (see
  [`patch-transaction.md`](patch-transaction.md)).
- Safe cannot verify that the caller's function signature matches the target's
  actual signature. That is the typed-API boundary (PRD §6.2), and a wrong cast
  is a caller error.
- Safe cannot make a callback that corrupts state safe. Callback behaviour is
  outside the library's contract.
- Safe is not a sandbox and not a security boundary against hostile code in the
  same process. A process that runs the library can already execute arbitrary
  code.
- A throwing function/register callback is not caught and translated: it
  terminates at runtime because unwinding across synthetic detour boundaries is
  forbidden. Code-emission callbacks are caught and fail the build.

## 4. Lifetime and reclamation

The rule that overrides convenience: **no executable memory is freed while
another thread may still be executing in it** (PRD §6.7, §11.2).

- `DisableHook` and `DisableAll` stop new dispatches. They retain ownership and
  do not free resources that in-flight threads may still reach.
- `RemoveHook` may defer reclamation. Deferred is a normal, reported outcome
  (`ReclamationDeferred`), not an error to be hidden. Ownership and the hook
  entry remain until the ADR-0008 reclamation contract is satisfied (in-flight
  calls have drained and coordinated uses of the trampoline range are clear). A
  later retry can complete removal.
- There is no hook-handle destructor to fall back on. Callers must explicitly
  call `RemoveHook` for prepared, enabled, or disabled hooks, including before
  unloading code containing a hooked target; scope exit does not reclaim.
- Capturing callables and move-only closures are owned by the hook bundle; the
  closure is destroyed during reclamation, after in-flight calls drain.
- `GetOriginal<Fn>(id)`, `HookContext<Fn>`, register views, and breakpoint
  views are non-owning/borrowed. They do not keep trampoline, callback, or
  hook-record state alive and must not be used after removal/reclamation (or
  after the callback returns for `HookContext` and register views).
- Software breakpoint removal likewise defers while a handler invocation is in
  flight; the registry uses an explicit retired state and retry. The process
  VEH and breakpoint registry singleton live for the process lifetime; module
  unload while armed/registered state exists is not supported.

## 5. Concurrency

- Building a hook is serialized by the runtime-instance hook table; a second
  build at the same target address in the same runtime instance fails with
  `HookAlreadyExists` (ADR-0012). Independent static copies in one process do
  not coordinate duplicate builds or batch operations.
- Activating or disabling a hook coordinates relevant threads using the
  Windows x64 strategy accepted in ADR-0006. When a thread's `Rip` or the
  caller lies inside a protected range, coordination refuses rather than
  proceeding. The strategy's residual races are documented, not claimed closed.
- Registries publish verified state through atomics so concurrent dispatch sees
  a consistent entry; in-flight counters bracket callbacks and handler epochs
  bracket breakpoint VEH dispatch.
- `EnableAll` and `DisableAll` iterate the runtime-instance hook table in
  ascending `HookId` order. They are not atomic batch transactions; they skip
  hooks already in the requested state, keep prior successes, return the first
  error, and stop on an indeterminate outcome.
- Recursion through a function hook is bounded by the callback itself; the
  library's recursive dispatch paths are reentrancy-safe and tests cover
  recursive calls, nested register callbacks and concurrent lifecycle churn.
  Hook/breakpoint lifecycle operations must not be called reentrantly from
  inside the same active dispatch while relying on the dispatching thread to
  quiesce; the coordinator refuses callers in range.
- Hardware breakpoints are per-thread: `ThreadScope::CurrentThread` only.
  `AllThreads` is rejected, new threads do not inherit breakpoints, and no
  process-wide coverage is claimed. Each thread has four debug slots.

## 6. Error philosophy

- Every fallible operation returns `Result<T>`. A `bool` is not sufficient
  where the reason matters (PRD §11.2).
- Indeterminate target state is a distinct outcome, not a variant of "failed".
- Diagnostics carry the platform error code when one exists, so a caller can
  find the OS-level cause without guessing.
- Unsupported functionality returns a structured capability/configuration
  error and is absent from `platform::Capabilities()`; it never compiles into a
  stub that appears functional.

## 7. Verification obligation

Every claim in this document is backed by a test in `tests/` and a stage report
in `docs/implementation/stage-reports/`, with Stage 13 stress/fuzz coverage,
ASan, static analysis, benchmarks, and release evidence summarized in
[`../implementation/stage-reports/stage-13.md`](../implementation/stage-reports/stage-13.md)
and [`../implementation/release-readiness-v1.0.md`](../implementation/release-readiness-v1.0.md).
An untested guarantee is a plan, not a property; unsupported and unproven cases
are called out explicitly rather than advertised.
