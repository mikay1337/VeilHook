# VeilHook — Safety Model

Status: **Proposed** (Stage 0)
Owner approval: pending

This document defines what "safe" means in VeilHook: which guarantees the
library intends to make, what the caller must supply, and where the boundary
between the two lies. It is deliberately written before any patching code
exists, because a safety policy invented after the implementation is a
description of bugs rather than a constraint on design.

The PRD (`docs/PRD.md`) is authoritative. If this document disagrees with it,
the PRD wins.

## 1. Safety modes

VeilHook exposes two modes per operation (PRD §6.1, §11.2):

| Mode | Library guarantees | Caller guarantees |
|---|---|---|
| **Safe** | Byte validation, relocation correctness, rollback on failure, coordinated activation, refusal when preconditions cannot be established | Nothing beyond a valid function pointer and a documented calling convention |
| **Unsafe** | The operation is performed exactly as requested; diagnostics are returned | The caller asserts the preconditions whose checks were bypassed |

Rules:

1. Safe never silently degrades to Unsafe. An operation that cannot satisfy Safe
   preconditions **fails** with a specific `ErrorCode`.
2. Unsafe is opt-in per operation, not per process. A global "unsafe mode"
   switch would make the guarantee untraceable at the call site.
3. Both modes use the same error model, so a caller can inspect an Unsafe
   failure without parsing text.

## 2. What Safe means for an inline patch

A patch is a transaction (PRD §7.4). Safe mode requires all of the following
before bytes are written:

1. **Source validation.** The address is in this process, mapped, executable, and
   on a real instruction boundary.
2. **Decode validation.** Every displaced instruction decodes, is relocatable,
   and produces a trampoline no larger than the allocated space.
3. **Layout validation.** The available bytes before the target are what the
   chosen patch strategy requires; hotpatch is never assumed.
4. **Revalidation.** The target bytes are re-read immediately before commit and
   compared with the snapshot. A mismatch aborts (`PatchTargetModified`).
5. **Thread coordination.** The backend establishes the conditions its strategy
   needs, or refuses (`ThreadCoordinationFailed`).
6. **Verification.** The committed bytes and the resulting page protection are
   read back and checked (`PatchVerificationFailed`).

If any step after the write fails, Safe mode restores the original bytes and
protections. If that restoration also fails, the result is
`RollbackFailed`/`TargetStateIndeterminate` — never an ordinary failure, because
the target may now be in an unknown state.

## 3. What Safe does not mean

Safe does **not** mean "cannot crash". It means "does not knowingly proceed
while a required precondition is known to be false". Specifically:

- Safe cannot protect against a third-party patch installed between revalidation
  and commit by another thread, except to detect that coordination was impossible.
- Safe cannot verify that the caller's function signature matches the target's
  actual signature. That is the typed-API boundary (PRD §6.2), and a wrong cast
  is a caller error.
- Safe cannot make a callback that corrupts state safe. Callback behaviour is
  outside the library's contract.
- Safe is not a sandbox and not a security boundary against hostile code in the
  same process. A process that runs the library can already execute arbitrary
  code.

## 4. Lifetime and reclamation

The rule that overrides convenience: **no executable memory is freed while
another thread may still be executing in it** (PRD §6.7, §11.2).

- `DisableHook` and `DisableAll` stop new dispatches. They retain ownership and
  must not free resources that in-flight threads may still reach.
- `RemoveHook` may defer reclamation. Deferred is a normal, reported outcome
  (`ReclamationDeferred`), not an error to be hidden. Ownership and the hook
  entry remain until the ADR-0008 reclamation contract is satisfied.
- There is no hook-handle destructor to fall back on. Callers must explicitly
  call `RemoveHook` for prepared, enabled, or disabled hooks, including before
  unloading code containing a hooked target; scope exit does not reclaim.
- `GetOriginal<Fn>(id)` and `HookContext<Fn>` are non-owning views. They do not
  keep trampoline, callback, or hook-record state alive and must not be used
  after removal/reclamation (or after the callback returns for `HookContext`).

## 5. Concurrency

- Building a hook is serialized by the runtime-instance hook table; a second
  build at the same target address in the same runtime instance fails with
  `HookAlreadyExists` (ADR-0012).
- Activating a hook coordinates relevant threads; the exact strategy is a
  Stage 4 decision with test evidence (ADR 0006, Proposed).
- The single-hook ownership registry must be safe for concurrent dispatch once
  published, using state published consistently after the patch is verified.
- `EnableAll` and `DisableAll` iterate the runtime-instance hook table in
  deterministic order. They are not atomic batch transactions and stop on an
  indeterminate outcome (PRD §6.7).
- Recursion through a hook is bounded and observable (`HookRecursionLimit`), not
  an unbounded stack overflow.

## 6. Error philosophy

- Every fallible operation returns `Result<T>`. A bool is not sufficient where
  the reason matters (PRD §11.2).
- Indeterminate target state is a distinct outcome, not a variant of "failed".
- Diagnostics carry the platform error code when one exists, so a caller can find
  the OS-level cause without guessing.

## 7. Verification obligation

Every claim in this document must eventually be backed by a test in
`tests/` and, for stages beyond 0, by a report in
`docs/implementation/stage-reports/`. An untested guarantee in this file is a
plan, not a property. Stage 0 implements none of the mechanisms above; it only
fixes the vocabulary and the error codes they will use.
