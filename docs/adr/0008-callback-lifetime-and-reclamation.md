# ADR 0008 — Callback lifetime and reclamation

- Status: **Accepted**
- Date: 2026-12-15
- Last revised: 2026-12-18
- Stage: 5–6
- Owner approval: approved (2026-12-18)

## Context

Hooks hold callables and trampolines. PRD §6.7 and §11.2 require that no
executable memory or callback state is freed while in-flight execution can
still reach it. Capturing lambdas (Stage 6) introduce owned callback state
whose lifetime must survive in-flight dispatches (single active hook per
address; ADR-0012).

The owner selected the Stage 5 API direction on 2026-12-18: hooks are named by
a raw-address `HookId` and managed through free functions, with no move-only
hook handle and no destructor-based cleanup. Reclamation is therefore an
explicit `RemoveHook(HookId)` operation whose result can report a deferred
outcome. This ADR defines the lifetime contract for that model.

## Decision

Accepted by the owner on 2026-12-18, with Stage 5 signed off the same day.
The Stage 5 subset is implemented in `src/hook/HookRegistry.{hpp,cpp}`:
explicit `RemoveHook`, trampoline-range coordination before reclamation,
`ReclamationDeferred` retaining ownership and a non-reusable id, and a
non-owning `GetOriginal<Fn>` view. Hosted CI run `50178168099` (`acd9cae`)
passed all nine jobs (five presets, clang-format, clang-tidy, x86 rejection,
unsupported-configuration rejection). Evidence:
`docs/implementation/stage-reports/stage-5.md`. The exception-policy and
deferred-reclamation-completion questions below remain open for Stage 6;
they do not block this acceptance.

1. **Removal is explicit, not destructor-driven.** `build()` reserves a
   registered `HookId`; it does not patch the target and does not reclaim
   anything. Callers must call `RemoveHook(id)` for prepared, enabled, or
   disabled hooks, including before unloading code containing a hooked target.
   Scope exit does not remove a hook. There is no RAII hook handle whose
   destructor could attempt cleanup.
2. **Trampolines and callback state are reclaimed only when provably
   unreachable**, or deferred through a documented control block.
3. **`RemoveHook` reports rather than hides.** If immediate reclamation cannot
   be proven safe, `RemoveHook` returns `ReclamationDeferred` (606) through
   `Result`. While reclamation is deferred, the hook entry and address
   ownership remain; the hook ID must not be treated as removed or reusable.
   Reclamation is not silently performed after the call returns success.
4. **Views do not anchor lifetime.** `GetOriginal<Fn>(id)` returns a non-owning
   typed trampoline view, and Stage 6 `HookContext<Fn>` is a borrowed callback
   view. Neither extends trampoline, callback, or record lifetime; a view must
   not be used after `RemoveHook` / reclamation completes or after the callback
   returns.
5. **Callable exception policy is documented per backend.** "Catch and ignore"
   is forbidden (PRD §11.2). The default is proposed to be terminate-on-unwind
   through a hook, because unwinding across a synthetic frame is undefined; this
   must be confirmed with test evidence before acceptance.
6. **Callback invocation never allocates and never takes a lock that can block a
   dispatcher** on the hot path.

## Open questions requiring prototype evidence

- Whether deferred reclamation can be driven by an epoch/quiescence counter
  without a per-call cost that is unacceptable in a hook.
- How deferred reclamation is completed and observed after `RemoveHook` returns
  `ReclamationDeferred`, and how retry/finalization is exposed without
  inventing an asynchronous worker or extra public API prematurely.
- The exact behaviour on callback exception: terminate, longjmp-free abort, or a
  documented recoverable subset.
- Whether move-only callables are sufficient ergonomically for the single-hook
  use case.
- Whether `RemoveHook` and `DisableHook` may be called from inside a callback.
  Resolved in Stage 6 (owner decision, 2026-12-18): they may not — a patch
  transaction must never run on a dispatching thread, so there is no
  self-disable API; lifecycle runs on normal threads and `RemoveHook` returns
  `ReclamationDeferred` while a callback is in flight.

## Consequences if accepted

This decision is what prevents the classic hooking-library bug: freeing a
trampoline while a thread is still inside it. It is also the decision most likely
to be revisited once Stage 6 single-hook stress tests produce real numbers.

Removing the RAII handle shifts cleanup responsibility to callers: omitted
`RemoveHook` calls retain ownership and resources, and there is no destructor
fallback against use-after-free. `HookId` has no generation tag, so callers must
also not reuse stale IDs after removal and rebuilding at the same address
(ADR-0012).
