# ADR 0008 — Callback lifetime and reclamation

- Status: **Proposed**
- Date: 2026-12-15
- Stage: 5–6
- Owner approval: pending

## Context

Hooks hold callables and trampolines. PRD §6.7 and §11.2 require that destruction
must not cause use-after-free and that a destructor must not silently free a
trampoline that may still be executing. Capturing lambdas (Stage 6) introduce
owned callback state whose lifetime must survive in-flight dispatches (single
active hook per address; ADR-0012).

## Proposed decision

1. **Handles are move-only by default.** Shared ownership is only introduced with
   an explicit wrapper, so ownership is visible at the call site.
2. **Trampolines and callback state are reclaimed only when provably
   unreachable**, or deferred through a documented control block.
3. **Destruction reports rather than hides.** If immediate reclamation cannot be
   proven safe, the documented behaviour is deferred cleanup; the handle does not
   pretend removal succeeded (`ReclamationDeferred`).
4. **Callable exception policy is documented per backend.** "Catch and ignore" is
   forbidden (PRD §11.2). The default is proposed to be terminate-on-unwind
   through a hook, because unwinding across a synthetic frame is undefined; this
   must be confirmed with test evidence before acceptance.
5. **Callback invocation never allocates and never takes a lock that can block a
   dispatcher** on the hot path.

## Open questions requiring prototype evidence

- Whether deferred reclamation can be driven by an epoch/quiescence counter
  without a per-call cost that is unacceptable in a hook.
- The exact behaviour on callback exception: terminate, longjmp-free abort, or a
  documented recoverable subset.
- Whether move-only callables are sufficient ergonomically for the single-hook
  use case.

## Consequences if accepted

This decision is what prevents the classic hooking-library bug: freeing a
trampoline while a thread is still inside it. It is also the decision most likely
to be revisited once Stage 6 single-hook stress tests produce real numbers.
