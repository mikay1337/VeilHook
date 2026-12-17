# ADR 0012 — Single-hook ownership and dispatch

- Status: **Proposed**
- Date: 2026-12-18
- Stage: 5–6
- Owner approval: pending

## Context

The owner removed same-address multihook from product scope on 2026-12-18
(ADR-0007 rejected). Stage 5 still needs an ownership rule that does not
foreclose it later by accident, and PRD §6.7/§11.2 require lifecycle semantics
that never release state still reachable by in-flight execution.

## Proposed decision

1. **One active VeilHook hook per target address per runtime instance.**
   The hook that wins ownership installs the patch; a second build/enable
   attempt at the same address fails with `HookAlreadyExists`. No second
   patch is written over the first.
2. **No callback chains.** There is no `call_next()`, no ordering/priority
   model, and no multiple-manager sharing claim. `HookContext<Fn>` offers only
   `call_original()` (the trampoline continuation) and `request_disable_self()`.
3. **The registry stores hook records, not code.** It maps an address to the
   single published hook record. It knows nothing about instruction encoding
   (PRD §10.3) and is populated only after patch verification (ADR-0005).
4. **A pre-patched/unknown target is refused, not chained.** If generic
   build validation finds unexpected or third-party patch bytes, Safe mode
   refuses; no foreign continuation exists (ADR-0009 rejected).
5. **Lifetime follows ADR-0008.** Removal stops new dispatches; trampoline
   and callback state are reclaimed only when provably unreachable, never by
   freeing while an in-flight call may still reach them.

## Open questions requiring prototype evidence

- Whether the ownership registry should be process-global, per-module, or
  caller-owned.
- How independent static copies behave: the limitation is documented; Safe
  mode must not claim cross-copy duplicate detection it cannot perform.
- The exact reclamation driver (epoch/quiescence vs. control block) under
  Stage 6 stress tests (ADR-0008).

## Consequences if accepted

Dispatch stays deliberately small — one hook, one continuation — which keeps
Stage 5 implementable and testable. Reintroducing multi-address composition
later would be a breaking API change requiring a new ADR superseding this one.
