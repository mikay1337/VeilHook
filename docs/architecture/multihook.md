# VeilHook — Multihook Model

Status: **Proposed** (Stage 0)
Owner approval: pending

How multiple hooks at the same function compose. Stage 6 implements this; Stage 0
records the semantics so the public API in Stage 5 does not foreclose them.

## 1. The problem

Two components hook the same function. If the second writes its own jump, it
overwrites the first, and the first silently stops working (or crashes when its
trampoline is freed). Every hooking library must answer this explicitly.

## 2. Dispatcher-per-address

The rule: **one dispatcher per target address, N handlers per dispatcher.**

```
target:    jmp -> dispatcher
dispatcher: handler[0] -> handler[1] -> ... -> handler[n-1] -> trampoline
```

- The first hook at an address installs the patch and owns the trampoline.
- Later hooks at the same address attach to the existing dispatcher.
- A later hook never rewrites the target's bytes.
- Removal of one handler does not disturb the others.

## 3. Ordering

Ordering must be deterministic (PRD §6.6). Proposed: registration order, with
`call_next()` advancing to the next handler and the final step entering the
original function.

Why determinism matters: a handler that sees a value before or after another
handler's transformation produces different behaviour, and "whatever the hash
map iterated first" is not a specification.

## 4. Continuation semantics

- `call_next()` invokes the next handler in the chain and returns its result.
- The original function is the tail of the chain, reached through the trampoline.
- A handler may decline to call next intentionally (a "replace" hook), and that
  is visible in behaviour rather than an accident.
- Continuation position is explicit state, so a handler cannot loop the chain.

## 5. Same-address safety rules

1. The dispatcher's patch is installed once and verified once.
2. Adding a handler is a registry change, not a code patch.
3. A handler registered during an in-flight dispatch must be visible at a
   well-defined point, not half-applied.
4. The chain is never mutated while a dispatch is walking it (documented
   copy-on-write or epoch scheme).

## 6. What is not yet decided

Open items requiring Stage 6 prototype evidence:

- Whether ordering is registration order or supports an explicit priority.
- Whether a handler can be typed differently from the target's signature
  (currently: no; a mismatched signature is a caller error).
- How `request_disable_self()` interacts with the current dispatch.
- The exact reclamation rule for a handler removed while a dispatch is in flight
  (see ADR 0008).
