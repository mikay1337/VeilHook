# ADR 0007 — Hook registry and dispatch

- Status: **Rejected**
- Date: 2026-12-15
- Last revised: 2026-12-18
- Stage: 6
- Owner approval: rejected — multihook removed from product scope (2026-12-18)

> Owner decision (2026-12-18): same-address multihook is out of scope. The
> multihook decision below is preserved for history but was not adopted.
> Single-hook ownership/dispatch is recorded in ADR-0012.

## Context

PRD §6 requires typed hook targets, same-address multihook with deterministic
ordering, `call_next()` continuation, and a registry that does not depend on a
specific instruction decoder (PRD §10.3). PRD §11.2 forbids an undocumented
global singleton and its static-copy limitations.

## Proposed decision

1. **One dispatcher per target address.** The first hook at an address installs
   the patch; later hooks at the same address join the existing dispatcher.
   Same-address hooks never overwrite the dispatcher's patch.
2. **Ordering is explicit and deterministic** (registration order unless a
   documented priority exists), so behaviour is reproducible rather than
   incidental.
3. **The registry stores hook records, not code.** It maps an address to a
   dispatcher and its ordered handlers; it knows nothing about instruction
   encoding.
4. **Continuation is a value, not a global read.** `call_next()` / the original
   call advance an explicit position in the chain, so a handler cannot
   accidentally re-run the chain from the start.
5. **Static-copy limitations are documented.** If a global registry is used, the
   per-module copy problem (a DLL and its host each having their own registry) is
   stated in the public documentation, not left for the caller to discover.

## Open questions requiring prototype evidence

- Whether the registry should be process-global, per-module, or caller-owned.
- How `request_disable_self()` interacts with an in-flight chain.
- How to report a handler that was registered while the target was mid-dispatch.

## Consequences if accepted

The multihook chain becomes the semantic centre of the library: every dispatch
cost and every ordering guarantee lives here. It must be designed before the
first public hook API is frozen, which is why it is a separate stage.
