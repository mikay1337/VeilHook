# ADR 0003 — Memory abstraction

- Status: **Proposed**
- Date: 2026-12-15
- Stage: 1
- Owner approval: not requested yet

## Context

PRD §12 Stage 1 requires all memory operations behind platform interfaces:
query, read/write validation, protection change and restoration, executable
allocation, near-allocation for x64 branch reachability, instruction-cache
maintenance, and RAII wrappers. PRD §10.3 forbids core code from calling Win32
directly, and forbids the decoder from owning protection policy.

## Proposed decision

1. **One interface, `MemoryOperations`, with value-typed results.** Every method
   returns `Result<T>` and never throws.
2. **Protection changes are RAII scoped.** A `ProtectionGuard` restores the
   previous protection in its destructor and reports restoration failure
   explicitly; a failed restore is not swallowed (it maps to
   `MemoryProtectionRestoreFailed`).
3. **Near allocation is a separate call**, not a flag. `AllocateNear(target,
   size)` exists because x64 `rel32` reachability is a hard constraint and
   silently falling back to a far allocation produces a trampoline that cannot
   be reached.
4. **Instruction cache maintenance is explicit** (`FlushInstructionCache` on
   Windows), performed after writes and never by the emitter.
5. **Mapped/executable validation is query-driven**, not inferred from whether a
   read happens to succeed.

## Open questions requiring prototype evidence

- Whether to cache region queries; a cache is a correctness risk if the mapping
  changes underneath it.
- Whether near-allocation should prefer a lower address, a nearby hole, or a
  caller-supplied hint.
- What the failure-injection surface looks like without polluting the interface.

## Consequences if accepted

Stage 2 and later depend on these exact semantics, so changing them later is
expensive. The interface must therefore be small enough to be defensible and
specific enough to be testable.
