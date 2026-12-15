# ADR 0010 — Breakpoint architecture

- Status: **Proposed**
- Date: 2026-12-15
- Stage: 10–11
- Owner approval: not requested yet

## Context

PRD §12 Stage 10–11 require software breakpoints (with exception/VEH integration)
and hardware breakpoints (debug registers, per-thread scope, slot allocation).
PRD §11.2 forbids swallowing unrelated exceptions. Breakpoints are the one feature
that shares the process's exception machinery with unrelated code, which makes
ownership and scoping the central problem.

## Proposed decision

1. **Software breakpoints own a single handler and identify their own traps.**
   A trap is handled only if it matches a registered slot at the expected address;
   everything else is passed on. Unrelated exceptions are never swallowed.
2. **Original instruction handling is explicit.** The displaced byte must be
   restored before resume, and the resume point must be an instruction boundary.
3. **Hardware breakpoints are per-thread and scoped explicitly.** Debug registers
   are thread state, so a breakpoint's scope is documented at creation, not
   implied.
4. **Slot exhaustion is an error, not a fallback.** Four debug slots exist;
   exhaustion returns `BreakpointSlotExhausted` rather than silently reusing one.
5. **Removal does not free state that may be in flight.** The same reclamation
   rule as hooks applies (ADR 0008).

## Open questions requiring prototype evidence

- Whether VEH or a per-thread handler is the right integration on Windows x64.
- How to coexist with a debugger that also uses breakpoints.
- Whether hardware breakpoints can be migrated across thread creation.

## Consequences if accepted

Breakpoint support is gated by an exception-handling policy that the whole process
participates in. Accepting this ADR means accepting that the library will be
conservative about what it handles, which is preferable to hiding another
component's faults.
