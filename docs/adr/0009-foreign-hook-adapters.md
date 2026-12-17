# ADR 0009 — Foreign hook adapters

- Status: **Rejected**
- Date: 2026-12-15
- Last revised: 2026-12-18
- Stage: 12 (withdrawn)
- Owner approval: rejected — foreign-hook interoperability removed from
  product scope (2026-12-18)

> Owner decision (2026-12-18): foreign-hook adapters, chaining, and named
> library detection are out of scope. The proposed decision below is
> preserved for history but was not adopted. Safe mode rejects a target that
> already contains an unknown or unexpected third-party patch generically
> during build validation; no adapter contract gives it a continuation.

## Context

Processes often already contain hooks installed by other libraries. PRD §6.9 and
§11.2 require that a foreign trampoline is never inferred from bytes and labelled
safe without an adapter contract, and that Safe mode rejects unknown or
non-chainable foreign hooks. PRD §12 Stage 12 requires MinHook and PolyHook
adapter prototypes plus a version/support matrix.

## Proposed decision

1. **Detection and chaining are separate capabilities.**
   `ForeignHookDetection` and `ForeignHookChaining` are distinct bits, because
   recognising a foreign patch is far easier than safely continuing through it.
2. **Detection is classification, not trust.** A recognised byte pattern yields a
   classification (`ForeignHookDetected`, `ForeignHookAmbiguous`); it does not
   yield a callable trampoline.
3. **Chaining requires an adapter contract.** An adapter states which library,
   which version range, and what it can guarantee. Outside that contract,
   chaining fails (`AdapterVersionUnsupported` / `ForeignHookUnsupported`).
4. **Safe mode refuses; Unsafe mode requires the caller's continuation.** When an
   adapter cannot guarantee correct continuation, the documented Unsafe path is
   a caller-supplied continuation, with the risk stated at that call site.
5. **No adapter claims support without integration tests** against the real
   third-party library.

## Open questions requiring prototype evidence

- Which foreign hook layouts can be classified reliably without false positives.
- Whether a version matrix can be enforced at runtime by probing or only declared
  in documentation.
- How to chain when the foreign hook itself uses a hotpatch whose original bytes
  were not preserved.

## Consequences if accepted

Interoperability becomes a declared capability rather than a best-effort guess.
The library will refuse some configurations it could technically make work, which
is the intended trade: an unsupported foreign hook that is handled anyway is a
crash waiting to happen.
