# ADR 0004 — Decoder and relocator

- Status: **Proposed**
- Date: 2026-12-15
- Stage: 2–3
- Owner approval: not requested yet

## Context

PRD §12 Stage 2–3 require an x64 decoder adapter (Zydis), instruction metadata,
branch classification, RIP-relative detection, boundary analysis, explicit
unsupported-instruction classification, and relocation into a trampoline.
PRD §10.3 requires the decoder to be architecture-independent at the boundary and
requires unsupported instructions to be explicit rather than silently copied.

## Proposed decision

1. **Zydis is an implementation detail behind an `InstructionSet` interface.**
   Upper layers never include `Zydis/Zydis.h`. Zydis is x86/x64 only and must not
   leak into a design that claims to be portable.
2. **Decoding is bounds-checked by construction.** A decode call takes a length
   and can never read past it; truncation is `DecodeTruncated`, not a silent
   short read.
3. **Unsupported means unsupported.** An instruction that cannot be relocated is
   classified as such *before* generation, and the operation fails with
   `RelocationUnsupportedPattern`. It is never emitted as a copy of bytes that
   only work at the original address.
4. **Relocation covers the documented subset first**: relative branches and calls
   whose target is within the displaced block, targets within `rel32` range, and
   RIP-relative operands that can be re-encoded. Anything else fails.
5. **Relocation output is validated before publication** (`CodeValidationFailed`),
   including terminal flow (`CodeInvalidTerminalFlow`).

## Open questions requiring prototype evidence

- The exact supported-instruction subset, determined by the corpus that tests it.
- Whether a short-branch rewrite into a `rel32` near-jump is always acceptable or
  must preserve instruction length in some layouts.
- How internal branches into the middle of a displaced instruction are rejected
  versus relocated.

## Consequences if accepted

The decoder boundary makes an ARM64 backend possible without touching relocation
logic. It also means every Zydis capability must be re-expressed in the project's
own vocabulary, which is work, but it is what keeps the boundary honest.
