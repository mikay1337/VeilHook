# VeilHook — Instruction Relocation

Status: **Implemented** (Stage 3; ADR-0004 Accepted; carried through v1.0.0
release readiness)
Owner approval: Stage 3 implementation was recorded with hosted CI passing and
roadmap owner sign-off still listed as pending; this v1.0.0 refresh is pending
the Stage 13 release review.

What it means to move x64 instructions out of their original location, and what
the library refuses to do. The details below are the implemented constraints
and the exact failure boundaries; the byte-exact and execution tests live in
`tests/test_relocation.cpp` and `tests/test_relocation_fuzz.cpp`, with the
Stage 3 report recording the coverage.

## 1. Why relocation is needed

An inline hook replaces the first N bytes of a function with a jump. Those N
bytes are whole instructions that must keep executing somewhere, so they are
copied into a trampoline. Copying is only correct if the instructions still mean
the same thing at the new address.

On x64, several encodings are position-dependent:

| Encoding | Problem after copying |
|---|---|
| `E8`/`E9` (call/jmp rel32) | Target address is computed from the *new* location |
| `0F 8x` (jcc rel32) | Same |
| `7x`/`EB` (short jcc/jmp) | Same, and range shrinks to ±127 |
| RIP-relative (`mod=00`, `rm=101`) | Displacement is relative to the *new* RIP |
| Loop/jrcxz | Same, short range |

Anything not relocated correctly is a silent wrong jump. That is the failure mode
this stage exists to prevent.

## 2. Displaced block selection

1. Decode from the target until at least the patch size is covered.
2. Never split an instruction: the block ends on a boundary.
3. If the block cannot be decoded, fail (`DecodeFailed`/`DecodeTruncated`).
4. If the block cannot be relocated, fail (`RelocationUnsupportedPattern`) — do
   not copy raw bytes and hope.

## 3. Relocation rules

- **Internal branches** (target inside the displaced block) are re-encoded to
  point at the corresponding location in the trampoline.
- **External branches within range** are re-encoded with the same opcode and a
  recomputed displacement.
- **Short branches that no longer reach** are widened to `rel32` (or to a
  near-jump stub) — this changes length, so the trampoline is laid out with
  that in mind.
- **RIP-relative operands** are recomputed against the trampoline's actual
  address. If the new displacement does not fit, fail rather than truncate.
- **Anything else** is unsupported and fails with a structured relocation error
  (`RelocationUnsupportedPattern`); raw bytes are never copied with a guess.
  The supported instruction subset and the rejected patterns are exercised by
  the Stage 3 and Stage 13 fuzz/unit suites, including pre-existing unexpected
  target patches rejected during Safe build.

## 4. Continuation

After the relocated block, the trampoline must transfer control to
`target + block_size`. This continuation is mandatory: a trampoline that falls
through into unrelated bytes is a crash. Missing continuation is
`CodeMissingContinuation`; an invalid terminal instruction is
`CodeInvalidTerminalFlow`.

## 5. Reachability

x64 near jumps reach ±2GB. A trampoline allocated further away than that cannot
be reached by a `rel32` jump, so the allocator must place it in range or the
operation must fail (`MemoryNearAllocationFailed`). A far allocation with a
silently broken jump is worse than a clear failure.

## 6. Validation before use

Generated code is validated before it is published:

1. Length matches what was planned.
2. Every emitted instruction decodes.
3. Terminal flow is a transfer, not a fall-through into garbage.
4. Continuation points at the correct address.

Failure is `CodeValidationFailed`. No patch may be committed using unvalidated
generated code.

## 7. Explicit non-goals for v1.0.0

- ARM/ARM64 relocation (separate architecture work).
- Relocating instructions whose semantics depend on a prefix that changes length
  in ways the emitter cannot express.
- Preserving exact instruction lengths for hotpatch compatibility beyond the
  documented subset.
