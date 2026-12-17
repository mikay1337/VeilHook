# ADR 0004 — Decoder and relocator

- Status: **Accepted**
- Date: 2026-12-15
- Last revised: 2026-12-17
- Stage: 2–3
- Owner approval: approved (2026-12-17)

## Context

PRD §12 Stage 2–3 require an x64 decoder adapter (Zydis), instruction metadata,
branch classification, RIP-relative detection, boundary analysis, explicit
unsupported-instruction classification, relocation into a trampoline, and
validation of generated code before publication. PRD §10.3 requires the
decoder to be architecture-independent at the boundary and requires unsupported
instructions to be explicit rather than silently copied.

ADR-0011 (`Accepted`) separates `Platform`, `Architecture`, `InstructionSet`,
and `Abi` (ADR-0011 §1). `InstructionSet` identifies an instruction set or
execution mode (for example x86-64, AArch64, ARM, Thumb-2) and selection may be
target-specific rather than process-wide (ADR-0011 §1); the decoder/codegen
layer must validate the applicable execution mode before decoding or relocating
target instructions (ADR-0011 §1). Capability bits `InstructionDecoding` (8)
and `InstructionRelocation` (9) and the `DecodeTruncated` etc. error codes are
already allocated in Stage 0 source; Stage 0 advertises `Capability::None` and
declares no decoder/relocator types in `include/VeilHook/`. This ADR records
the Stage 2–3 contract; the names below describe that planned contract and are
not existing source declarations.

Existing Stage 0 contracts referenced below: `VeilHook::Result<T> =
std::expected<T, Error>` and `ErrorCode` values in `include/VeilHook/Error.hpp`
(ADR-0002), and the platform/capability model (ADR-0011). This ADR adds no
public API and no new error codes.

## Proposed decision

### A. InstructionSet, InstructionDecoder, DecoderBackend, ZydisDecoder

1. **`InstructionSet` is not the decoder interface.** `InstructionSet`
   identifies an ISA or execution mode (see ADR-0011 §1). That is distinct from
   the project-owned decoding abstraction:
   - `InstructionSet`: identifies the ISA/execution mode (for example x86-64,
     AArch64, ARM, Thumb-2). Selection may be target-specific, not merely
     process-wide (ADR-0011 §1). This ADR introduces no public enum or value;
     Stage 0 has no `InstructionSet` source declaration.
   - `InstructionDecoder`: the project-owned decoding abstraction with which
     upper layers interact (decode, classify, report operand metadata). This is
     the project's interface; existing documentation's planned
     `InstructionSet` decoder interface is understood by this ADR to mean this
     decoder abstraction, not the ISA identifier.
   - `DecoderBackend`: a concrete implementation of `InstructionDecoder` for an
     instruction set (for example a future x86-64 backend, or a separate backend
     for another instruction set).
   - `ZydisDecoder`: the Zydis-backed `DecoderBackend` implementation for
     x86/x64 (Stage 2). Zydis is x86/x64 only and is not an ARM decoder.
2. **Zydis is an implementation detail.** Upper layers must never include
   `Zydis/Zydis.h` or depend on Zydis types; the Zydis-backed backend adapts
   Zydis results into project-owned vocabulary. A decoder selection is explicit
   per architecture/instruction set (ADR-0011 §1); an architecture without a
   backend must fail with an explicit unsupported error (`UnsupportedArchitecture`
   201 / `UnsupportedCapability` 202), not route to an x64 decoder.
3. **Execution-mode validation.** The decoder/codegen layer must validate the
   applicable execution mode before decoding or relocating target instructions
   (ADR-0011 §1). In the ARM32 ARM/Thumb mixed-mode case, execution mode is a
   property of the specific target instructions, not a process-wide assumption.

### B. Bounded decoding contract

4. **Decoding operates on an explicitly bounded byte range.** A decode call
   receives the available bytes and its bounds explicitly (a
   `std::span<const std::byte>` is a possible representation; this ADR adds no
   public API and fixes no signature):
   - The decoder must never read beyond the supplied buffer.
   - Truncated input is classified explicitly as `DecodeTruncated` (401), not
     a silent short read and not an out-of-bounds fetch.
   - The decoder must not silently fetch additional bytes from process memory.
     It decodes only the supplied bytes; it does not own memory-query or
     memory-protection policy.
   - The decoder must receive sufficient instruction-address context (for
     example the address corresponding to the buffer start) to interpret
     relative branches and RIP-relative operands correctly. Without address
     context, relative targets cannot be computed reliably.
   - Invalid or undecodable input fails explicitly (`DecodeFailed`, 400, or
     `DecodeTruncated`, 401, as applicable); unsupported instruction patterns
     are explicit (`UnsupportedInstruction` 204 or
     `RelocationUnsupportedPattern` 404 as appropriate), not silently copied.

### C. Internal branch relocation rules

5. **Relocation contract for branches within the displaced block.**
   - A branch targeting an instruction within the displaced block must target
     the corresponding relocated instruction in the relocated block (internal
     target mapping), not the original address.
   - Internal targets must resolve to valid instruction boundaries in the
     relocated layout.
   - Branches targeting the middle of an instruction must be rejected
     explicitly; they are not relocated. No instruction boundary is invented.
   - Branches targeting the end of the displaced block must follow a clearly
     defined continuation-address policy: the end-of-block target corresponds
     to the relocated block's continuation transfer (the continuation to
     `target + block_size`, PRD §12 Stage 3 and
     `docs/architecture/instruction-relocation.md` §4), and missing continuation
     is `CodeMissingContinuation` (801). The precise representation of that
     policy is fixed at Stage 3 and validated before publication.
   - Relocation layout changes (for example promotion of a short branch, §D)
     change byte offsets of subsequent relocated instructions; all internal
     target mappings and branch displacements must be recalculated to account
     for the final layout. Emitting offsets computed against a pre-promotion
     layout is invalid.
   - Relative calls must preserve their intended call/return semantics:
     re-encoding a call must still call the intended target and return to the
     relocated continuation as the original call would have; a branch or call
     must not be silently converted into a different control-flow construct
     that changes return behaviour.
   - External branches within representable range are re-encoded with
     displacement recomputed from the new location; out-of-range cases fail
     explicitly (`RelocationOutOfRange`, 403, or
     `RelocationUnsupportedPattern`, 404) rather than truncating.

### D. Short-branch promotion

6. **Short-branch widening is conditional, not assumed.**
   Promoting a short branch (for example a short conditional jump) to a wider
   encoding is acceptable only when all of the following hold:
   - the branch condition and control-flow semantics are preserved (including
     condition code and taken/not-taken behaviour; no semantic change);
   - the resulting displacement is representable at the target;
   - all internal branch targets are recalculated after the resulting layout
     changes;
   - the resulting code passes relocation validation (§E).
   Not every short branch can always be promoted successfully (for example
   length/layout constraints, representability, or instructions without an
   acceptable wider equivalent). Unsupported or unpromotable patterns must
   fail explicitly (`RelocationUnsupportedPattern`, 404) rather than being
   copied unchanged. Whether a short-branch rewrite into a `rel32` near-jump is
   always acceptable or must preserve instruction length in some layouts
   remains an open question (§G).

### E. Relocation output validation

7. **Relocation output is validated before executable-code publication.**
   Validation is the code validator's responsibility (see the layer boundary
   table below) and runs before any executable publication; the memory layer
   only publishes validated output (ADR-0003 item 5). At minimum, validation must
   check:
   - **Decodability** of generated instructions (the emitted stream decodes).
   - **Relative branch and operand displacement validity** (displacements
     reach their intended targets and fit their encodings, including
     RIP-relative operands).
   - **Internal target mappings and instruction boundaries** (internal branch
     targets map to the corresponding relocated instruction boundary).
   - **Expected continuation/terminal-flow behaviour** (see below).
   - **Absence of unintended fall-through** into unrelated bytes.
   - **Absence of unsupported instruction patterns** (no unknown/unrelocated
     instruction was copied through).
   Failure is `CodeValidationFailed` (800), with terminal-flow failures
   `CodeInvalidTerminalFlow` (802) and missing continuation
   `CodeMissingContinuation` (801); unsupported patterns remain
   `RelocationUnsupportedPattern` (404), and truncated decoding
   `DecodeTruncated` (401). Existing codes are preserved; no replacement codes
   are invented.
8. **Terminal-flow validation depends on the artifact type.** A normal
   relocated trampoline must end in the continuation transfer back to
   `target + block_size`; a generated code hook (Stage 8 code-builder output)
   follows its own documented entry/exit contract; a generated function body
   ending in a return (`RET` on x64) is legitimately terminal. These artifacts
   must not automatically share an identical terminal-flow requirement:
   validation is applied relative to the type of generated artifact being
   produced, not as one blanket rule for all emitted code. The exact per-artifact
   terminal-flow rules are fixed with the artifact type (Stage 3 trampoline,
   Stage 8 CodeHook) and remain test evidence for those stages.

### F. ARM64 portability claim corrected

9. **The decoder boundary prevents Zydis leakage; it does not make relocation
   architecture-independent.** The project-owned `InstructionDecoder` boundary
   keeps Zydis headers/types out of upper layers and allows additional
   instruction-set decoders (`DecoderBackend` implementations) to be added
   behind the interface. However:
   - Architecture-specific relocation rules may require separate
     implementations; x64 relocation algorithms do not automatically apply to
     ARM64 (or other instruction sets).
   - Architecture-independent relocation orchestration, metadata processing,
     and hook lifecycle logic may be reused only where semantics permit.
   - An ARM64 port requires its own decoder backend and its own relocation
     rules/validation and acceptance evidence; the decoder abstraction alone is
     necessary but not sufficient. No ARM64 backend, instruction set, or
     relocation support is claimed here.

### G. Open questions requiring prototype evidence

Preserve unresolved questions rather than pretending they are settled:

- The exact supported-instruction subset, determined by the corpus that tests
  it.
- Whether a short-branch rewrite into a `rel32` near-jump is always acceptable
  or must preserve instruction length in some layouts.
- The exact rejection/relocation mechanics for branches into the middle of a
  displaced instruction (the rule is rejection; the precise error code and
  detection points need Stage 3 evidence; `SourceNotInstructionBoundary` (104)
  exists for source-address boundaries).
- The exact continuation-address policy representation for branches targeting
  the end of the displaced block, and the per-artifact terminal-flow rules for
  trampoline, generated code hook, and function-body artifacts.
- Which instruction-set values exist when the decoder/codegen layer is
  implemented (this ADR allocates none; ADR-0011 §1 defers that).

### H. Layer boundaries (cross-ADR)

Shared helper map with ADR-0003; decoder/relocation/validation rows are owned
by this ADR.

| Concern | Responsible layer |
|---|---|
| Decode bounded instruction bytes | `InstructionDecoder` |
| Interpret instruction metadata | Decoder/relocator |
| Calculate relocation and branch mappings | Relocator |
| Validate generated instruction stream | Code validator |
| Allocate memory | `MemoryOperations` (ADR-0003) |
| Change and restore protection | `MemoryOperations` / `ProtectionGuard` (ADR-0003) |
| Write generated bytes | `MemoryOperations` (ADR-0003) |
| Flush instruction cache | `MemoryOperations` (ADR-0003) |
| Synchronize threads | `ThreadCoordinator` (ADR-0006) |
| Activate/publish hooks | Hook installation/lifecycle layer (ADR-0005) |

Boundary rules: the decoder and relocator must not own memory protection (PRD
§10.3); the emitter must not perform memory allocation, protection changes, or
cache maintenance; the memory abstraction must not need to understand x86 or
ARM instruction encodings; the relocation layer derives memory-allocation
constraints (for example branch-reachability bounds; ADR-0003 item 3) without
leaking instruction-specific logic into the memory backend; no circular
dependency exists between decoder/relocator, memory, codegen, and hook
lifecycle. Hook installation and publication stay outside the decoder,
relocator, and `MemoryOperations`; thread coordination stays outside
`MemoryOperations` and the decoder/relocator.

## Consequences if accepted

- Upper layers never see Zydis types; every Zydis capability must be
  re-expressed in the project's own decoder vocabulary. That is work, but it is
  what keeps the boundary honest.
- Additional instruction-set decoders can be added behind the
  `InstructionDecoder` interface, and architecture-independent relocation
  orchestration, metadata processing, and hook lifecycle logic may be reused
  where semantics permit. Architecture-specific relocation rules may still
  need separate implementations; x64 relocation does not automatically carry
  over to ARM64, and no ARM64 support is claimed.
- Relocation either emits a validated trampoline or a precise failure
  (`RelocationUnsupportedPattern` / `DecodeTruncated` / `CodeValidationFailed`
  / `CodeInvalidTerminalFlow` / `CodeMissingContinuation`); no unknown
  instruction is copied as if relocation were safe.
- Capability bits `InstructionDecoding` (8) and `InstructionRelocation` (9)
  (ADR-0011 §3) must only be advertised once the corresponding decoder and
  relocation functionality is implemented and tested; Stage 0 advertises
  `Capability::None` and this ADR does not change that.

---

## Stage 2 implementation notes (2026-12-17)

The owner approved this ADR on 2026-12-17 after Stage 2 implemented the
contract below in code and tests. These notes record how the Stage 2
implementation resolved or bounded the open questions above; Stage 3 relocation
work is not started.

1. **Source placement.** The project-owned interface and vocabulary live
   internally in `src/instruction/decoder/InstructionDecoder.hpp` (not
   installed): `InstructionSet`, `InstructionEncoding`, `OperandKind`,
   `OperandAccess`, `MemoryOperand`, `Operand`, `BranchKind`, `BranchRange`,
   `BranchInfo`, `UnsupportedReason`, `DecodedInstruction`,
   `InstructionBoundary`, `BoundaryAnalysis`, `InstructionDecoder` and the
   selection factories `CreateInstructionDecoder(InstructionSet)` and
   `CreatePlatformInstructionDecoder()`. The Zydis-backed x64 backend lives in
   `src/platform/windows/x64/ZydisDecoder.hpp`/`.cpp`; the `.cpp` is the only
   file including Zydis headers. The explicit fallback
   `UnsupportedInstructionDecoder` fails every operation with
   `UnsupportedCapability`.
2. **Instruction-set values.** Stage 2 allocates internal values `Unknown`,
   `X64`, `X86`, `Arm64`, `Arm32`. Only `X64` has a backend. `Unknown` and any
   instruction set without a backend return `UnsupportedArchitecture` (201);
   an opt-in build without the compiled backend returns a decoder whose
   operations fail with `UnsupportedCapability` (202). No architecture falls
   back to the x64 decoder. Public allocation of an instruction-set enum is
   still deferred.
3. **Bounded decoding and status mapping.** The backend copies at most 15 bytes
   into a local buffer and passes the exact copy size; `ZYDIS_STATUS_NO_MORE_DATA`
   maps to `DecodeTruncated` (401), `ZYDIS_STATUS_INSTRUCTION_TOO_LONG` and all
   other decoding errors map to `DecodeFailed` (400). A defensive invariant
   rejects any length outside the supplied bytes or 15. Boundary analysis
   decodes within the supplied span only and fails explicitly on a trailing
   partial or invalid instruction; unsupported instructions remain explicit
   boundary entries.
4. **Relative and RIP-relative interpretation.** `Decode(bytes, address)` takes
   the address of `bytes[0]`; relative immediates and RIP/EIP-relative memory
   operands resolve through Zydis absolute-address calculation and wrap on the
   64-bit address space.
5. **Unsupported vocabulary.** Stage 2 records explicit reasons `Trap`,
   `LoopBranch`, `Transactional`, `SystemTransfer`, `Io`, `FarTransfer`,
   `Privileged`, `UnsupportedEncoding`, `UnknownInstruction`; supported
   instructions carry `supported == true` and `UnsupportedReason::None`. Stage 3
   owns the final relocation-safe rule set; unsupported instructions are never
   classified as supported by default.
6. **Capability advertisement.** `Capability::InstructionDecoding` (bit 8) is
   advertised on the supported Windows x64 configuration; bit 9 remains absent
   until Stage 3. `InstructionSet` as a public type is still open.
7. **Tests and evidence.** Curated corpus, prefix/REX/VEX/EVEX, relative
   branch/call cases, RIP-relative operands, truncated/invalid input, boundary
   analysis, unsupported classification, fallback capability failure, and a
   deterministic seeded fuzz harness (bounded iterations, replayable seed,
   canary guard buffers) are recorded in
   `docs/implementation/stage-reports/stage-2.md`.

---

## Stage 3 implementation notes (2026-12-17)

Stage 3 implemented relocation and trampoline construction under the contract
above. These notes record how the implementation resolved the open questions;
no patch activation or hooking work was started.

1. **Placement and Zydis confinement.** Relocation planning lives in
   `src/instruction/relocation/` (`Relocation.hpp`, `X64Relocation.hpp`/`.cpp`,
   `PlatformRelocation.cpp`, `CodeValidation.hpp`/`.cpp`) and trampoline
   construction/lifetime in `src/trampoline/Trampoline.hpp`/`.cpp`. All are
   internal (not installed). The decoder gained raw displacement offset/size
   metadata for branch relative immediates and RIP/EIP-relative memory
   operands; Zydis headers and types remain confined to
   `src/platform/windows/x64/ZydisDecoder.cpp`.
2. **Relocation rules.** Position-independent instructions copy verbatim.
   `E8`/`E9`/`0F 8x` rel32 branches and calls are rewritten with recomputed
   displacements; an unrepresentable displacement fails with
   `RelocationOutOfRange` (403). Short `EB`/`7x` branches are preserved when
   the relocated displacement still fits rel8 and otherwise promoted to
   `E9`/`0F 8x` rel32 preserving the condition code; promotion is monotonic
   and the layout is recomputed from scratch on each promotion, so internal
   targets are recalculated against the final layout. The size budget is
   `displaced_size * 3 + 5`. Loop/JRCXZ and decoder-unsupported patterns fail
   with `RelocationUnsupportedPattern` (404); EIP-relative operands are
   rejected. Internal targets map to relocated boundaries or the trailing
   continuation; a mid-instruction target is rejected explicitly.
3. **RIP-relative operands.** Rewritten against the trampoline instruction
   end; out-of-range fails rather than truncating. Validation rejects any
   unexpected RIP-relative operand left in a copied instruction.
4. **Continuation and validation.** Every plan ends with a mandatory
   `E9 rel32` transfer to `source + displaced_size`. `ValidateRelocationPlan`
   re-decodes the full stream and checks layout, supported-ness, branch/RIP
   targets, and the terminal transfer, failing with `CodeValidationFailed`
   (800), `CodeMissingContinuation` (801), or `CodeInvalidTerminalFlow` (802).
   Trampoline construction revalidates the complete generated stream before
   publication.
5. **Trampoline construction and lifetime.** `CreatePlatformTrampoline` reads
   the displaced block through `MemoryOperations::Read` (extending only past
   decoder-reported truncation), derives rel32 reachability bounds for both
   the patch jump and the continuation transfer, allocates near the target
   with `AllocateNear`, plans and validates, writes under a
   `ChangeProtection` guard, restores protection, and flushes the instruction
   cache. Target bytes are only read, never modified. `Trampoline` is a
   move-only owning handle (`valid()`, `address()`, `size()`,
   `target_address()`, `displaced_size()`, `continuation_offset()`,
   `continuation_address()`, `Release()`).
6. **Capability advertisement.** `Capability::InstructionRelocation` (bit 9)
   is advertised on the supported configuration once relocation and
   trampoline construction are implemented and tested, completing the
   Stage 3 capability update in `platform::Capabilities()`.
7. **Tests and evidence.** Byte-exact relocation unit tests (near/far,
   internal/external, promotion, RIP-relative load/store, failures),
   execution tests that run generated trampolines on controlled functions
   (copy, RIP-relative load, internal branch, relative call), fake-backend
   failure injection for trampoline construction (read/allocate/protect/
   write/flush, out-of-range and undersized allocations, free-count
   accounting), and a deterministic seeded bounded-input relocation fuzz
   harness are recorded in
   `docs/implementation/stage-reports/stage-3.md`.
