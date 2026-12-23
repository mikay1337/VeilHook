# ADR-0015 — CodeBuilder inherits the real AsmJit Assembler

- Status: **Accepted**
- Date: 2026-12-18
- Last revised: 2026-12-18
- Stage: 8 (redesign; supersedes the public-shape decisions of ADR-0014)
- Owner approval: approved (2026-12-18, "inherits real AsmJit API + public
  AsmJit"); Stage 8 signed off by the owner on 2026-12-18

## 1. Context

ADR-0014 adopted a typesafe facade: `CodeBuilder` wrapped AsmJit behind a
handwritten instruction subset (`mov`/`add`/… over a project `Register`
enum), AsmJit stayed PRIVATE, and helpers were named `jmp_to_original()`,
`call_original()`, etc. Implementation and bring-up showed three problems:

1. The facade cannot cover the AsmJit instruction surface users actually
   write (labels, memory operands, XMM, embeds). Every missing form needs a
   new facade method, and the PRD's example syntax
   (`cb.push(asmjit::x86::rbx)`, `cb.mov(...)`, `cb.emit_relocated_code()`)
   is exactly AsmJit's own.
2. `emit_relocated_code()` as an inlined displaced block was deferred in
   ADR-0014 because the facade had no relocation-inlining story; the PRD
   names it as a first-class helper.
3. The linear stream validator (exactly-one-terminal-last) cannot accept
   internal labels/branches, `emit_relocated_code()`'s stack effect, or
   AsmJit's address-table (`FF 25`/`FF 15`) encodings.

The owner decided (2026-12-18): `CodeBuilder` inherits
`asmjit::x86::Assembler`; AsmJit becomes a public installed dependency; the
callback stays `void(CodeBuilder&)`; Safe mode is *Structural Safe* (§4).

## 2. Decision

### 2.1 Public shape: inheritance, public AsmJit

`class CodeBuilder final : public asmjit::x86::Assembler`. Users get the
complete AsmJit x86/x64 emitter API (instructions, `Label`/`new_label()`,
memory operands, `embed`, …) unchanged. VeilHook adds exactly four helpers,
each returning `asmjit::Error`:

- `emit_relocated_code()` — inline the relocated displaced block; falls
  through. At most once per pass.
- `emit_call_original()` — `call` the retained trampoline entry (original
  block + continuation), returning normally.
- `emit_jmp_to_original()` — terminal tail-jump to the library continuation
  (`target + displaced_size`).
- `emit_jmp_absolute(address)` — terminal tail-jump to an explicit address
  (caller contract).

A latched `asmjit::ErrorHandler` records the first emission error per pass;
`CodeBuilder::error()` surfaces it (literal messages per AsmJit code —
`Error` holds a `string_view`, so messages must outlive the builder).
Pass control (`BeginPass`/`EndPass`/`PassContext`) is internal:
`detail::RunCodeBuilderPass` in `src/codegen/CodeBuilderPass.hpp` drives one
pass (init holder → invoke → finalize/flatten/relocate → copy).

AsmJit is resolved as a PUBLIC dependency (ADR-0015, resolution order in
ADR-0018): `ASMJIT_NO_INSTALL OFF`; `CMakeLists.txt` links PUBLIC
`$<BUILD_INTERFACE:asmjit::asmjit>` / `$<INSTALL_INTERFACE:asmjit::asmjit>`;
`cmake/VeilHookConfig.cmake.in` calls `find_dependency(asmjit CONFIG)` for
both static and shared builds. The pinned version is unchanged by the
inheritance decision and is now 1.25.0 from `mikay1337/asmjit`
(commit `c5e044a02494a0f01c2399940b7cd50e59880d67`, archive SHA-256
`8d170bc40b5c8808ef3ebfa404e15b15f94c454f1ee4f25e4c8d9e2d9ac0fea2`).
AsmJit 1.25 marks `x86::Assembler` `final`, so the build applies the
repository-owned patch in `cmake/asmjit-1.25-allow-inheritance.cmake`; see
[ADR-0018 §2.3](0018-dependency-resolution.md).

### 2.2 Inline relocation (`emit_relocated_code`)

The Stage 3 planner gains `RelocationMode::InlineBlock`
(`RelocationRequest.mode`): all internal branches are widened to rel32,
RIP-relative operands are rewritten against `block_base + offset`, a branch
whose target is `source + displaced_size` maps directly onto the library
continuation address, and no trailing continuation jump is appended — the
block falls through. Out-of-range encodings fail observably
(`RelocationOutOfRange` 403 / `RelocationUnsupportedPattern` 404).
`ValidateInlineRelocationPlan` re-decodes and checks every boundary against
the plan before publication. The trampoline retains the exact displaced
bytes (`Trampoline::displaced_bytes()`) for inlining and validation.

`call_original` targets the trampoline **entry** (not the continuation);
`jmp_to_original` targets the continuation. Both addresses come from the
registry-computed `CodeBuilderContext`, never caller arithmetic.

### 2.3 Two-pass emission (unchanged from ADR-0014 §2.3)

Callback invoked twice: sizing pass against `continuation + 0x10000`
(measured-correct synthetic base), allocation, final pass against the detour
address; sizes must match or the build fails with `CodeValidationFailed`.
The `.addrtab` section (far `jmp`/`call` via `FF 25`/`FF 15`) is part of the
flattened image; the validator resolves table exits and decodes the text
section only.

### 2.4 Structural Safe validation (CFG dataflow)

`ValidateCodeHookBuffer` decodes the final text stream and propagates stack
state over the CFG (basic blocks, worklist): every byte reachable, every
path terminated, stack state consistent at merges, changing-state loops
rejected. Stack effects model `push`/`pop`/`add`/`sub rsp, imm` (multiple
of 8); unmodelled `rsp` writes fail. `ret`/external-tail exits require zero
delta and empty save state; continuation exits must match the stack state
the displaced block reaches at `target + displaced_size` (computed by a
track-only propagation over the displaced block; falling off its end *is*
the continuation exit).

Safe mode additionally requires, per instruction, decoder clobber metadata
(`DecodedInstruction::written_gpr_mask` / `clobbers_analyzed`, computed in
the Zydis backend including implicit string-op/`cpuid`/`mul`/`div` clobbers):
every written callee-saved register must already be saved on that path, and
instructions whose effects cannot be analyzed (`analyzed=false`)
— string ops, IO, syscalls, interrupts, privileged — are rejected. Unsafe
(`HookBuilder::unsafe()`, code hooks only) skips the ABI/clobber rules but
keeps terminal-flow, stack, and merge validation. Register-clobber beyond
callee-saved and flags tracking remain deferred caller contracts.

### 2.5 Errors (unchanged codes)

Latched AsmJit/helper/clobber failures → `CodeValidationFailed` (800) with a
diagnostic; throwing callback → 800 "code hook callback threw during
emission"; empty stream → `CodeMissingContinuation` (801); fall-through /
unreachable / stack-imbalanced terminals → `CodeInvalidTerminalFlow` (802);
unsupported instructions → `RelocationUnsupportedPattern` (404); truncated
→ `CodeValidationFailed` (800); allocation → `MemoryNearAllocationFailed`
(304); flush → `MemoryCacheFlushFailed` (308).

## 3. Consequences

- User callbacks write ordinary AsmJit (`cb.mov(x86::eax, 7)`,
  `cb.new_label()`, …) with zero facade lag; new AsmJit instructions need no
  VeilHook change.
- AsmJit headers+library are installed/exported; consumers
  `find_dependency(asmjit)`. Shared builds carry a static AsmJit copy inside
  `VeilHook.dll` plus the installed AsmJit for consumers — the inline base
  carries no DLL state (C4275 suppressed project-wide for this reason,
  `cmake/warnings.cmake`).
- `emit_relocated_code()` is implemented (inline mode + CFG continuation
  check); ADR-0014's deferral is closed.
- Validation is structural: internal branches/labels validate; merges with
  mismatched stack state, unmodelled `rsp` writes, and unanalyzable
  instructions fail the build before any patch commits.
- Stage 6/7 guarantees unchanged: callback lifetime, RDI regression, patch
  transactions, rollback/failure-injection, thread coordination.

Deferred, documented: register-clobber beyond callee-saved, flags,
shadow-space/return-width ABI; internal `call`-only subroutines are not
separate CFG entries; far external relocations remain rel32-bound (fail
observably). `Capability::PageTrapPatching` stays unadvertised (ADR-0013 §8
gaps).

## 4. Approval

Accepted by the owner on 2026-12-18, with Stage 8 signed off the same day.
The design is implemented in `include/VeilHook/CodeBuilder.hpp` (public
`CodeBuilder`, four helpers, `CreateCodeHook`), `src/codegen/AsmJitCodeBuilder.cpp`
+ `CodeBuilderPass.hpp` (two-pass emission), the `InlineBlock` mode in the
Stage 3 relocation planner, the CFG Structural Safe validator in
`CodeValidation.cpp`, and the `GeneratedCode` dispatch in `HookRegistry`.
Hosted CI run `50330413847` on `8b5cb09` passed all five build presets,
clang-format, clang-tidy, and both negative-gate jobs (9/9). Evidence:
`docs/implementation/stage-reports/stage-8.md`. ADR-0014 is superseded
(facade design) and retained for history.
