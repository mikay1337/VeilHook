# VeilHook — Architecture Overview

Status: Proposed (Stage 2)
Owner review: pending

This document describes the architecture that the Windows x64 implementation
follows. It is intentionally short: it states the boundaries that must not be
violated, not the design of every module. Modules that do not exist yet are
listed as future work and are not advertised as implemented.

The PRD (`docs/PRD.md`) is the product-level source of truth. If this document
and the PRD disagree, the PRD wins and this document is wrong.

## 1. Scope

Implemented today (Stage 2):

- Build system, toolchain and platform gating.
- Public error model (`VeilHook::Error`, `VeilHook::Result`).
- Public platform/architecture/capability model (`VeilHook::Platform.hpp`).
- Versioning.
- Warning policy, header self-containment checks, test harness.
- Internal memory layer (`src/memory/MemoryOperations.hpp`): query, read/write
  validation, protection change/restoration with `ProtectionGuard`, executable
  allocation with move-only `Allocation`, near-allocation, instruction-cache
  maintenance, and the Windows x64 backend behind the interface.
- Internal instruction layer (`src/instruction/decoder/InstructionDecoder.hpp`):
  architecture-independent decoder interface, project-owned instruction and
  operand metadata, branch classification, RIP-relative detection, instruction
  boundary analysis, explicit unsupported-instruction classification, and the
  Zydis-backed x64 backend behind the interface.

Not implemented today, and therefore not advertised:

- Relocation, trampolines, code emission.
- Patch transactions and thread coordination.
- Any hook API, breakpoint API, register context, or foreign-hook adapter.

On the supported Windows x64 configuration
`VeilHook::platform::Capabilities()` advertises the five implemented memory
capabilities (`QueryMemory`, `ChangeProtection`, `ExecutableAllocation`,
`NearAllocation`, `FlushInstructionCache`) and `InstructionDecoding`; every
relocation and hooking capability is absent. On opt-in unsupported
configurations it returns `Capability::None` and the memory and decoder
factories return backends whose operations fail with `UnsupportedCapability`. A
caller that asks "can this build hook?" therefore still receives "no" rather
than a stub that appears functional.

## 2. Layering

Dependencies point strictly downward. A layer may not include a layer above it.

```
VeilHook.hpp            umbrella: curated public headers only
        │
   public API           (Stage 5+) HookBuilder, HookHandle, HookContext, ...
        │
   engine               (Stage 4+) patch transaction, dispatcher, registry
        │
   codegen / trampoline (Stage 3) relocation, trampoline construction
        │
   instruction          (Stage 2) decoder interface, instruction metadata (implemented)
        │
   memory               (Stage 1) query, protect, allocate, cache maintenance
        │
   platform             Windows x64 backend, capability declarations
        │
   error / export       Error, Result, VEILHOOK_API, attribute shims
```

Rules that follow from this:

- Core never calls Win32 directly; only `platform/windows/**` does.
- The decoder never changes page protection.
- Code generation never writes to target memory.
- The patch engine never interprets user callback signatures.
- The registry never depends on a particular instruction decoder.
- A missing backend is a capability error, not a stub implementation.

## 3. Platform and architecture

`Platform` and `Architecture` are separate enums. Neither is derived from the
other: ARM64 Windows and ARM64 Linux share an instruction set but not OS
behaviour, so they are distinct configurations.

- `Platform`: Windows, Linux, Android, MacOS.
- `Architecture`: X86, X64, Arm32, Arm64.
- `Abi`: Win64, SysVAmd64, Aapcs64.

The configure step refuses to configure anything other than Windows x64 unless
`VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON` is set, and that path is explicitly
not a supported configuration.

## 4. Error handling

All fallible operations return `Result<T>` (`std::expected<T, Error>`).

- `Error` carries a stable `ErrorCode`, an optional message, and an optional
  platform error code.
- Error codes are grouped by lifecycle stage so callers can branch on ranges
  and new codes can be appended without renumbering.
- Indeterminate state after a failed rollback is a distinct outcome
  (`RollbackFailed`, `TargetStateIndeterminate`); it is never reported as an
  ordinary failure.
- `bool` is not used where the caller needs to distinguish reasons.

## 5. Transactional activation

A patch is a transaction (PRD §7.4). The stages are prepared, snapshot,
coordinate, revalidate, commit, flush, verify, publish, resume. This boundary
exists in the architecture from Stage 0 so that no public API can promise
"enable" without a rollback path.

## 6. What this document deliberately does not decide

Open items that require prototype evidence (PRD §16) are not resolved here:
thread coordination protocol, hotpatch layout set, multihook ordering, static
copy coordination, callback exception policy, move-only callables, code builder
safety contract, register context coverage, breakpoint handler ownership,
foreign adapter support matrix, ARM32 codegen, and license.

Each must become an ADR with status `Accepted` only after it has test evidence.
