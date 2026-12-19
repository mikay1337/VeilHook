# VeilHook — Architecture Overview

Status: **Current for v1.0.0 release readiness** (Stages 0–13 implemented;
Stage 13 release-readiness report pending owner review)
Owner approval of this revision: pending with the Stage 13 release review

This document describes the architecture that the Windows x64 implementation
follows. It is intentionally short: it states the boundaries that must not be
violated, not the design of every module. Features that do not exist are listed
as unsupported and are not advertised.

The PRD (`docs/PRD.md`) is the product-level source of truth. If this document
and the PRD disagree, the PRD wins and this document is wrong.

## 1. Scope

Implemented and advertised on Windows x64 (supported configuration):

- Build system, toolchain and platform gating; MSVC and clang-cl; static and
  shared builds; CMake package/install/CPack packaging.
- Public error model (`VeilHook::Error`, `VeilHook::Result`).
- Public platform/architecture/capability model (`VeilHook::Platform.hpp`) and
  versioning (`VeilHook::Version.hpp`).
- Internal memory layer (`src/memory/MemoryOperations.hpp`): query, read/write
  validation, protection change/restoration, executable/near allocation and
  instruction-cache maintenance (Win32 x64 backend).
- Internal instruction layer (`src/instruction/decoder/`): architecture-
  independent decoder interface and Zydis-backed x64 decoder.
- Relocation, trampoline construction, continuation transfer and generated-code
  validation (`src/instruction/relocation/`, `src/trampoline/`).
- Patch transactions with rollback, revalidation and fail-closed outcomes
  (`src/patch/PatchTransaction.*`), plus Windows x64 thread coordination
  (`src/synchronization/`, `src/platform/windows/Win32ThreadCoordinator.cpp`).
- Safe coldpatch inline function hooks (`HookBuilder`, `HookId` lifecycle,
  deterministic `EnableAll`/`DisableAll`, `GetOriginal<Fn>`), including direct
  detours, owned capturing callables, move-only closures and `HookContext<Fn>`
  callbacks (`src/hook/HookRegistry.*`).
- Generated-code hooks through the public AsmJit-backed `CodeBuilder`
  (`include/VeilHook/CodeBuilder.hpp`); Safe is the default and `.unsafe()`
  explicitly relaxes ABI/clobber analysis while keeping structural validation.
- Entry-boundary register-context hooks (`CreateRegisterHook`), with saved
  x64 GPRs, rflags, rip/rsp views, and xmm0–xmm5 (`RegisterContext.hpp`).
- Software breakpoints (`BreakpointBuilder`, process VEH, `0xCC` trampoline
  execute-and-return) and per-thread hardware breakpoints (`CurrentThread`
  only, x64 debug registers; `src/breakpoint/`, `Win32SoftwareBreakpoint.cpp`,
  `Win32HardwareBreakpoint.cpp`).

Not implemented, advertised, or claimed as supported:

- `Capability::MidHook` and true mid-function instruction-site hooks. The
  Stage 9 register hook is entry-boundary only (ADR-0016); the mid-site follow-
  on is deferred and `RegisterHookInstructionSiteUnsupported` is reserved.
- `Capability::PageTrapPatching` and public `patch_with_page_trap()` /
  deprecated `patch_with_hotpatch()` builds. ADR-0013's page-trap machinery is
  internal and gated; the capability bit stays absent until its residual gaps
  are closed. There is no automatic downgrade to coldpatch.
- `Capability::InlineHotPatch` (deprecated alias, always zero) and the old
  patch-above/MinHook-style hotpatch layout.
- Foreign-hook interoperability, MinHook/PolyHook adapters, chaining and
  `call_next()`: Stage 12 was withdrawn and ADR-0009 is rejected.
- `ThreadScope::AllThreads` hardware breakpoints, new-thread inheritance, and
  process-wide breakpoint claims.
- Other operating systems, architectures, or non-MSVC ABIs. Opt-in unsupported
  configurations return `Capability::None` and explicit unsupported backends.

On the supported Windows x64 configuration `platform::Capabilities()`
advertises: `QueryMemory`, `ChangeProtection`, `ExecutableAllocation`,
`NearAllocation`, `FlushInstructionCache`, `InstructionDecoding`,
`InstructionRelocation`, `InlineColdPatch`, `ThreadCoordination`,
`FunctionHook`, `GeneratedCode`, `RegisterContext`, `SoftwareBreakpoint`,
`HardwareBreakpoint`.

## 2. Layering

Dependencies point strictly downward. A layer may not include a layer above it.

```
VeilHook.hpp            umbrella: curated public headers only
        │
   public API           HookBuilder, lifecycle, HookContext, CodeBuilder,
        │               RegisterContext, BreakpointBuilder, Error/Version
        │
   engine               patch transaction, thread coordination, hook and
        │               breakpoint registries, VEH/page-trap services
        │
   codegen / trampoline relocation, trampoline construction, generated code
        │
   instruction          decoder interface, instruction metadata (Zydis)
        │
   memory               query, protect, allocate, cache maintenance
        │
   platform             Win32 x64 backends, capability declarations
        │
   error / export       Error, Result, VEILHOOK_API, attribute shims
```

Rules that follow from this:

- Core never calls Win32 directly; only `platform/windows/**` and the Win32
  exception/registry integration points do.
- The decoder never changes page protection.
- Code generation never writes to target memory.
- The patch engine never interprets user callback signatures.
- The registry never depends on a particular instruction decoder.
- A missing backend is a capability error, not a stub implementation.

See [`platform-abstraction.md`](platform-abstraction.md),
[`patch-transaction.md`](patch-transaction.md),
[`instruction-relocation.md`](instruction-relocation.md),
[`public-api.md`](public-api.md), and [`safety-model.md`](safety-model.md).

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

A patch is a transaction (PRD §7.4). The implementation follows prepare,
snapshot, coordinate, revalidate, commit, flush, verify, publish, resume, and
rollback-on-failure. The thread coordinator may refuse with
`ThreadCoordinationFailed` rather than proceed when a precondition cannot be
established. Documented residual limits (thread-creation races, loader-lock
deadlock hazard, heuristic caller-stack detection, non-atomic five-byte commit,
and no coordination watchdog) remain and are recorded in
[`patch-transaction.md`](patch-transaction.md) and the release-readiness report.

## 6. What this document deliberately does not decide

Open items that require prototype evidence (PRD §16) are not silently resolved
here. The project license and release packaging policy were decided in
ADR-0017; the remaining items — thread coordination guarantees under concurrent
thread creation, hotpatch semantics, per-runtime-copy hook-table coordination,
callback exception policy, move-only callable policy formalization, the
CodeBuilder safety boundary beyond ADR-0015, register coverage beyond
ADR-0016, breakpoint handler ownership, ARM32 codegen, and Stage 5 `HookId`
edge semantics beyond ADR-0012 — remain as documented in the PRD, ADRs, stage
reports, and [`../implementation/release-readiness-v1.0.md`](../implementation/release-readiness-v1.0.md).
