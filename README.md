<div align="center">

# VeilHook

[![Windows x64](https://github.com/mikay1337/VeilHook/actions/workflows/windows.yml/badge.svg)](https://github.com/mikay1337/VeilHook/actions/workflows/windows.yml)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit)](https://github.com/pre-commit/pre-commit)

</div>

***

Modern C++23, in-process function and execution-flow hooking library for
Windows x64.

**Status: v1.1.0 released (2026-12-24)** - dependency layer modernisation; the
public API is unchanged from v1.0.x. Windows x64, MSVC ABI, C++23, static and
shared. The annotated tag `v1.1.0` and its GitHub Release carry the
static/shared ZIPs, checksums, and release notes. See the
[v1.1.0 release notes](docs/releases/v1.1.0.md), the
[v1.0.1 release notes](docs/releases/v1.0.1.md), and the
[release-readiness report](docs/implementation/release-readiness-v1.0.md).

This document summarises the shipped public surface. The authoritative contract
is [`docs/architecture/public-api.md`](docs/architecture/public-api.md); the
product requirements remain [`docs/PRD.md`](docs/PRD.md).

## 1. Header set

VeilHook ships nine curated public headers plus one generated configuration
header:

| Header | Contents |
|---|---|
| `VeilHook/VeilHook.hpp` | Umbrella. Includes only the curated headers below. |
| `VeilHook/Error.hpp` | `Error`, `ErrorCode`, `ErrorCategory`, `Result<T>`, `Ok()`, `Fail()`, `Name()`, `CategoryOf()`. |
| `VeilHook/Export.hpp` | `VEILHOOK_API`, `VEILHOOK_NODISCARD`. |
| `VeilHook/Platform.hpp` | `Platform`, `Architecture`, `Abi`, `Capability`, detection, capability queries and names. |
| `VeilHook/Version.hpp` | `Version`, `CompiledVersion()`, `RuntimeVersion()`, `CheckVersionCompatibility()`. |
| `VeilHook/Hook.hpp` | `HookBuilder`, `CreateFunctionHook`, `CreateCodeHook`, `CreateRegisterHook`, `HookContext<Fn>`, `GetOriginal<Fn>`, `HookId`, lifecycle and batch functions, safety/trigger enums. |
| `VeilHook/CodeBuilder.hpp` | `CodeBuilder` (derives from `asmjit::x86::Assembler`), `CodeBuilderContext`, `CodeHookTarget`, `CodeHookContinuation`. |
| `VeilHook/RegisterContext.hpp` | `X64SavedContext`, GPR/flags/XMM proxies (`Reg`, `RegMutable`, `RegRax`…, `Flags`, `Xmm`), `CpuContextView`, `RegisterHookTarget`. |
| `VeilHook/Breakpoint.hpp` | `BreakpointId`, `BreakpointBuilder`, `EnableBreakpoint`/`DisableBreakpoint`/`RemoveBreakpoint`, software/hardware selectors. |
| `VeilHook/Config.hpp` (generated) | Build version/configuration macros used by `Version.hpp` and the package. Installed alongside the headers. |

Every public header is compiled standalone by `cmake/header-checks.cmake`, so a
header that stops being self-contained breaks the default build. Internal
headers under `src/` are not installed and are not part of the public API,
even where an in-tree test or example includes them for a self-contained
target page.

## 2. Public surface by area

### 2.1 Error model and results

- `ErrorCode` numeric values and groups are part of the contract. New codes are
  appended within their group; existing values are never reused. Removed
  interoperability codes (700–703) and category 7 remain reserved.
- `Error` is a small value type carrying `ErrorCode`, an optional
  `std::string_view` message, and an optional 32-bit platform error code.
  `IsIndeterminate()` distinguishes `RollbackFailed`/`TargetStateIndeterminate`
  from ordinary failures.
- `Result<T>` is `std::expected<T, Error>`. Fallible library operations return
  `Result<T>` rather than a bare `bool`; structured error codes are available
  without parsing text.

### 2.2 Platform and capabilities

- `Platform`, `Architecture`, and `Abi` are independent concepts:
  `platform::Current()`, `platform::CurrentArchitecture()`,
  `platform::CurrentAbi()`, and `platform::IsSupportedBuildConfiguration()`.
- `platform::Capabilities()` reports the backend compiled into this build.
  A caller that checks a capability before using a feature never receives a
  placeholder implementation.
- Opt-in unsupported configurations report `Capability::None`; their memory,
  decoder, relocation, thread-coordination, breakpoint and hook backends fail
  with structured capability/configuration errors.

### 2.3 Hooks (`Hook.hpp`)

- `HookBuilder` is Safe by default. Selectors configure `.patch_with_cold()`,
  `.jump_with_inline()`, `.source(...)` (typed function pointer/reference or
  raw address with an explicit signature type), `.target(...)`, and optional
  `.unsafe()`. The builder is move-only.
- `CreateFunctionHook(callable)` accepts function pointers, non-capturing
  callables, capturing lambdas/closures (including move-only capturing
  callables owned by the hook), and `HookContext<Fn>` callbacks. Signature
  compatibility is checked at compile time for typed sources. Owning dispatch
  supports arithmetic, enum and pointer arguments/returns and at most 12
  arguments.
- `CreateCodeHook(callback)` accepts a `void(CodeBuilder&)` emitter. The
  callback is invoked during two-pass emission; a throw fails the build without
  unwinding into generated code. Safe mode validates terminal flow, stack
  balance, callee-saved register discipline and other ABI/clobber rules;
  `.unsafe()` skips ABI/clobber rules while keeping structural checks.
- `CreateRegisterHook(callback)` accepts a callback over typed saved-context
  views. Const parameters give a read-only callback; non-const parameters give
  a mutable callback. `rsp`/`rip` remain read-only.
- `HookId` is the target address as `std::uintptr_t`; `0` is invalid. There is
  no handle and no destructor-based cleanup. `build()` returns
  `Result<HookId>`, validates and reserves without patching the target.
  `EnableHook`, `DisableHook`, `RemoveHook`, `EnableAll`, and `DisableAll`
  manage the runtime-instance hook table. `EnableAll`/`DisableAll` run in
  ascending `HookId` order, skip hooks already in the requested state, keep
  prior successes, return the first error, and stop immediately on an
  indeterminate outcome; batches are not atomic.
- `GetOriginal<Fn>(id)` returns a checked non-owning trampoline view and is
  callable while the hook is prepared, enabled, or disabled. `HookContext<Fn>`
  is a borrowed dispatch view valid only inside its callback; `call_original()`
  invokes the relocated original and continuation.
- Lifecycle error mapping: `0` or quarantined → `HookInvalid`; unknown →
  `HookNotFound`; already-enabled single → `HookAlreadyEnabled`; not-enabled
  single → `HookNotEnabled`. Removal that cannot prove in-flight drain reports
  `ReclamationDeferred` and retains ownership until a later retry.

### 2.4 Generated code (`CodeBuilder.hpp`)

- `CodeBuilder` is a public, non-copyable, non-movable AsmJit x86 assembler
  facade. AsmJit is therefore a public installed dependency (see
  [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
- Helpers expose `emit_relocated_code()`, `emit_call_original()`,
  `emit_jmp_to_original()`, `emit_jmp_absolute(address)`, `error()`,
  `relocated_emitted()`, and `current_offset()`. The registry runs final
  validation before publication; unvalidated code is never committed.

### 2.5 Register context (`RegisterContext.hpp`)

One canonical x64 saved context contains all 16 GPR slots, `rflags`, `rip`,
and `xmm0`–`xmm5`. Public proxies are views over that saved context, never
live registers:

- All 16 GPRs are saved and mutable except `rsp`, which is read-only.
- `rflags` is saved and mutable through `FlagsProxy`; `rip` is read-only.
- `xmm0`–`xmm5` are saved and mutable. `xmm6`–`xmm15`, YMM/ZMM, MXCSR and
  x87 state are **not** offered or preserved by this contract.

### 2.6 Breakpoints (`Breakpoint.hpp`)

- `BreakpointBuilder` mirrors hook lifecycle rules but uses a separate
  `BreakpointId` (site address; `0` invalid, no generation tag).
  `build()` validates and reserves without touching the site or debug
  registers; arming happens in `EnableBreakpoint`.
- Software trigger (default): one `0xCC` byte at the site, a process VEH that
  claims only registered armed sites, and a trampoline that executes the
  relocated original instruction(s) and returns to the continuation. Only the
  first byte is displaced; sites whose first instruction cannot be relocated
  are rejected. Unrelated exceptions and unregistered `0xCC` bytes are
  forwarded untouched.
- Hardware trigger: per-thread x64 debug registers, no byte modification and
  no trampoline. `BreakpointType::Execute` uses size 1; `Write`/`ReadWrite`
  use naturally aligned sizes 1/2/4/8 (default 1). `ThreadScope::CurrentThread`
  is the only supported scope and must be stated explicitly;
  `ThreadScope::AllThreads` fails with `BreakpointScopeUnsupported`. Each
  thread has four debug slots; a fifth armed site fails with
  `BreakpointSlotExhausted`.
- `EnableBreakpoint` arms on the calling thread and captures its owner handle.
  `DisableBreakpoint`/`RemoveBreakpoint` may be called from any thread and
  handle an exited owner gracefully. Removal reclaims only after handler
  quiescence (and, for software breakpoints, trampoline-range coordination);
  otherwise it reports `ReclamationDeferred`.
- No process-wide hardware-breakpoint coverage, new-thread inheritance, or
  preservation of foreign debug-register state is claimed. Unsafe
  breakpoint requests are rejected.

## 3. Capability matrix (Windows x64)

| Capability | Advertised | State / boundary |
|---|---|---|
| `QueryMemory`, `ChangeProtection`, `ExecutableAllocation`, `NearAllocation`, `FlushInstructionCache` | Yes | Win32 x64 memory backend |
| `InstructionDecoding` | Yes | Zydis x64 backend, project-owned metadata |
| `InstructionRelocation` | Yes | x64 relocation and trampoline construction; unsupported patterns rejected |
| `InlineColdPatch` | Yes | Safe coldpatch inline jump is the supported patch strategy |
| `ThreadCoordination` | Yes | Windows x64 coordinator; may refuse; residual races documented |
| `FunctionHook` | Yes | Direct/owned/`HookContext` targets; Safe mode |
| `GeneratedCode` | Yes | AsmJit `CodeBuilder`; Safe default, explicit Unsafe opt-in |
| `RegisterContext` | Yes | Entry-boundary saved context; GPR/flags/xmm0–xmm5 subset |
| `SoftwareBreakpoint` | Yes | `0xCC` + process VEH + execute-and-return trampoline |
| `HardwareBreakpoint` | Yes | x64 DR0–DR3/DR7, `CurrentThread` only |
| `PageTrapPatching` | **No** | ADR-0013 machinery exists internally but remains gated; `patch_with_page_trap()` / `patch_with_hotpatch()` build requests fail explicitly |
| `InlineHotPatch` | **No** | Deprecated alias value `0`; old patch-above layout is not supported |
| `MidHook` | **No** | True mid-function instruction-site hooks are deferred; register hooks are entry-boundary only |
| Foreign-hook interoperability | **No** | Stage 12 withdrawn; ADR-0009 rejected; no adapters/chaining/`call_next()` |

On opt-in unsupported configurations the mask is `Capability::None`.

## 4. Lifecycle and thread-safety contract

- The runtime-instance hook table is the unit of ownership and batch
  coordination. Independent static copies inside one process do not coordinate
  duplicate builds or batch operations; no cross-copy guarantee is claimed.
- Concurrent callers and lifecycle operations are supported within the
  documented thread-coordination rules. Coordination may refuse with
  `ThreadCoordinationFailed`; callers must treat that as a normal structured
  outcome, not retry indefinitely.
- Hook and breakpoint callbacks must not throw across generated/detour
  boundaries. A throwing function/register callback terminates (`std::terminate`)
  at runtime; a throwing code-emission callback fails the build.
- Callback state is owned by the hook until reclamation. `HookContext<Fn>`,
  `GetOriginal<Fn>`, and register/breakpoint views are borrowed and must not
  outlive their documented scope. There is no automatic cleanup: callers must
  call `RemoveHook`/`RemoveBreakpoint` for every registration, including before
  unloading code that contains a target or site.
- `HookId` and `BreakpointId` have no generation tag. Reusing a stale ID after
  removal is the caller's responsibility (ABA/stale-ID behavior is documented
  and tested but not prevented).
- `Error`'s message is a non-owning `std::string_view`; the source text must
  outlive the error. `Error::ToString()` and `Version::ToString()` allocate and
  are diagnostic helpers, not hot-path API.

## 5. Versioning, packaging, and ABI notes

- Project/package version is declared once, in `CMakeLists.txt`
  (`project(VeilHook VERSION x.y.z)`); a release bump edits that line only.
  `VeilHook/Config.hpp` (`kVersion*`), `VeilHookConfigVersion.cmake`, and CPack
  archive names are all generated from it. `RuntimeVersion()` reports the
  linked binary version; `CheckVersionCompatibility()` is true only when the
  runtime and header versions are exactly equal (always true for a static
  build).
- CMake package `find_package(VeilHook CONFIG)` exports `VeilHook::VeilHook`
  and `VeilHook::VeilHookConfig`-equivalent config interface targets; the
  package version file uses `SameMajorVersion` compatibility for CMake
  `find_package` resolution. Shared builds link against `VeilHook.dll` and
  import library; static consumers link installed Zydis and AsmJit artifacts
  as declared by `VeilHookConfig.cmake`.
- Public symbols are marked `VEILHOOK_API`; shared builds export them and the
  export/import test compiles against the DLL. Inline template functions call
  exported `detail::` entry points (`GetOriginalEntry`, `BuildHook`,
  `BuildBreakpoint`); these are required ABI shims, not public extension
  points.
- Known ABI hygiene note: the shared DLL also exports internal implementation
  symbols because in-tree tests link against the shared library and include
  internal headers. These symbols are not installed, not documented API, and
  unsupported for consumers. See
  [`docs/implementation/v1.0-api-abi-review.md`](docs/implementation/v1.0-api-abi-review.md).
- Public headers contain no Zydis types (Zydis is linked privately and appears
  only in its own translation unit), but AsmJit types are part of the public
  `CodeBuilder` inheritance and are installed for that reason.

## 6. Explicitly unsupported cases

The following are rejected with structured errors or are compile-time errors,
never silently downgraded: other platforms/architectures/non-MSVC ABIs;
`patch_with_page_trap()`/`patch_with_hotpatch()` while gated; `MidHook`/true
mid-function sites; `ThreadScope::AllThreads` hardware breakpoints; unsafe
function/register/breakpoint requests; unsupported instructions or relocation
patterns (including pre-existing unexpected target patches and `0xCC` sites);
unaligned/invalid hardware breakpoint widths; duplicate/overlapping sites;
cross-runtime-instance duplicate-hook coordination; and foreign-hook chaining.
See the [release-readiness report](docs/implementation/release-readiness-v1.0.md)
for the complete known-limitations list and PRD §16 decisions still open.

## 7. Supported configuration

| | |
|---|---|
| OS | Windows x64 user-mode, in-process |
| Language | C++23 |
| Toolchains | MSVC and clang-cl (both verified locally and in hosted Windows x64 CI) |
| Shared / static | Both; the shared build adds the export/import test |
| Sanitizer | MSVC/clang-cl AddressSanitizer (`msvc-x64-asan`) |

Any other platform, architecture or compiler is a **hard configure error**, not
a build that quietly produces a library nobody tested. See
[`docs/architecture/overview.md`](docs/architecture/overview.md).

## 8. Building and testing

Run from a developer environment (`vcvars64.bat`), because the presets use
Ninja with the MSVC toolset:

```powershell
cmake --preset msvc-x64-debug
cmake --build --preset msvc-x64-debug
ctest --preset msvc-x64-debug
```

Presets: `msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`,
`clang-cl-x64-debug`, `msvc-x64-asan`. The top-level build also compiles and
runs the examples and benchmark tool by default; disable them with
`-DVEILHOOK_BUILD_EXAMPLES=OFF` / `-DVEILHOOK_BUILD_BENCHMARKS=OFF`.

No dependency manager or toolchain file is required, and no dependency source is
vendored in this repository. CMake builds every dependency itself: the pinned
upstream archives are fetched with `FetchContent` and verified by SHA-256 —
Zydis 5.0.0 (upstream `master` commit), Zycore 1.5.2, and AsmJit 1.25.0 from
`mikay1337/asmjit` (with the repository patch that keeps the public
`CodeBuilder` inheritable). No `find_package` is used: the library always links
the revision this repository pins, so an installed copy cannot change the build.
An embedding project that already provides the `Zydis::Zydis` or
`asmjit::asmjit` target keeps its own copy. Zydis is linked PRIVATE;
AsmJit is a PUBLIC installed dependency because the public `CodeBuilder`
derives from `asmjit::x86::Assembler`. Test-only Snitch v1.3.2 is fetched only
for the test suite and is not installed. See
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## 9. Installing and packaging

```powershell
cmake --install out/build/msvc-x64-release --prefix out/install/msvc-x64-release
cpack --config out/build/msvc-x64-release/CPackConfig.cmake
```

CPack produces `VeilHook-<version>-windows-x64-<static|shared>-<buildtype>.zip`
(version taken from the CMake project version)
containing the library, public headers (including generated `Config.hpp`),
CMake package files, installed dependency artifacts, Markdown documentation,
`LICENSE`, and `THIRD_PARTY_NOTICES.md`. An out-of-tree consumer can use
`find_package(VeilHook CONFIG REQUIRED)` and link `VeilHook::VeilHook`; CTest's
`installed_consumer` covers both static and shared installs.

## 10. Examples and benchmarks

The eight examples under [`examples/`](examples/) are built and run by CTest in
CI: basic replacement, capturing lambda, `HookContext` with `call_original()`,
`GetOriginal` bypass, safe failure handling, explicit Unsafe generated code,
register-context inspection/modification, and lifecycle/batch operations.

```powershell
out/build/msvc-x64-release/bin/veilhook_benchmarks.exe --json out/benchmark.json --text out/benchmark.txt
```

The benchmark is report-only. Every report records CPU, OS/build, compiler,
build settings, hook configuration, measurement method, iterations, baseline
and summary statistics. See the
[Stage 13 report](docs/implementation/stage-reports/stage-13.md) for the
recorded local Release run.

## Documentation

- [`docs/PRD.md`](docs/PRD.md) — product requirements, the source of truth.
- [`docs/architecture/public-api.md`](docs/architecture/public-api.md) — public surface, capability matrix, and API/ABI notes (authoritative contract).
- [`docs/architecture/overview.md`](docs/architecture/overview.md) — layering and boundaries.
- [`docs/architecture/safety-model.md`](docs/architecture/safety-model.md) — Safe/Unsafe boundaries and concurrency rules.
- [`docs/architecture/testing-strategy.md`](docs/architecture/testing-strategy.md) — test layers, stress/fuzz determinism, and CI evidence.
- [`docs/adr/`](docs/adr/) — decision records with explicit status (`Accepted`
  only after owner review; everything unapproved is `Proposed`).
- [`docs/implementation/roadmap.md`](docs/implementation/roadmap.md) — staged plan and acceptance criteria.
- [`docs/implementation/stage-reports/`](docs/implementation/stage-reports/) — per-stage evidence.
- [`docs/implementation/release-readiness-v1.0.md`](docs/implementation/release-readiness-v1.0.md) — release gate, limitations, and owner review.
- [`docs/implementation/v1.0-api-abi-review.md`](docs/implementation/v1.0-api-abi-review.md) — v1.0 API/ABI review.
- [`docs/releases/v1.1.0.md`](docs/releases/v1.1.0.md) - v1.1.0 release notes, publication status, and artifacts.
- [`docs/releases/v1.0.1.md`](docs/releases/v1.0.1.md) - v1.0.1 release notes, publication status, and artifacts.
- [`docs/releases/v1.0.0.md`](docs/releases/v1.0.0.md) - v1.0.0 release notes, publication status, and artifacts.
- [`docs/releases/v1.0.0-approval.md`](docs/releases/v1.0.0-approval.md) - owner approval and release authorization record.

## License

VeilHook is distributed under the MIT License; see [`LICENSE`](LICENSE) and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

When this README and the PRD disagree, the PRD wins.
