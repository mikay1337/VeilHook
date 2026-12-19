# VeilHook — Implementation Roadmap

Status legend: `[ ]` not started, `[~]` in progress, `[x]` done and verified.
A stage is only `[x]` when its acceptance criteria are met **and** a stage
report exists under `docs/implementation/stage-reports/`.

The sequence is mandatory by default (PRD §12). The owner may reorder it after
reviewing dependencies and evidence.

---

## Stage 0 — Repository and engineering foundation

Status: `[x]` complete and signed off by owner (2026-12-17); all acceptance
criteria verified locally and on hosted CI (run `49660554151`, `v2` @ `4414e54`,
9 of 9 jobs passed). The earlier hosted run `49655502144` failed the two gate
jobs; the cause was fixed in `4414e54`. Stage 0 ADRs (`0001`, `0002`, `0011`)
are `Accepted`, and R2/R3/naming follow-ups are resolved. Ready for Stage 1.

- [x] CMake project, C++23 configuration
- [x] Compiler/platform/architecture detection and gate
- [x] Public export macros and versioning
- [x] Warning policy
- [x] Snitch test setup
- [x] Error/result foundation
- [x] Platform capability model
- [x] Header self-containment checks
- [x] CI for Windows x64 (hosted run `49660554151` on `v2` @ `4414e54`: 9 of 9
      jobs passed — 5 build presets, `clang-format`, `clang-tidy`, `gate`,
      `gate-x86`; earlier run `49655502144` failed the two gate jobs, fixed in
      `4414e54`)
- [x] Dependency policy established (Stage 0 has no third-party runtime
      dependency; Stage 2 resolves pinned static Zydis 4.1.1 / Zycore 1.5.1
      from validated local sources or SHA-256 verified FetchContent archives).
- [x] Documentation: PRD, architecture set, ADRs, roadmap

**Acceptance criteria** (PRD §12 Stage 0)

- [x] Clean configure/build/test on Windows x64.
- [x] No hook patching code.
- [x] Public headers compile independently.
- [x] CI reproduces the local build - hosted run `49660554151` (`v2` @ `4414e54`)
      passed all 9 jobs on `windows-2022`: the 5 build presets, `clang-format`,
      `clang-tidy`, `gate`, `gate-x86` (Stage 0 report §14.3; risk R1 resolved).
- [x] Unsupported platforms fail clearly.

**Evidence:** [`docs/implementation/stage-reports/stage-0.md`](stage-reports/stage-0.md)

---

## Stage 1 — Memory and executable allocation primitives

Status: `[x]` complete and signed off by owner (2026-12-17); all acceptance
criteria verified locally and on hosted CI (run `49970846478`, `v2` @ `ae8e938`,
9 of 9 jobs passed). ADR-0003 is `Accepted` (`Owner approval: approved
(2026-12-17)`). Ready for Stage 2.

- [x] `MemoryOperations` interface: query, protect, restore
- [x] Executable allocation and release
- [x] Near-allocation API for x64 branch reachability
- [x] Instruction-cache maintenance abstraction
- [x] RAII wrappers for owned allocations and protection changes
- [x] `Allocation` move-only handle, no default constructor traps

**Acceptance criteria**

- [x] All memory operations behind platform interfaces.
- [x] Failure paths restore prior protection.
- [x] Leak and ownership tests pass.
- [x] Region boundary, unmapped address, and alignment tests pass.

**Evidence:** [`docs/implementation/stage-reports/stage-1.md`](stage-reports/stage-1.md)

---

## Stage 2 — x64 instruction decoding and analysis

Status: `[x]` complete and signed off by owner (2026-12-17); all acceptance
criteria verified locally across all five presets with format, tidy,
dependency-policy, install and consumer checks green. ADR-0004 is `Accepted`
(`Owner approval: approved (2026-12-17)`). Hosted CI has not run because
Stage 2 has not been pushed. Ready for Stage 3.

- [x] Zydis adapter behind an architecture-independent decoder interface
- [x] Instruction length, operand metadata, branch classification
- [x] RIP-relative operand detection
- [x] Instruction-boundary analysis
- [x] Explicit unsupported-instruction classification
- [x] Pinned static Zydis 4.1.1 / Zycore 1.5.1 resolution (validated local
      source or SHA-256 verified FetchContent archives; no package manager)

**Acceptance criteria**

- [x] Decoder never reads beyond supplied buffer bounds.
- [x] Unsupported instructions are explicit, never silently copied.
- [x] Curated corpus and fuzz tests pass.

**Evidence:** [`docs/implementation/stage-reports/stage-2.md`](stage-reports/stage-2.md)

---

## Stage 3 - x64 relocation and trampoline construction

Status: `[~]` implementation complete; hosted CI passed
([run 50114425495](https://github.com/mikay1337/VeilHook/actions/runs/50114425495),
2026-12-17); owner review pending. All local preset, format, tidy and install
checks pass; no patching or hooking work was started.

- [x] Relocate displaced instructions
- [x] Rewrite relative branches and calls
- [x] Rewrite RIP-relative operands or reject them
- [x] Handle internal branches within the displaced block
- [x] Append correct continuation transfer
- [x] Allocate trampoline/relay within reachability constraints
- [x] Validate generated code before publication

**Acceptance criteria**

- [x] Relocation emits a validated trampoline or a precise failure.
- [x] Byte-exact unit tests and execution tests on controlled functions pass.
- [x] Trampoline lifetime is tested independently of patch activation.

**Evidence:** [`docs/implementation/stage-reports/stage-3.md`](stage-reports/stage-3.md)

---

## Stage 4 — Patch transaction and thread coordination prototype

Status: `[x]` complete and signed off by owner (2026-12-18). ADR-0005/0006
are **Accepted** (`Owner approval: approved (2026-12-18)`). Safety
assumptions are written down in
[`docs/architecture/patch-transaction.md`](../architecture/patch-transaction.md);
thread-creation races, loader-lock deadlock hazards, commit atomicity and
coordination time bounding are documented limitations carried to Stage 5+.
All five local presets, format and tidy checks pass. Hosted CI run
`50142298572` on `v2` @ `a8757a5` (implementation `8151d10` plus the
`clang-cl` cast fix) was still running its `clang-tidy` job at approval
time — the other eight jobs had passed; its final conclusion is recorded
in the Stage 4 report (§7). Ready for Stage 5.

- [x] Patch plan representation
- [x] Snapshot and revalidation
- [x] Thread coordination design for Windows x64
- [x] Safe commit and rollback
- [x] Instruction-cache maintenance
- [x] Failure injection at every transaction phase

**Acceptance criteria**

- [x] Safety assumptions written down and reviewed.
- [x] Safe mode rejects uncoordinatable conditions.
- [x] Rollback outcomes distinguishable, including indeterminate state.

**Evidence:** [`docs/implementation/stage-reports/stage-4.md`](stage-reports/stage-4.md)

---

## Stage 5 — First Safe inline function hook

- [x] `HookBuilder` minimal implementation
- [x] Typed function source
- [x] `CreateFunctionHook` for function pointers and non-capturing callables
- [x] Coldpatch + inline jump only
- [x] `HookId` (`std::uintptr_t`) and documented runtime-instance hook table
- [x] Build prepares a disabled hook entry and returns `Result<HookId>` without activation; same-address duplicates fail with `HookAlreadyExists`
- [x] `EnableHook`/`DisableHook`/`RemoveHook` lifecycle
- [x] Deterministic `EnableAll`/`DisableAll` batch operations
- [x] `GetOriginal<Fn>(id)` typed trampoline view and original trampoline call

**Acceptance criteria**

- [x] One Safe inline function hook works on the documented subset.
- [x] No activation during build.
- [x] A same-address second build in the same runtime instance is refused with `HookAlreadyExists` and never overwrites the existing owner.
- [x] HookId lifecycle, batch operations, and removal/reclamation do not release in-use resources.
- [x] Stale-ID/ABA behavior and runtime-instance hook-table scope are documented.

Status: `[x]` complete and signed off by owner (2026-12-18). ADR-0008/0012 are
**Accepted** (`Owner approval: approved (2026-12-18)`); hosted CI run
`50178168099` on `acd9cae` passed all nine jobs.
Implemented (commit `acd9cae`): `include/VeilHook/Hook.hpp`
(builder, `HookId`, `OriginalView<Fn>`, lifecycle, `GetOriginal<Fn>`),
`src/hook/HookRegistry.{hpp,cpp}` (per-instance registry, detached detour stub,
Stage 4 transaction wiring), `Capability::FunctionHook` advertised on the
supported configuration, and `tests/test_hook.cpp` (11 cases: build-without-
activation, duplicate refusal incl. concurrent single-winner, enable/disable/
remove byte restoration, `GetOriginal` in prepared/enabled/disabled states,
batch order, verified-rollback reservation release, error mapping, hotpatch/
unsafe rejection, capability). Verified locally: all five presets build and
pass `ctest` (16–17 suites), `clang-format` clean, `clang-tidy` (CI invocation)
clean; hosted CI run `50178168099` passed all nine jobs. Deferred, as documented: capturing
lambdas / `HookContext<Fn>` (Stage 6), hotpatch (Stage 7), deferred-reclamation
completion/retry API, and batch failing-`HookId` reporting in `Error`.

**Evidence:** [`docs/implementation/stage-reports/stage-5.md`](stage-reports/stage-5.md)

---

## Stage 6 — Capturing lambda, HookContext, and single-hook callback lifetime

Status: `[x]` complete and signed off by owner (2026-12-18). ADR-0008 and
ADR-0012 are **Accepted** (owner approval 2026-12-18). Implemented
(`6972266`, pushed with the Stage 5 sign-off `cbf36ae`); hosted CI run
`50192567321` on `6972266` passed all nine jobs (see the Stage 6 report §7).

- [x] Capturing lambda ownership
- [x] `HookContext<Fn>` with `call_original()` (no `call_next()`; no chains)
- [x] In-flight callback and trampoline lifetime across callback-bound paths (no self-disable API: lifecycle transactions never run on a dispatching thread; `RemoveHook` defers via `ReclamationDeferred` while in flight, caller retries)

**Acceptance criteria**

- [x] Duplicate same-address rejection holds under concurrent callback/lifecycle stress and never overwrites the existing patch.
- [x] Original-call semantics are deterministic for the single hook.
- [x] In-flight callbacks retain valid callback and trampoline state.
- [x] Single-hook stress tests pass.

**Evidence:** [`docs/implementation/stage-reports/stage-6.md`](stage-reports/stage-6.md)

---

## Stage 7 — Safe hotpatch strategy

Status: `[x]` complete and signed off by owner (2026-12-18). ADR-0013 is
**Accepted** (`Owner approval: approved (2026-12-18)`); the strategy is the
PAGE_READWRITE + VEH page-trap (`PatchKind::PageTrap`), still gated at the
public surface (`Capability::PageTrapPatching` not advertised).
Implemented (commits `463321f`, `a044fbb`, `d934077`, `1b47179`):
`src/patch/PageTrap.{hpp,cpp}` (page registry, protection manager,
epoch/waiter reclamation), `src/platform/windows/Win32PageTrap.cpp` (VEH
handler, TLS-parked execution gate), `BuildPageTrapPlan` + transaction
integration (arm before revalidate, resolve before publish), deprecated
`patch_with_hotpatch()` alias for `patch_with_page_trap()`. Verified:
all five presets build and pass `ctest` (18–19 suites), Stage 7 suite
14 cases / 284 assertions, `clang-format` clean, `clang-tidy` clean
locally. Hosted CI run `50289579817` on `d934077` passed all five
presets, clang-format, and both negative-gate jobs; its clang-tidy job
failed on one readability finding fixed in `1b47179` — hosted rerun
pending. Deferred: public exposure of the strategy, handler unload
lifecycle, multi-runtime VEH ownership, thread churn (see the Stage 7
report §6). Coldpatch remains an independent path.

- [x] Detect and validate hotpatch-compatible layouts
- [x] Hotpatch transaction for proven layouts only
- [x] Coldpatch remains an independent path

**Acceptance criteria**

- [x] Hotpatch is never selected for an unverified layout.
- [x] `patch_with_hotpatch()` fails clearly when preconditions are absent.

**Evidence:** [`docs/implementation/stage-reports/stage-7.md`](stage-reports/stage-7.md)

---

## Stage 8 — CodeHook and CodeBuilder x64

Status: `[x]` complete and signed off by owner (2026-12-18). ADR-0015 is
**Accepted** (`Owner approval: approved (2026-12-18)`). The design
(`CodeBuilder` inherits `asmjit::x86::Assembler`; AsmJit public + installed; inline
`emit_relocated_code()`; CFG Structural Safe validation — terminal flow,
stack state, Safe-mode callee-saved discipline; register-clobber beyond
callee-saved and flags tracking deferred). ADR-0014 (facade) is superseded.
Implemented on `v2` (`7cf1ede`, `209a5d7`, `8b5cb09`):
`include/VeilHook/CodeBuilder.hpp` (inherited Assembler, four helpers,
`CreateCodeHook`), `src/codegen/AsmJitCodeBuilder.cpp` + `CodeBuilderPass.hpp`
(two-pass emission), inline relocation mode in the Stage 3 planner,
`ValidateCodeHookBuffer` (CFG stream validator), registry `GeneratedCode`
dispatch, `Capability::GeneratedCode` advertised.
Verified: all five presets build and pass `ctest` (19–20 suites) locally
and on hosted CI run `50330413847` (9/9 jobs incl. clang-format,
clang-tidy, gate, gate-x86), Stage 8 suite 11 cases / 343 assertions.
Deferred: clobber/flags tracking beyond callee-saved writes, public
`PageTrapPatching` exposure (ADR-0013 §8 gaps).

- [x] `CreateCodeHook`
- [x] Mutable x64 `CodeBuilder` (inherits the AsmJit Assembler)
- [x] AsmJit x64 backend integration
- [x] Relocated-code and continuation emission
- [x] Terminal-flow validation

**Acceptance criteria**

- [x] Generated code validated and executable for the documented subset.
- [x] No patch can be committed before code generation validates.

**Evidence:** [`docs/implementation/stage-reports/stage-8.md`](stage-reports/stage-8.md)

---

## Stage 9 — RegisterHook and initial MidHook

- [x] x64 saved-context representation
- [x] Read-only and mutable register hooks
- [x] Typed register views for x64 GPRs
- [x] Instruction-site / mid-hook mode (entry-boundary form, ADR-0016; true mid-function sites deferred, `Capability::MidHook` absent)
- [x] Resume semantics

**Acceptance criteria**

- [x] Register views map to saved context, not live registers.
- [x] Read-only callbacks cannot mutate.
- [x] MidHook resumes at a correct instruction boundary. (Entry-boundary: resume is the trampoline entry, whose first byte is the correctly relocated displaced block; the continuation is `target + displaced_size` by construction. True mid-function sites are a deferred follow-on — ADR-0016 §3.)

**Evidence:** [`docs/implementation/stage-reports/stage-9.md`](stage-reports/stage-9.md) — signed off by owner 2026-12-19; ADR-0016 Accepted; hosted CI run `50359031972` passed 9/9.

---

## Stage 10 — Software breakpoint

Status: `[x]` complete and signed off by owner (2026-12-19). ADR-0010 is
**Accepted** (owner selections: separate `BreakpointBuilder` +
`BreakpointId` API, trampoline execute-and-return, process VEH + single
`0xCC` trap). Implemented on `v2`: `include/VeilHook/Breakpoint.hpp`,
`src/breakpoint/BreakpointRegistry.{hpp,cpp}`,
`src/platform/windows/Win32SoftwareBreakpoint.cpp`,
`src/platform/UnsupportedSoftwareBreakpoint.cpp`, 903–909 error codes,
`Capability::SoftwareBreakpoint` advertised; `HardwareBreakpoint` and
`MidHook` remain absent. Verified: all five presets build and pass `ctest`
(21–22 suites), Stage 10 suite 11 cases / 267 assertions, `clang-format`
clean, `clang-tidy` (CI invocation) clean; hosted CI run `50375625074`
passed 9/9 on `v2` @ `82615d0`. Deferred: hardware breakpoints (Stage 11),
debugger arbitration beyond VEH chain order, unload/teardown lifecycle.

- [x] Windows x64 software breakpoint trigger
- [x] Exception/VEH integration policy
- [x] Original instruction handling and resume
- [x] Safe registration/removal

**Acceptance criteria**

- [x] Unrelated exceptions are not swallowed.
- [x] Removal does not free state referenced in flight.

**Evidence:** [`docs/implementation/stage-reports/stage-10.md`](stage-reports/stage-10.md) — signed off by owner 2026-12-19; ADR-0010 Accepted; hosted CI run `50375625074` passed 9/9.

---

## Stage 11 — Hardware breakpoint

Status: `[x]` complete and signed off by owner (2026-12-19). ADR-0010 is
**Accepted** (Stage 11 selections: `CurrentThread` only;
`build()` reserves without touching debug registers, `EnableBreakpoint` arms
the calling thread and captures the owner handle, `DisableBreakpoint`/
`RemoveBreakpoint` work from any thread and handle an exited owner; optional
`breakpoint_size` selector — data widths 1/2/4/8, default 1, naturally
aligned, Execute requires 1). Implemented on `v2`:
`include/VeilHook/Breakpoint.hpp`, `include/VeilHook/Hook.hpp`,
`src/breakpoint/HardwareBreakpointBackend.hpp`,
`src/breakpoint/BreakpointRegistry.{hpp,cpp}`,
`src/platform/windows/Win32HardwareBreakpoint.cpp`,
`src/platform/windows/Win32SoftwareBreakpoint.cpp`,
`src/platform/UnsupportedHardwareBreakpoint.cpp`, no new error codes, and
`Capability::HardwareBreakpoint` advertised on the supported configuration;
`Capability::MidHook` remains absent. Verified: all five presets build and
pass `ctest` (22–23 suites), Stage 11 suite 11 cases / 186 assertions,
`clang-format` clean, `clang-tidy` (CI invocation) clean; hosted CI run
`50387808507` passed 9/9 on `v2` @ `8224cd4`. Deferred:
`AllThreads`/process-wide hardware scope and new-thread registration policy,
foreign debug-register preservation/arbitration, unload/teardown lifecycle.

- [x] Debug-register breakpoint types
- [x] Per-thread management and documented scope
- [x] Slot allocation policy

**Acceptance criteria**

- [x] Only OS-supported modes are exposed.
- [x] Thread scope is explicit.
- [x] Exhaustion returns a useful error.

**Evidence:** [`docs/implementation/stage-reports/stage-11.md`](stage-reports/stage-11.md) — signed off by owner 2026-12-19; ADR-0010 Accepted; hosted CI run `50387808507` passed 9/9.

---

## Stage 12 — Withdrawn (foreign-hook interoperability removed)

Removed by owner decision on 2026-12-18 (ADR-0009 rejected). No foreign-hook
detection framework, MinHook/PolyHook adapters, chaining, capability levels,
version matrix, or Unsafe foreign continuation will be implemented. Generic
rejection of pre-existing/unexpected target patches is part of Stage 5 build
validation and Stage 4 transaction revalidation. Stage numbers after this
stage are unchanged.

---

## Stage 13 — Hardening and Windows x64 first release

Status: `[x]` complete — implementation, local verification, and hosted CI
passed; owner approved the release on 2026-12-19 and authorized tag `v1.0.0`
at commit `207b401` (ADR-0017). No new backend capability was added;
`Capability::MidHook`, `Capability::PageTrapPatching`, and
`Capability::InlineHotPatch` remain absent. Implemented on `v2` (`207b401`):
`tests/test_stage13_stress.cpp` (11 cases / 740 assertions mapping PRD §13.2
scenarios 1–4, 6–12), `tests/test_codebuilder_fuzz.cpp` (1 case / 46,166
assertions), `benchmarks/`, eight runnable examples in `examples/`, installed
consumer test `tests/consumer/`, `LICENSE` + `THIRD_PARTY_NOTICES.md` (MIT,
ADR-0017), CMake version `1.0.0` with install/CPack ZIP packaging, expanded
CI matrix artifacts/metadata, and refreshed architecture/API/ABI docs. All five
presets build and pass `ctest` locally (33/33; shared 34/34), `clang-format`
and `clang-tidy` are clean, the local full Release benchmark is recorded, and
static/shared CPack ZIPs contain the documented install tree, and hosted CI run
`50420267532` is green (9/9 jobs, 8 artifacts). The release-readiness report was
approved by the owner on 2026-12-19 and tag `v1.0.0` was authorized at commit
`207b401` (see [`releases/v1.0.0-approval.md`](../releases/v1.0.0-approval.md)
and [`releases/v1.0.0.md`](../releases/v1.0.0.md)). Stage 3 remains `[~]`
pending owner review (unchanged here; its acceptance criteria remain green in
the Stage 13 suite). PRD §16 open decisions other than the ADR-0017
license/packaging/benchmark decisions remain open.

- [x] Full test suite stabilization (five presets locally; hosted CI green)
- [x] Stress and fuzz testing
- [x] Static analysis and supported sanitizers
- [x] Benchmarks with documented hardware
- [x] Documentation and examples
- [x] ABI/API review
- [x] Release packaging

**Acceptance criteria**

- [x] All prior stage criteria pass (Stage 13 final suite; Stage 3 owner
      sign-off remains pending in this roadmap as before).
- [x] No known critical memory-safety, race, or lifecycle defect.
- [x] Examples compile and run in CI (registered as CTest on every preset;
      hosted CI run `50420267532` green).
- [x] Release-readiness report reviewed and approved before tagging
      (2026-12-19; tag `v1.0.0` authorized at `207b401`).

**Evidence:** [`docs/implementation/stage-reports/stage-13.md`](stage-reports/stage-13.md)
and [`docs/implementation/release-readiness-v1.0.md`](release-readiness-v1.0.md)

---

## Later port stages

Windows x86, Windows ARM64, Linux x64, Linux x86, Linux ARM64, Android ARM64,
Android ARM32, macOS x64, macOS ARM64. Each port repeats decoder, relocation,
memory, thread, breakpoint, ABI, CI, and stress work. API compatibility alone is
not platform support.
