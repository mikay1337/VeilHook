# VeilHook — Implementation Roadmap

Status legend: `[ ]` not started, `[~]` in progress, `[x]` done and verified.
A stage is only `[x]` when its acceptance criteria are met **and** a stage
report exists under `docs/implementation/stage-reports/`.

The sequence is mandatory by default (PRD §12). The owner may reorder it after
reviewing dependencies and evidence.

---

## Stage 0 — Repository and engineering foundation

Status: `[~]` complete and green locally; audited 2026-12-16. The first hosted
CI run executed (run `49655502144`, `v2` @ `4194bab`): 7 of 9 jobs passed, the
two gate jobs failed. The CI acceptance criterion remains `[~]` until a hosted
re-run is fully green (report risk R1). Stage 1 must not start until this is
signed off.

- [x] CMake project, C++23 configuration
- [x] Compiler/platform/architecture detection and gate
- [x] Public export macros and versioning
- [x] Warning policy
- [x] Snitch test setup
- [x] Error/result foundation
- [x] Platform capability model
- [x] Header self-containment checks
- [x] CI for Windows x64 (workflow written; run `49655502144` on `v2` @ `4194bab`
      passed the 5 build presets, `clang-format` and `clang-tidy`; `gate` and
      `gate-x86` failed on the GitHub `pwsh` wrapper's `$LASTEXITCODE` and have a
      local fix awaiting commit/push and re-run)
- [x] vcpkg manifest with pinned baseline (empty dependency set: Stage 0 has no
      third-party runtime dependency, so the manifest locks nothing yet. It
      exists so that Stage 2's Zydis addition is a one-line change with a
      reproducible resolution.)
- [x] Documentation: PRD, architecture set, ADRs, roadmap

**Acceptance criteria** (PRD §12 Stage 0)

- [x] Clean configure/build/test on Windows x64.
- [x] No hook patching code.
- [x] Public headers compile independently.
- [~] CI reproduces the local build - hosted run `49655502144` (`v2` @ `4194bab`)
      passed 7 of 9 jobs; `gate` and `gate-x86` failed at the configure-must-fail
      step due to GitHub's `pwsh` wrapper exiting with the expected-failure
      `$LASTEXITCODE`. Stays `[~]` until a hosted re-run is green (Stage 0 report
      §14, risk R1).
- [x] Unsupported platforms fail clearly.

**Evidence:** [`docs/implementation/stage-reports/stage-0.md`](stage-reports/stage-0.md)

---

## Stage 1 — Memory and executable allocation primitives

- [ ] `MemoryOperations` interface: query, protect, restore
- [ ] Executable allocation and release
- [ ] Near-allocation API for x64 branch reachability
- [ ] Instruction-cache maintenance abstraction
- [ ] RAII wrappers for owned allocations and protection changes
- [ ] `Allocation` move-only handle, no default constructor traps

**Acceptance criteria**

- [ ] All memory operations behind platform interfaces.
- [ ] Failure paths restore prior protection.
- [ ] Leak and ownership tests pass.
- [ ] Region boundary, unmapped address, and alignment tests pass.

---

## Stage 2 — x64 instruction decoding and analysis

- [ ] Zydis adapter behind an architecture-independent decoder interface
- [ ] Instruction length, operand metadata, branch classification
- [ ] RIP-relative operand detection
- [ ] Instruction-boundary analysis
- [ ] Explicit unsupported-instruction classification
- [ ] vcpkg manifest with pinned Zydis

**Acceptance criteria**

- [ ] Decoder never reads beyond supplied buffer bounds.
- [ ] Unsupported instructions are explicit, never silently copied.
- [ ] Curated corpus and fuzz tests pass.

---

## Stage 3 — x64 relocation and trampoline construction

- [ ] Relocate displaced instructions
- [ ] Rewrite relative branches and calls
- [ ] Rewrite RIP-relative operands or reject them
- [ ] Handle internal branches within the displaced block
- [ ] Append correct continuation transfer
- [ ] Allocate trampoline/relay within reachability constraints
- [ ] Validate generated code before publication

**Acceptance criteria**

- [ ] Relocation emits a validated trampoline or a precise failure.
- [ ] Byte-exact unit tests and execution tests on controlled functions pass.
- [ ] Trampoline lifetime is tested independently of patch activation.

---

## Stage 4 — Patch transaction and thread coordination prototype

- [ ] Patch plan representation
- [ ] Snapshot and revalidation
- [ ] Thread coordination design for Windows x64
- [ ] Safe commit and rollback
- [ ] Instruction-cache maintenance
- [ ] Failure injection at every transaction phase

**Acceptance criteria**

- [ ] Safety assumptions written down and reviewed.
- [ ] Safe mode rejects uncoordinatable conditions.
- [ ] Rollback outcomes distinguishable, including indeterminate state.

---

## Stage 5 — First Safe inline function hook

- [ ] `HookBuilder` minimal implementation
- [ ] Typed function source
- [ ] `CreateFunctionHook` for function pointers and non-capturing callables
- [ ] Coldpatch + inline jump only
- [ ] Build prepares a disabled hook
- [ ] enable/disable/reset lifecycle
- [ ] Original trampoline call

**Acceptance criteria**

- [ ] One Safe inline function hook works on the documented subset.
- [ ] No activation during build.
- [ ] Lifecycle does not release in-use resources.

---

## Stage 6 — Capturing lambda, HookContext, and VeilHook multihook

- [ ] Capturing lambda ownership
- [ ] `HookContext<Fn>`
- [ ] `call_next()` / `call_original()`
- [ ] `request_disable_self()`
- [ ] Same-address dispatcher/registry
- [ ] Deterministic chain ordering

**Acceptance criteria**

- [ ] Same-address hooks never overwrite the dispatcher patch.
- [ ] Ordering and continuation semantics are deterministic.
- [ ] Multihook stress tests pass.

---

## Stage 7 — Safe hotpatch strategy

- [ ] Detect and validate hotpatch-compatible layouts
- [ ] Hotpatch transaction for proven layouts only
- [ ] Coldpatch remains an independent path

**Acceptance criteria**

- [ ] Hotpatch is never selected for an unverified layout.
- [ ] `patch_with_hotpatch()` fails clearly when preconditions are absent.

---

## Stage 8 — CodeHook and CodeBuilder x64

- [ ] `CreateCodeHook`
- [ ] Mutable x64 `CodeBuilder` facade
- [ ] AsmJit x64 backend integration
- [ ] Relocated-code and continuation emission
- [ ] Terminal-flow validation

**Acceptance criteria**

- [ ] Generated code validated and executable for the documented subset.
- [ ] No patch can be committed before code generation validates.

---

## Stage 9 — RegisterHook and initial MidHook

- [ ] x64 saved-context representation
- [ ] Read-only and mutable register hooks
- [ ] Typed register views for x64 GPRs
- [ ] Instruction-site / mid-hook mode
- [ ] Resume semantics

**Acceptance criteria**

- [ ] Register views map to saved context, not live registers.
- [ ] Read-only callbacks cannot mutate.
- [ ] MidHook resumes at a correct instruction boundary.

---

## Stage 10 — Software breakpoint

- [ ] Windows x64 software breakpoint trigger
- [ ] Exception/VEH integration policy
- [ ] Original instruction handling and resume
- [ ] Safe registration/removal

**Acceptance criteria**

- [ ] Unrelated exceptions are not swallowed.
- [ ] Removal does not free state referenced in flight.

---

## Stage 11 — Hardware breakpoint

- [ ] Debug-register breakpoint types
- [ ] Per-thread management and documented scope
- [ ] Slot allocation policy

**Acceptance criteria**

- [ ] Only OS-supported modes are exposed.
- [ ] Thread scope is explicit.
- [ ] Exhaustion returns a useful error.

---

## Stage 12 — Foreign hook detection and adapters

- [ ] Foreign patch classification framework
- [ ] MinHook adapter prototype
- [ ] PolyHook adapter prototype
- [ ] Capability levels and version matrix
- [ ] User-supplied continuation path in Unsafe mode

**Acceptance criteria**

- [ ] Safe mode rejects unknown or non-chainable foreign hooks.
- [ ] No adapter claims support without integration tests.

---

## Stage 13 — Hardening and Windows x64 first release

- [ ] Full test suite stabilization
- [ ] Stress and fuzz testing
- [ ] Static analysis and supported sanitizers
- [ ] Benchmarks with documented hardware
- [ ] Documentation and examples
- [ ] ABI/API review
- [ ] Release packaging

**Acceptance criteria**

- [ ] All prior stage criteria pass.
- [ ] No known critical memory-safety, race, or lifecycle defect.
- [ ] Examples compile and run in CI.
- [ ] Release-readiness report reviewed before tagging.

---

## Later port stages

Windows x86, Windows ARM64, Linux x64, Linux x86, Linux ARM64, Android ARM64,
Android ARM32, macOS x64, macOS ARM64. Each port repeats decoder, relocation,
memory, thread, breakpoint, ABI, CI, and stress work. API compatibility alone is
not platform support.
