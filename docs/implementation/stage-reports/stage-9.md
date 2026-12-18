# Stage 9 — CreateRegisterHook and initial MidHook (entry-boundary)

- Status: **complete and signed off by owner (2026-12-19)** — ADR-0016 is
  **Accepted** (foreign sign-off below).
  ADR-0016 scoped the owner-approved (2026-12-18) entry-boundary form:
  the hook fires at function entry on the pre-prologue saved context;
  true mid-function sites are a deferred follow-on and
  `Capability::MidHook` stays absent.
- Date: 2026-12-18 (implementation); signed off 2026-12-19
- Branch: `v2` @ `5bd7ccd` (committed `0e32edf`, `5bd7ccd`);
  hosted CI run `50359031972` passed (see §7).
- Scope: PRD §6.6 register-context API and §12 Stage 9 only. No software/
  hardware breakpoints (Stages 10/11), no mid-function site API. Stage
  6/7 guarantees (callback lifetime, RDI regression, patch transactions,
  rollback/failure-injection, thread coordination) are undisturbed by
  construction: the register detour reuses the Stage 6 owned-bundle +
  `lock inc [r10]`/guard inflight discipline verbatim.

This report mirrors the Stage 8 report structure.

---

## 1. What Stage 9 required

PRD §6.6 and §12 Stage 9:

- x64 saved-context representation (one canonical structure).
- `CreateRegisterHook` in read-only and mutable variants; typed register
  views for selected x64 GPRs; views map to the saved context, not live
  registers; read-only callbacks cannot mutate through the public types.
- Callback signature inspected at compile time to derive requested views.
- Explicit availability of GPRs, flags, instruction pointer, stack
  pointer, SIMD/vector and FP state; unsupported components produce
  explicit errors (compile-time where the type system can, runtime
  codes otherwise).
- An explicit instruction-site / mid-hook mode; resume at a correct
  original instruction boundary.
- Tests: read-only type constraints, mutable writeback, individual
  register proxy access, all documented GPRs/flags, register
  preservation, stack alignment/ABI, fault/exception behavior, multiple
  threads and nested context callbacks.
- Acceptance: views map to saved context; read-only cannot mutate;
  MidHook resumes at a correct instruction boundary.

Owner decision recorded before implementation (ADR-0016 §1, §4):

- **Option A (entry-boundary):** `CreateRegisterHook` fires at function
  entry; the saved context is the pre-prologue state (rcx/rdx/r8/r9 hold
  the first arguments; stack arguments sit past the shadow space).
  True mid-function sites are deferred; `Capability::MidHook` stays
  absent.

---

## 2. Verification environment

- Windows x64, MSVC (VS 18 Insiders) and clang-cl, via `vcvars64.bat`.
- Five CMake presets: `msvc-x64-debug`, `msvc-x64-release`,
  `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`.

---

## 3. What was built

| Area | Files |
| --- | --- |
| Public API | `include/VeilHook/RegisterContext.hpp` (new) — canonical `X64SavedContext` (16 GPR slots in register-number order, `rflags`, `rip`, xmm0..xmm5), `RegisterProxy<IsMutable>` + distinct named types (`RegRax`, `RegRcx`, … `RegR15`, mutable-spelling `RegRaxMutable`, …, read-only `RegRsp`/`RegRip`), `FlagsProxy<IsMutable>`, `CpuContextView<IsMutable>` (`Reg`/`RegMutable`), `XmmProxy<IsMutable>`, `CreateRegisterHook` / `RegisterHookTarget<Callable>`, compile-time signature inspection (`detail::SlotFor`/`MakeView`/`InvokeRegisterCallbackWithParams`, max six XMM params) |
| Hook wiring | `include/VeilHook/Hook.hpp` — `HookDispatchKind::RegisterContext`, `HookBuildRequest::{register_bundle,destroy_register_bundle}`, `RegisterHookBundle`/`RegisterHookThunk` (Stage 6 inflight discipline; throw → `std::terminate`), `TypedHookBuilder::target(RegisterHookTarget<...>)` overload with `static_assert`s |
| Detour | `src/hook/HookRegistry.cpp` — `BuildRegisterDetourStub`: save context to a stack frame (sizeof context + 8 alignment pad + 32 shadow space, ≣ 8 mod 16 so the thunk `call` is ABI-aligned), `call thunk(bundle, &context)`, restore, `jmp` to the **trampoline entry** (mutated registers live for the displaced block); capability gating (absent capability / bundle / Unsafe → explicit errors); reclamation coordination like generated-code hooks; cleanup on rollback/remove |
| Errors | `include/VeilHook/Error.hpp` + `src/error.cpp` — 1100s group: `RegisterContextUnsupported` (1100), `RegisterHookInvalidParameter` (1101), `RegisterHookInstructionSiteUnsupported` (1102, reserved for the mid-site follow-on); `ErrorCategory::RegisterContext` (11) |
| Platform | `src/platform.cpp` — `Capability::RegisterContext` advertised on the supported configuration; `Capability::MidHook` still absent |
| Build wiring | `CMakeLists.txt` + `include/VeilHook/VeilHook.hpp` (public header list) |
| Tests | `tests/test_register_hook.cpp` (new, 15 cases / 235 assertions), `tests/test_platform.cpp` (`RegisterContext` moved out of the unimplemented set; `MidHook` still asserted absent), `tests/CMakeLists.txt` (suite registration) |

### Semantics (as implemented)

- **Views, not live registers.** Every proxy is a non-owning pointer to a
  slot of the single canonical `X64SavedContext` built by the detour on
  the stack. Mutations apply exactly when the context is restored,
  before the displaced block executes (resume is the trampoline entry,
  deliberately not the continuation).
- **Read-only is type-level.** `RegisterProxy<false>`/`FlagsProxy<false>`
  declare no integer assignment (copy assignment merely rebinds the
  view, exactly like a pointer copy — it cannot write the slot).
  `RegRsp`/`RegRip` are read-only in both modes. Mutability of a hook is
  derived at compile time from the callback signature: any non-const
  parameter (or by-value mutable proxy) makes the hook mutable;
  all-const parameters make it read-only.
- **Signature inspection.** Every parameter must be a supported view by
  value or by reference (else `static_assert`); XMM parameters map to
  xmm0..xmm5 in parameter order (a seventh is a compile-time error).
- **Frame/ABI.** Entry rsp is 8 mod 16; the frame total is 8 mod 16
  (8 pad + 32 shadow + context, context ≣ 0 mod 16), so `call thunk` is
  ABI-aligned and the thunk's own shadow-space spills land in the
  reserved region below the context. The caller's return-address cell
  and shadow space are never touched; the `pushfq`/`popfq` pair is
  balanced inside the frame. `r11` carries the bundle pointer across
  the saves (its slot is overwritten — caller-saved scratch, same
  disposition as the Stage 6 shim).
- **Explicit unsupported.** xmm6..xmm15/YMM/MXCSR/x87: not offered by the
  types. True mid-function sites: no API; `Capability::MidHook` absent.
  Unsafe mode for register hooks: build fails with
  `RegisterContextUnsupported` (1100).

### Defects found and fixed during bring-up

Each was localized with a live test run, then the test was kept:

- **Template syntax in view traits.** Partial specializations were
  written as full specializations with a stray template parameter;
  fixed to `template <bool M>` form.
- **Tuple materialization.** `static_assert` lambdas materialized
  `std::tuple<Ps...>{}` values, which fails when parameters are
  references; replaced with pack-level traits (`kAllRegisterViews`,
  `kXmmViewCount`) that never instantiate a tuple value.
- **Same-type register aliases.** `RegRax`/`RegRdx`/… were plain aliases
  to `RegisterProxy<false>` — all one type, so `SlotFor` mapped every
  const register to rax. Each named register is now a distinct derived
  type (`RegRax : RegBase<false>`, …); derived-class `operator=` hiding
  fixed with explicit using-declarations / RegBase assignments.
- **Read-only proxies still assignable.** `RegBase<false>` initially
  declared unconditional assignment; constrained with
  `requires(IsMutable)` like the base. (The remaining copy assignment
  on the const form rebinds the view pointer only.)
- **Shadow-space corruption.** The first frame reserved no shadow
  space: the thunk's prologue spills overwrote the saved rcx/rax slots,
  producing garbage (address-like values) in the target. Fixed by
  reserving 32 bytes of shadow space below the context.
- **Stack mis-alignment (release-only segfault).** With a multiple-of-16
  frame the thunk was entered 8 mod 16 off, faulting on aligned SSE in
  the optimized build while debug/ASan passed. The frame is now
  8 mod 16 (8 pad + 32 shadow + context) — `static_assert`ed.

---

## 4. Tests and evidence

`tests/test_register_hook.cpp` — 15 cases / 235 assertions (Debug):

| Case | Coverage |
| --- | --- |
| capability advertised, MidHook absent | `RegisterContext` present; `MidHook`/`SoftwareBreakpoint` absent; all runtime cases skip cleanly when unsupported |
| read-only full-context callback | observes rcx/rdx/rip at entry; target still returns 42; disable restores |
| mutable full-context writeback | mutating rcx changes the result (20,22 → 61,41); rax mutation via proxy reads back through the target |
| mutable single-register proxy | `RegRdxMutable`/`RegRcx` mixed signature: observes and writes only the named slots |
| individual register proxies (mutable and const) | each named type maps to its own slot (the same-type-alias regression) |
| all documented GPRs and flags | every `gpr<N>()` accessor + flags accessors round-trip through the detour |
| xmm0..xmm5 preservation/mutation | XMM parameters map in order; mutation writes back to the restored vector state |
| register preservation | callee-saved and caller-saved state preserved across read-only dispatch (hand-assembled caller stub, Stage 8 pattern) |
| stack alignment / ABI | thunk entered ABI-aligned; stack arguments past shadow space readable via the saved context |
| disable/enable | `DisableHook`/`EnableHook` gate dispatch without losing the bundle |
| `GetOriginal` | still reaches the trampoline (42) with a register hook installed |
| multiple threads | concurrent dispatch from several threads, per-thread contexts independent |
| nested callbacks | a register callback that calls another hooked function dispatches again cleanly |
| error taxonomy | 1100s codes exist and categorize as `ErrorCategory::RegisterContext` |
| compile-time constraints | `static_assert`s: const proxies not assignable from integers; mutable proxies assignable; `RegRsp` read-only |

Existing suites updated where required (`tests/test_platform.cpp`:
`RegisterContext` positive/negative capability checks; `MidHook` still
asserted absent) and still passing.

---

## 5. Commands run and results

All commands run locally (under `vcvars64.bat` where needed):

- `cmake --preset <preset> && cmake --build && ctest`
  - `msvc-x64-debug`: 20/20 passed
  - `msvc-x64-release`: 20/20 passed
  - `msvc-x64-shared`: 21/21 passed (includes `test_export`)
  - `clang-cl-x64-debug`: 20/20 passed
  - `msvc-x64-asan`: 20/20 passed
- Direct Stage 9 binary (Debug): 15 cases / 235 assertions passed.
- `clang-format --style=file -i` over the touched C++ set: clean.
- `clang-tidy -p out/build/clang-cl-x64-debug` on the touched sources
  (`HookRegistry.cpp`, `error.cpp`, `platform.cpp`,
  `RegisterContext.hpp`): 0 findings on project code after fixing the
  special-member-function, self-assignment, `[[nodiscard]]`,
  designated-initializer, branch-clone, redundant-`typename`, and
  suspicious-argument findings. (The header-guard finding on the
  *generated* `Config.hpp` is the known Stage 7/8 disposition.)
- **First hosted run exposed a local-coverage gap (fixed after).** Run
  `50341258726` on `0e32edf` failed 8/9 — all five build presets,
  clang-format, and both gates passed, but the `clang-tidy` job failed:
  my local tidy pass had covered only the touched library sources,
  while CI lints every `src/**/*.cpp` and `tests/**/*.cpp`. The 14
  findings were `modernize-use-trailing-return-type` on lambdas in
  `tests/test_register_hook.cpp`. Fixed by adding `-> void` trailing
  return types; the full CI invocation (39 files, debug database,
  project-header filter) is now locally clean (0 findings) and was
  used for the re-verification above.
- `git diff --check`: clean (line-ending warnings only).

---

## 6. Unresolved items

- **Hosted run `50341258726` (`0e32edf`) failed on `clang-tidy` only**
  (8/9 jobs green; see §5). The tidy findings were fixed in `5bd7ccd`
  and re-verified locally with CI's exact invocation; the confirmatory
  hosted run `50359031972` passed (§7).
- **Owner sign-off — granted 2026-12-19.** ADR-0016 is Accepted (see its
  §4); Stage 9 is signed off on the evidence above (§4–§5, §7).
- **True mid-function sites deferred** (`Capability::MidHook` absent).
  The follow-on reuses this saved-context representation unchanged:
  only the patch site, the saved `rip`, and the resume target change.
  `RegisterHookInstructionSiteUnsupported` (1102) is reserved for it —
  no Stage 9 throw site.
- **xmm6..xmm15 / YMM preservation deferred** if a later stage needs
  wider FP state; the public types do not offer them today.
- **ADR-0013 §8 gaps carried forward:** unload/teardown lifecycle,
  multi-runtime VEH ownership, thread churn during the trap window,
  failure at every transaction stage. `PageTrapPatching` remains
  unadvertised and gated; a register hook with
  `patch_with_page_trap()` fails explicitly (no downgrade).

---

## 7. Hosted CI final conclusion

**Passed.** Run `50359031972` on `5bd7ccd` (branch `v2`): all five
presets (`msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`,
`clang-cl-x64-debug`, `msvc-x64-asan`), clang-format, clang-tidy,
`gate`, and `gate-x86` — 9/9 jobs green. The preceding run
`50341258726` on `0e32edf` failed only the `clang-tidy` job (14
`modernize-use-trailing-return-type` findings in the new test file;
all build/format/gate jobs passed), fixed in `5bd7ccd`.
