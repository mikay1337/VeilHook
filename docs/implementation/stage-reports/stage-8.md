# Stage 8 — CreateCodeHook and mutable x64 CodeBuilder over real AsmJit

- Status: **complete and signed off by owner (2026-12-18)** — ADR-0015 is
  **Accepted** (foreign sign-off below); ADR-0014's facade design is
  superseded
- Date: 2026-12-18
- Branch: `v2` @ `8b5cb09` (committed `7cf1ede`, `209a5d7`, `8b5cb09`);
  hosted CI run `50330413847` passed (see §7).
- Scope: PRD §6.5 generated-code target and §12 Stage 8 only. No Unsafe
  mode changes beyond the documented code-hook opt-in, no register/
  breakpoint targets, no chains/`call_next()`. Stage 6/7 guarantees
  (callback lifetime, RDI regression, patch transactions,
  rollback/failure-injection, thread coordination) are undisturbed.

This report records what was built, the commands run with their real exit
statuses, the defects found while proving the design live, and what is
still unresolved. It mirrors the Stage 7 report structure.

---

## 1. What Stage 8 required

PRD §6.5 and §12 Stage 8:

- `CreateCodeHook` over a mutable `CodeBuilder&` (emission mutates builder
  state); architecture-aware; `x86::` helpers only for compatible builders.
- `emit_jmp_to_original()` continuation computed from decoded instruction
  boundaries, never a caller-guessed `source + stolen_size`.
- The builder must validate a valid exit/continuation strategy; invalid
  generation must fail the build before the target patch is committed;
  `ret()` followed by `emit_jmp_to_original()` (unreachable ordering) must
  be caught.
- Tests: exact emitted bytes, execution of controlled generated code,
  register/stack/flags preservation, invalid terminal-flow, relocation/
  continuation correctness, allocation/cache-maintenance failures.
- Acceptance: generated code validated and executable for the documented
  subset; no patch committed before generation+validation succeeds;
  advanced custom code explicitly unsafe unless its ABI/clobber contract is
  validated.

Owner decisions recorded before implementation (see ADR-0015 §1–2):

- **`CodeBuilder` inherits `asmjit::x86::Assembler`** (real AsmJit API, not
  a facade); the callback stays `void(CodeBuilder&)`.
- **AsmJit is a public installed dependency** (headers + library installed
  and exported; `find_dependency(asmjit CONFIG)` in the package config).
- **Safe mode = Structural Safe**: CFG terminal-flow, stack-state, and
  callee-saved validation; instructions whose effects cannot be analyzed
  are rejected in Safe and require `.unsafe()`.
- `emit_relocated_code()` inlines the displaced block (falls through);
  `emit_call_original()` calls the retained trampoline; both the detour
  and the trampoline are retained for `GetOriginal`.

---

## 2. Verification environment

- Windows x64, MSVC (VS 18 Insiders) and clang-cl, via `vcvarsall.bat x64`
  (8.3 short path `C:\PROGRA~1\MICROS~1\18\Insiders\VC\Auxiliary\Build\vcvars64.bat`;
  the quoted long path fails under `cmd /c`).
- Five CMake presets: `msvc-x64-debug`, `msvc-x64-release`,
  `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`.
- Installed-tree consumer check (§5).

---

## 3. What was built

| Area | Files |
| --- | --- |
| Public API | `include/VeilHook/CodeBuilder.hpp` (new) — `class CodeBuilder final : public asmjit::x86::Assembler` with the four helpers (`emit_relocated_code`, `emit_call_original`, `emit_jmp_to_original`, `emit_jmp_absolute`), `error()`/`relocated_emitted()`/`current_offset()`, `CodeBuilderContext`, `CodeHookTarget`/`CreateCodeHook`, `CodeHookContinuation(target, displaced_size)`; included from `include/VeilHook/VeilHook.hpp` and `include/VeilHook/Hook.hpp` |
| AsmJit backend | `src/codegen/AsmJitCodeBuilder.cpp` (new) — latched `ErrorHandler`, the four helpers (inline relocation via the planner's `InlineBlock` mode + `embed`), and `detail::RunCodeBuilderPass` (holder init, invoke, finalize/flatten/relocate, copy; text-section `code_size`); `src/codegen/CodeBuilderPass.hpp` (internal pass declaration, `VEILHOOK_API` for the shared build) |
| Decoder metadata | `src/instruction/decoder/InstructionDecoder.hpp` (`written_gpr_mask`, `clobbers_analyzed`), `src/platform/windows/x64/ZydisDecoder.cpp` (`GprBit`/`ComputeWrittenGprs`, implicit `cpuid`/`mul`/`div`/`idiv`/string-op/`rdtsc`/`xgetbv` clobbers; `analyzed=false` for stringop/IO/syscall/interrupt/privileged) |
| Inline relocation | `src/instruction/relocation/Relocation.hpp` (`RelocationMode{Trampoline, InlineBlock}`), `src/instruction/relocation/X64Relocation.cpp` (inline widening to rel32, branch-to-continuation mapping, RIP-relative rewrite vs `pass_base+offset`, no trailing transfer), `ValidateInlineRelocationPlan` in `CodeValidation.{hpp,cpp}` |
| Trampoline | `src/trampoline/Trampoline.{hpp,cpp}` — retains the exact displaced bytes (`displaced_bytes()`) for inlining/validation |
| CFG validator | `src/instruction/relocation/CodeValidation.cpp` — `ValidateCodeHookBuffer` rewritten as CFG/stack dataflow (decode → worklist propagation → terminal/continuation checks), displaced-block expected continuation key from a track-only propagation; `.addrtab` exits resolved against the full image |
| Hook wiring | `include/VeilHook/Hook.hpp` — `HookDispatchKind::GeneratedCode`, `target(CodeHookTarget<...>)` overload; `src/hook/HookRegistry.cpp` — `BuildGeneratedCodeDetour` (sizing base `continuation + 0x10000`, two `RunCodeBuilderPass` passes, size-equality, `ValidateCodeHookBuffer`, `WriteStubBytes(full_image)`), reclamation coordinating trampoline + detour ranges |
| Platform | `src/platform.cpp` — `Capability::GeneratedCode` advertised (supported configuration only); `PageTrapPatching` still absent |
| Build wiring | `cmake/asmjit.cmake` (`ASMJIT_NO_INSTALL OFF`), `CMakeLists.txt` (PUBLIC `$<BUILD_INTERFACE:asmjit::asmjit>` / `$<INSTALL_INTERFACE:asmjit::asmjit>`, `src/codegen/AsmJitCodeBuilder.cpp`), `cmake/VeilHookConfig.cmake.in` (`find_dependency(asmjit CONFIG)`), `cmake/header-checks.cmake` (links `asmjit::asmjit` directly), `cmake/warnings.cmake` (C4275 suppressed for the inline AsmJit base) |
| Tests | `tests/test_code_hook.cpp` (new, 11 cases / 343 assertions), `tests/test_platform.cpp` (GeneratedCode capability assertions) |

### Emission model (as implemented)

- **Two passes.** The callback is invoked once per pass. The sizing pass
  initializes the `CodeHolder` with a synthetic base near (but not equal to)
  the continuation (`continuation + 0x10000`); only the byte count is used.
  The registry allocates near memory; the final pass re-emits against the
  allocation address and the size must match or the build fails with
  `CodeValidationFailed`. (Measurements that forced the synthetic base are
  in ADR-0014 §2.3, carried forward by ADR-0015 §2.3.)
- **Context.** Each pass gets a `CodeBuilderContext`
  (`base_address`, `target_address`, `continuation_address`,
  `trampoline_entry`, `displaced_source`, `unsafe_mode`) computed by the
  registry from the retained trampoline. `emit_call_original()` calls the
  trampoline entry; `emit_jmp_to_original()` jumps to the continuation.
- **Validation.** The final text stream is decoded and CFG-propagated:
  every byte reachable, every path terminated, stack state consistent at
  merges, loops with changing state rejected. `ret`/external-tail exits
  require zero stack delta and empty save state; continuation exits must
  match the displaced block's exit state. Safe mode additionally enforces
  callee-saved save-before-write using decoder clobber metadata and rejects
  unanalyzable instructions; Unsafe skips ABI/clobber rules but keeps
  structure. Empty body → `CodeMissingContinuation` (801); fall-through /
  unreachable / imbalanced → `CodeInvalidTerminalFlow` (802); clobber/
  merge/emission failures → `CodeValidationFailed` (800); unsupported
  instructions → `RelocationUnsupportedPattern` (404). A throwing callback
  fails the build observably (800, "code hook callback threw during
  emission"). An ignored AsmJit return cannot publish bad code: the latched
  handler surfaces the first error (e.g. unbound label) at pass end.

### AsmJit dependency (ADR-0015 §2.1, §2.6 carry-forward)

> **Superseded by [ADR-0018](../adr/0018-dependency-resolution.md)** for
> resolution (find_package + FetchContent, no submodule) and for the pin
> (AsmJit 1.25.0 with the inheritance patch). The text below records what
> Stage 8 shipped.

- Pinned commit `32b5f78700e68684066feb99d583d6fb2a4e3b22` (AsmJit 1.18.1),
  archive SHA-256 `f64287a231952f3d156a1bf10532fdad6c3150d1665dace8b2cf6d951c59d5fd`.
- Resolution mirrors `cmake/zydis.cmake`: explicit
  `VEILHOOK_ASMJIT_SOURCE_DIR` override → repository-local `thirdparty/asmjit`
  submodule → FetchContent of the SHA-256-verified pinned archive; no
  `find_package()` for the *build-tree* dependency (the *installed* package
  config does `find_dependency(asmjit CONFIG)` for consumers).
- `ASMJIT_EMBED=FALSE`, `ASMJIT_NO_AARCH64=ON`, `ASMJIT_NO_INSTALL=OFF`
  (public installed dependency), `SYSTEM TRUE`; static check inspects
  compile options as well as definitions.
- Link is PUBLIC `$<BUILD_INTERFACE:asmjit::asmjit>` /
  `$<INSTALL_INTERFACE:asmjit::asmjit>`.
- Under ASan the sanitizer flags propagate to AsmJit's objects (whole-binary
  ABI property; otherwise LNK2038).

### Bugs found and fixed during bring-up

Each was localized with live probes, then the probes were removed:

- **Test bridge pointer level.** The test's invoke bridge treated `storage`
  as a pointer-to-pointer (`void(**)`), calling garbage through the erased
  callback — an access violation in the pass driver. The bridge now carries
  the function pointer directly, mirroring the registry's erased callback.
- **`noexcept` lambda conversion.** `noexcept` lambdas convert to
  non-`noexcept` function pointers, losing the callback (emission failures
  with no diagnostic). All test emit lambdas dropped `noexcept`.
- **`emit_relocated_code` without a target.** The exact-bytes helper never
  set `target_address`, so the relocated case failed with "no displaced
  source is available to relocate" (800) after earlier cases passed. The
  helper derives `target = continuation - displaced_size` and the test
  uses `continuation = target + 5`.
- **Uninitialized-rax relocated source.** The first relocated-prologue test
  source returned uninitialized `eax` (nondeterministic garbage) and its
  body popped the return address. Rewritten as
  `xor eax,eax; push rbp; mov rbp,rsp | add eax,2; pop rbp; ret` with the
  body inlining the block, setting `eax=40`, and tailing to the
  continuation (42, unwinds the inlined frame).
- **Default `Label{}` never binds.** AsmJit 1.18.1 requires
  `cb.new_label()`; a default-constructed label id is invalid and the
  latched handler correctly fails the pass ("invalid or unbound label").
  Test label cases use `cb.new_label()`.
- **Dangling error message.** `Error` holds a `string_view`; the latched
  handler's owned message died with the builder, leaving 0xDD-filled
  garbage in the returned error. Messages are now literals mapped per
  AsmJit error code.
- **Shared-build export.** `detail::RunCodeBuilderPass` used by the test
  binary was not exported from the DLL (LNK2019). Marked `VEILHOOK_API` in
  the internal header; C4275 for the non-DLL-interface inline AsmJit base
  suppressed in `cmake/warnings.cmake`.
- **Clang-Cl designated initializers.** Missing-field-initializer errors on
  `CodeHookValidationRequest` (MSVC-tolerated partial designated init):
  spans are now default-initialized in the struct (with a tidy suppression
  for the redundant-init check the defaults trip).
- **Clang-tidy sweep.** `Failure()` made const + `[[nodiscard]]`, const
  loop variable, designated `Edge` initializers, `auto` for the cast in
  `AddressTableTarget`, checked optional access at merges, branch-clone
  restructure, header-guard NOLINT on the internal pass header, trailing
  return type and const labels in tests — 0 findings on project code.

---

## 4. Tests and evidence

`tests/test_code_hook.cpp` — 11 cases / 343 assertions (Debug):

| Case | Coverage |
| --- | --- |
| exact emitted bytes for AsmJit and hook helpers | `mov rax,1337; ret` → `48 C7 C0 39 05 00 00 C3`; `xor eax,eax; add eax,5; ret` → `31 C0 83 C0 05 C3`; `emit_jmp_to_original` → `E9 rel32`; `push rbx; pop rbx; ret` → `53 5B C3`; `emit_relocated_code` → displaced bytes verbatim (`B8 2A 00 00 00`) |
| Safe `ret` body replaces the function and preserves state | generated `mov eax,7; ret` returns 7 through the real patch path; `GetOriginal` still reaches the trampoline (42); disable restores 42 |
| `jmp_to_original`/`call_original` reach the continuation | source `mov eax,40; add eax,2; ret`; `mov eax,40; emit_call_original; ret` (trampoline) and `mov eax,40; emit_jmp_to_original` both return 42 |
| `emit_relocated_code` inlines the displaced prologue | `xor eax,eax; push rbp; mov rbp,rsp | add eax,2; pop rbp; ret`; body inlines, sets 40, tails → 42; plain `mov eax,9; ret` body on the same source still works |
| invalid terminal-flow and stack balance fail the build | fall-through (802), code after `ret` (802), unbalanced push (802), non-multiple-of-8 `sub rsp` (800), Safe callee-saved write without save (800) vs Unsafe admits, empty body (801), throwing callback (800), ignored AsmJit error (unbound label, 800), Safe internal labels/backward branch validate, Safe stack-merge mismatch rejected — target bytes asserted untouched on every failure |
| allocation failure commits no patch | injected `AllocateNear` failure → `MemoryNearAllocationFailed` (304), `allocate_near_calls > 0`, target still runs 42, bytes unchanged |
| instruction-cache flush failure commits no patch | injected `FlushInstructionCache` failure → `MemoryCacheFlushFailed` (308); build fails before any patch transaction; target still runs 42, bytes unchanged |
| generated body preserves callee-saved registers and stack | `push rbx; mov rbx,99; pop rbx; mov eax,7; ret` through a hand-assembled caller stub with an rbx sentinel: returns 1 iff the detour returns 7 **and** the sentinel survives (MSVC x64 has no inline asm) |
| raw `embed` is structurally validated in both modes | analyzable stream (`mov eax,99; ret`) builds in Safe and Unsafe; `cpuid` (implicit clobbers) rejected in Safe, admitted in Unsafe — never a silent success |
| generated code is gated to the implemented strategies | `GeneratedCode` advertised; `PageTrapPatching` still absent ⇒ `patch_with_page_trap()` code hook refused with `PatchLayoutNotHotpatchable`, target untouched |
| validator rejects corrupt streams independently | `ValidateCodeHookBuffer` directly: fall-through (802), valid push/pop/ret chain passes, `ud2` → 404, truncated → 800, CFG merge mismatch rejected (800/802), continuation stack-state mismatch (802) vs matching push validates |

Existing suites updated where required (`tests/test_platform.cpp`:
`GeneratedCode` moved out of the unimplemented set with positive/negative
checks; `PageTrapPatching` still absent) and still passing.

---

## 5. Commands run and results

All commands run locally (under `vcvarsall.bat x64` where needed):

- `cmake --preset <preset> && cmake --build && ctest`
  - `msvc-x64-debug`: 19/19 passed
  - `msvc-x64-release`: 19/19 passed
  - `msvc-x64-shared`: 20/20 passed (includes `test_export`)
  - `clang-cl-x64-debug`: 19/19 passed
  - `msvc-x64-asan`: 19/19 passed
- Direct Stage 8 binary (Debug): 11 cases / 343 assertions passed.
- Installed-tree consumer (static and shared): `cmake --install` then an
  out-of-tree `find_package(VeilHook CONFIG)` project that includes
  `VeilHook/VeilHook.hpp`, writes ordinary AsmJit through `CodeBuilder`,
  links `VeilHook::VeilHook`, and runs — both configurations pass.
- `clang-format --style=file -i` over the touched C++ set, then
  `--dry-run --Werror`: clean (0 violations).
- `clang-tidy -p out/build/msvc-x64-debug` on the touched sources
  (`AsmJitCodeBuilder.cpp`, `HookRegistry.cpp`, `CodeValidation.cpp`,
  `platform.cpp`, `test_code_hook.cpp`): 0 findings on project code.
  Remaining output is the local harness's `/Zc:preprocessor`
  unused-argument note and the generated `Config.hpp` header-guard note
  (same disposition as the Stage 7 report §5).
- `git diff --check`: clean (exit 0; line-ending warnings only).

---

## 6. Unresolved items

- **Hosted CI passed** (run `50330413847`, §7). The first two Stage 8 runs
  exposed local-only gaps fixed afterward: format/tidy findings and an
  MSVC 14.44-only `reinterpret_cast<std::uintptr_t>(uintptr)` rejection in
  the test file (`source<Fn>` takes the raw address directly).
- **Owner sign-off — granted 2026-12-18.** ADR-0015 is Accepted (see its
  §4); Stage 8 is signed off on the evidence above (§4–§5, §7).
- **Validation depth is structural.** Register-clobber tracking beyond
  callee-saved writes (flags, shadow space, return-width ABI) is deferred
  and documented as a caller contract. Internal `call`-only subroutines
  are not separate CFG entries. Far external relocations remain
  rel32-bound (fail observably if out of range).
- **Far-target `jmp_absolute` sizing** relies on the synthetic
  near-continuation sizing base (ADR-0015 §2.3). A target whose
  rel32-vs-FF25 decision differs between the sizing base and the final
  allocation base fails the identical-size invariant observably
  (`CodeValidationFailed`) rather than silently mis-encoding.
- **ADR-0013 §8 gaps carried forward:** unload/teardown lifecycle,
  multi-runtime VEH ownership, thread churn during the trap window,
  failure at every transaction stage. `PageTrapPatching` remains
  unadvertised and the public page-trap strategy gated until they close;
  a generated-code hook with `patch_with_page_trap()` fails explicitly
  (no downgrade).
- Deferred by design: register/breakpoint targets, chains/`call_next()`,
  automatic patch-strategy selection.

---

## 7. Hosted CI final conclusion

**Passed.** Run `50330413847` on `8b5cb09` (branch `v2`): all five presets
(`msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`,
`clang-cl-x64-debug`, `msvc-x64-asan`), clang-format, clang-tidy, `gate`,
and `gate-x86` — 9/9 jobs green. Two earlier Stage 8 runs failed on
findings local tooling had missed (`50323829949`: format violations +
MSVC 14.44 test compile errors; `50328386277`: the same test compile
error), fixed in `209a5d7` and `8b5cb09`.
