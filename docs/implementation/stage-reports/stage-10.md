# Stage 10 — Software breakpoint

- Status: **complete and signed off by owner (2026-12-19)** — ADR-0010 is
  **Accepted** (owner selections recorded below and in ADR-0010 §1, §2, §5).
- Date: 2026-12-19
- Branch: `v2` @ `82615d0` (Stage 9 baseline `81bd64e`); hosted CI run
  `50375625074` passed 9/9 (see §7).
- Scope: PRD §6.8 software-breakpoint API and §12 Stage 10 only. No hardware
  breakpoints (Stage 11), no true mid-function site API (`Capability::MidHook`
  stays absent), no change to Stage 5–9 guarantees. Stage 6/7/9 guarantees
  (callback lifetime, RDI regression, patch transactions,
  rollback/failure-injection, thread coordination, register-context
  semantics) are undisturbed by construction: the breakpoint handler reuses
  the Stage 9 owned-bundle/thunk verbatim and the registry follows the
  Stage 7 epoch/reclamation pattern.

This report mirrors the Stage 9 report structure.

---

## 1. What Stage 10 required

PRD §6.8 and §12 Stage 10:

- Windows x64 software breakpoint trigger.
- Exception/VEH integration policy.
- Original instruction handling and resume.
- Safe registration/removal.
- Tests: single/multiple sites, concurrent hits, handler order/coexistence,
  removal while in flight, original instruction correctness, exception
  recursion and unrelated pass-through.
- Acceptance: breakpoint callback runs with documented context; unrelated
  exceptions are not swallowed; site removal does not free state still
  referenced by in-flight dispatch.
- Hardware breakpoints remain Stage 11 and are explicitly rejected in
  Stage 10.

Owner decisions recorded before implementation (ADR-0010 §1, §2):

- **API shape:** a separate `BreakpointBuilder` + `BreakpointId` (not an
  extension of `HookBuilder`/`HookId`), with lifecycle verbs
  `EnableBreakpoint`/`DisableBreakpoint`/`RemoveBreakpoint`.
- **Original-instruction handling:** trampoline execute-and-return (not a
  VEH/thread single-step design).
- **Mechanism:** one `0xCC` byte at the site and one process-level VEH
  handler that claims only registered armed sites.

---

## 2. Verification environment

- Windows x64, MSVC (VS 18 Insiders) and clang-cl, via `vcvars64.bat`.
- Five CMake presets: `msvc-x64-debug`, `msvc-x64-release`,
  `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`.

---

## 3. What was built

| Area | Files |
| --- | --- |
| Public API | `include/VeilHook/Breakpoint.hpp` (new) — `BreakpointId` (`std::uintptr_t`, `0` invalid), trigger vocabulary (`TriggerKind`, `BreakpointType`, `ThreadScope`), `EnableBreakpoint`/`DisableBreakpoint`/`RemoveBreakpoint`, `BreakpointBuilder` (`source`, `trigger_with_software_breakpoint`, `trigger_with_hardware_breakpoint`, `breakpoint_type`, `thread_scope`, `unsafe`, `target(CreateRegisterHook(...))`, `build`) |
| Registry | `src/breakpoint/BreakpointRegistry.hpp` + `.cpp` (new) — separate breakpoint registry (not the hook registry), fixed 256-slot lock-free published table with heap-stable records, lifecycle `Prepared`/`Enabled`/`Retired`/`Quarantined`, thread-coordinated arm/disarm of the site byte, disable-window semantics (`armed` vs `dispatching`), handler epoch bracketing, retire-then-fence-then-check-active reclamation, trampoline range coordination, `ReclamationDeferred` retry on `Retired`, process-lifetime leaked singleton, bundle lead/reclamation cleanup |
| Win32 backend | `src/platform/windows/Win32SoftwareBreakpoint.cpp` (new) — `RegisterSoftwareBreakpointHandler` (`AddVectoredExceptionHandler(1, ...)`), `SoftwareBreakpointHandler`: filters `STATUS_BREAKPOINT` at `ExceptionAddress` matching a live armed registered slot, builds `X64SavedContext` from `CONTEXT`, increments the Stage 9 bundle's `inflight`, invokes `RegisterHookThunk`, writes mutated registers back, redirects `RIP` to the trampoline entry; everything else returns `EXCEPTION_CONTINUE_SEARCH`; disable-window hit redirects without callback |
| Unsupported backend | `src/platform/UnsupportedSoftwareBreakpoint.cpp` (new) — registration fails on unsupported configurations so the registry returns `BreakpointHandlerConflict`; no placeholder code (PRD §10.3) |
| Hook wiring | `include/VeilHook/Hook.hpp` — `HookDispatchKind::SoftwareBreakpoint`, `BreakpointBuildRequest`, `detail::BuildBreakpoint`; reuses `RegisterHookBundle`/`RegisterHookThunk` and `X64SavedContext` views unchanged |
| Errors | `include/VeilHook/Error.hpp` + `src/error.cpp` — Stage 10 900-series codes: `BreakpointInvalid` (903), `BreakpointNotFound` (904), `BreakpointAlreadyExists` (905), `BreakpointAlreadyEnabled` (906), `BreakpointNotEnabled` (907), `BreakpointUnsupportedInstruction` (908), `BreakpointStateIndeterminate` (909); existing 900–902 retained; all map to `ErrorCategory::Breakpoint` |
| Platform | `src/platform.cpp` — `Capability::SoftwareBreakpoint` advertised on the supported configuration; `Capability::HardwareBreakpoint` and `Capability::MidHook` still absent |
| Build wiring | `CMakeLists.txt` + `include/VeilHook/VeilHook.hpp` (public header list, new sources, unsupported stub) |
| Tests | `tests/test_software_breakpoint.cpp` (new, 11 cases / 267 assertions), `tests/test_platform.cpp` (SoftwareBreakpoint moved out of the unimplemented set; HardwareBreakpoint still asserted absent), `tests/test_register_hook.cpp` (stale SoftwareBreakpoint-absent assertion removed), `tests/CMakeLists.txt` |
| Docs | `docs/adr/0010-breakpoint-architecture.md` (Accepted; owner selections and open-question dispositions), this report, `docs/implementation/roadmap.md` |

### Semantics (as implemented)

- **Trigger and claim.** `build()` validates the site, decodes the first
  instruction, prepares a one-instruction trampoline, reserves
  `BreakpointId` (the site address) and publishes the slot without touching
  the site. `EnableBreakpoint` verifies the site byte equals the captured
  original byte and is committed executable, writes `0xCC` under thread
  coordination, verifies it, publishes `dispatching`/`armed`, and releases
  coordination. The VEH handler claims a `STATUS_BREAKPOINT` only when
  `ExceptionAddress` matches a live recorded site and `armed` is set; a
  foreign `0xCC`, a retired site, or any non-breakpoint exception is
  forwarded.
- **Context.** The saved context mirrors Stage 9: `gprs[16]` (rax..r15),
  `rflags` from `EFlags`, `rip` = the site address, `rsp` = the faulting
  stack pointer (read-only in the public types), `xmm0..xmm5`. Mutable
  callbacks edit the saved context; the handler writes GPRs, flags and XMM
  state back (never `rsp`/`rip`) before redirecting to the trampoline, so the
  relocated original instruction executes with the edited registers live.
- **Original instruction handling.** The minimum displaced size is one
  instruction byte; the trampoline relocates that whole instruction (up to
  x64 maximum length) and transfers to `site + instruction_length`.
  RIP-relative operands are rewritten by the Stage 3 planner; a one-byte
  prologue instruction such as `push rbp` works. Control-transfer
  instructions (`ret`, `jmp`, `call`, branches, ...) and unsupported
  instructions are rejected at build with
  `BreakpointUnsupportedInstruction`, and the site byte is never modified.
- **Disable window.** `DisableBreakpoint` clears `dispatching` before
  restoring the original byte under coordination. A hit that races the
  restore is still claimed while `armed` is true and is redirected through
  the trampoline without invoking the callback (the original instruction
  still executes exactly once). `armed` is cleared only after the original
  byte is verified restored.
- **Removal and reclamation.** `RemoveBreakpoint` disables if enabled,
  retires the slot from handler lookup, fences against the handler epoch
  (`EnterHandler`/`LeaveHandler` bracket every lookup and dispatch), and
  returns `ReclamationDeferred` while any handler invocation is in flight —
  the bundle and trampoline are not freed and the token destructor does not
  run. Once quiescent, the trampoline range is coordinated, then the entry
  (bundle, trampoline, slot record) is released and the cell returns to
  `Empty`; an entry left `Retired` by a deferred removal can be retried with
  `RemoveBreakpoint(id)` and keeps its ownership until successful.
- **Ordering and coexistence.** The library's handler is installed
  first-in-chain; handlers installed earlier run before it, and it forwards
  everything that is not an owned trap so later handlers (for example a
  debugger or a test handler) still see the exception. This is a documented
  chain-order contract, not automatic debugger arbitration (ADR-0010 §3).
- **Explicit unsupported.** Hardware triggers, unsafe mode, zero/missing
  address, missing target, a site already holding `0xCC`, duplicates,
  overlaps with another breakpoint's displaced range, non-executable sites,
  and unsupported instructions each produce a structured error. `build()` is
  an atomic reservation: exactly one concurrent build for a site wins.

### Defects found and fixed during bring-up

- **Disable-window claim split.** The draft used one flag for both "0xCC may
  be ours" and "invoke the callback", which could leave a racing hit
  unclaimed while the byte was being restored (and therefore crash or be
  forwarded). Split into `armed` (stays true until the original byte is
  verified restored, so the trap is still claimed) and `dispatching` (cleared
  at the start of disable so the hit redirects through the trampoline without
  the callback).
- **Slot record stability and reclamation ordering.** The draft stored slot
  records inside a moveable vector and checked reclamation before the epoch
  fence. Records are now heap-stable (`std::unique_ptr<BreakpointSlot>`
  published in the lock-free cell); retirement stores `Retired`, then pairs
  with `EnterHandler` via a sequential fence before reading the active
  invocation count; trampoline quiescence is coordinated before freeing.
  Deferred removals and retries now land on an explicit `Retired` state.
- **Bundle double-free on a throwing build.** The builder retained its bundle
  pointer for failure cleanup while the registry could also free it if an
  allocation threw after entry construction. The registry now takes
  ownership at entry (every failure path destroys the bundle exactly once)
  and the builder unconditionally relinquishes its pointer. The builder also
  resets `has_target_` before re-targeting so a throwing allocation cannot
  leave a "configured" builder with a null bundle.
- **Decode before trampoline.** The site instruction is decoded with
  progressive one-byte reads (so a page boundary does not cause a blind
  15-byte read failure) before trampoline construction; instruction length
  and `trampoline->displaced_size()` are cross-checked.
- **Stale test expectations.** `test_register_hook.cpp` asserted
  `SoftwareBreakpoint` was absent and `test_platform.cpp` had an
  unconditional false check; both updated.
- **Test lifetime token.** The removal-in-flight test constructed
  `std::make_shared<LifeToken>(LifeToken{...})`, whose temporary destructor
  fired immediately; fixed to construct the token in place.
- **ADR reference number.** Draft comments referenced ADR-0017; renamed to
  ADR-0010 to match the existing breakpoint architecture ADR.

---

## 4. Tests and evidence

`tests/test_software_breakpoint.cpp` — 11 cases / 267 assertions (Debug):

| Case | Coverage |
| --- | --- |
| capability and breakpoint lifecycle | build does not patch; enable/disable/remove; double enable/disable errors; re-enable; removed-id errors for enable/disable/remove |
| build rejects unsupported configurations and sites | hardware trigger `BreakpointScopeUnsupported`; unsafe `BreakpointScopeUnsupported`; missing address `BreakpointInvalid`; missing target `NotConfigured`; existing `0xCC` rejected; `ret`/`jmp`/`ud2` rejected with `BreakpointUnsupportedInstruction`; duplicate and displaced-range overlap `BreakpointAlreadyExists` |
| callback observes entry context and mutates registers | rcx/rdx/rip/rsp observed; mutable `RegRcxMutable` changes the relocated `mov eax,ecx` result; a true second-instruction site mutates rax before `add eax,edx` |
| flags are observed and mutable | `FlagsProxy<true>`: ZF read after `test ecx,ecx`, forcing/clearing ZF changes `setnz` output |
| multiple sites coexist and can be disabled individually | two sites in one function, independent enable/disable/remove and hit counts |
| relocated RIP-relative instruction and one-byte site | RIP-relative `mov eax,[rip+disp]` relocation returns the stored constant; one-byte `push rbp` site preserves stack alignment |
| concurrent threads receive their own context | 4 threads × 200 calls, per-thread mutable rcx edits, zero mismatches and exact hit count |
| a callback may re-enter its own breakpoint | callback calls the same breakpointing function; recursion dispatches twice and returns correct results |
| removal is deferred while a hit is in flight | callback blocks; `RemoveBreakpoint` returns `ReclamationDeferred`; shared token not destroyed and site disarmed; after release, retry removes and token is destroyed |
| unrelated exceptions and foreign int3 pass through | earlier-in-chain test handler receives foreign `0xCC` and a custom `RaiseException` code while the real breakpoint still dispatches afterwards |
| an earlier handler observes and the breakpoint still runs | first-in-chain test handler observes `EXCEPTION_BREAKPOINT` at the site and forwards; the library handler still runs and callback fires |

Existing suites updated where required (`tests/test_platform.cpp`,
`tests/test_register_hook.cpp`) and still passing.

---

## 5. Commands run and results

All commands run locally (under `vcvars64.bat` where needed):

- `cmake --preset <preset> && cmake --build && ctest`
  - `msvc-x64-debug`: 21/21 passed
  - `msvc-x64-release`: 21/21 passed
  - `msvc-x64-shared`: 22/22 passed (includes `test_export`)
  - `clang-cl-x64-debug`: 21/21 passed
  - `msvc-x64-asan`: 21/21 passed
- Direct Stage 10 binary (Debug): 11 cases / 267 assertions passed.
- `clang-format --style=file -i` over the touched C++ set, followed by
  `--dry-run --Werror`: clean.
- `clang-tidy` with CI's flags over all 43 `src/**/*.cpp` +
  `tests/**/*.cpp` files (debug database) and `tests/test_export.cpp`
  (shared database): 0 findings. Local VS LLVM 22.1.3 lacks `--jobs`, so the
  same per-file invocation with CI's flags was run with PowerShell parallel
  jobs. Findings fixed during bring-up: `misc-const-correctness` on the
  handler's `slot` pointer and `Build`'s `stored` pointer,
  `bugprone-exception-escape` on the private `noexcept` `Impl::Build` (and
  the other private lifecycle helpers, now non-`noexcept` so `Guarded` can
  catch allocation failure), `modernize-use-ranges` (`std::ranges::find`),
  `readability-use-concise-preprocessor-directives` (`#ifdef _WIN32`), and
  `readability-math-missing-parentheses`. Tests also use register-view
  callbacks rather than zero-parameter callbacks so the Stage 9 header's
  empty-tuple `misc-const-correctness` note is not instantiated.
- `git diff --check`: clean (line-ending warnings only).

---

## 6. Unresolved items

- **Owner sign-off — granted 2026-12-19.** ADR-0010 is Accepted (see its
  §5); Stage 10 is signed off on the evidence above (§4–§5, §7).
- **Hardware breakpoints are Stage 11.** The trigger vocabulary is declared,
  but every hardware build fails with `BreakpointScopeUnsupported`;
  `Capability::HardwareBreakpoint` stays absent. Per-thread scope and
  debug-register migration across thread creation remain Stage 11 open
  questions.
- **Mid-function sites remain a Stage 9 follow-on:** `Capability::MidHook`
  stays absent. Software breakpoints take a raw site address and do accept
  any decodable straight-line instruction (including non-entry bytes), which
  is distinct from the deferred `CreateRegisterHook` mid-site source API.
- **ADR-0013 §8 gaps carried forward:** unload/teardown lifecycle,
  multi-runtime VEH ownership, thread churn during the trap window, failure
  at every transaction stage.
- **Bounded removal limitation:** a kernel-delivered `STATUS_BREAKPOINT` at a
  site that has just been removed can theoretically be forwarded after
  removal; the slot is retired and the byte restored before reclamation, and
  reclamation also coordinates the trampoline range. A debugger that wants
  to observe traps at registered sites must be earlier in the VEH chain.

---

## 7. Hosted CI final conclusion

**Passed.** Run `50375625074` on `82615d0` (branch `v2`): all five presets
(`msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`,
`clang-cl-x64-debug`, `msvc-x64-asan`), `clang-format`, `clang-tidy`,
`unsupported configurations are rejected`, and
`x86 is rejected, opt-in does not claim support` — 9/9 jobs green. The
clang-tidy job ran CI's full `src` + `tests` invocation over the debug and
shared compile databases and passed with no findings.
