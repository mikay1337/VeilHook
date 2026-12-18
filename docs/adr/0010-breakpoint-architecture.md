# ADR 0010 — Breakpoint architecture

- Status: **Accepted**
- Date: 2026-12-15
- Last revised: 2026-12-19
- Stage: 10–11 (Stage 10 software breakpoints implemented; Stage 11 hardware
  breakpoints retain only the per-thread decisions below)
- Owner approval: approved 2026-12-19 (Stage 10 scope: separate
  `BreakpointBuilder` + `BreakpointId` API; trampoline execute-and-return for
  original-instruction handling; process VEH + single `0xCC` trap mechanism);
  Stage 10 signed off by the owner on 2026-12-19

## 1. Context

PRD §12 Stage 10–11 require software breakpoints (with exception/VEH
integration) and hardware breakpoints (debug registers, per-thread scope, slot
allocation). PRD §11.2 forbids swallowing unrelated exceptions. Breakpoints are
the one feature that shares the process's exception machinery with unrelated
code, which makes ownership and scoping the central problem.

PRD §6.8 fixes the public API shape: a breakpoint is a trigger mechanism, not a
hook patch strategy, and lifecycle verbs name the `BreakpointId` explicitly.
The owner selected (2026-12-19) the Stage 10 surface:

- a separate `BreakpointBuilder` and `BreakpointId` (not an extension of
  `HookBuilder`/`HookId`), with `EnableBreakpoint`/`DisableBreakpoint`/
  `RemoveBreakpoint`;
- **trampoline execute-and-return** for original-instruction handling (not a
  VEH/thread single-step design);
- a single process-level vectored exception handler (VEH) recognizing
  `STATUS_BREAKPOINT` only at registered armed sites.

Stage 10 is software breakpoints on Windows x64 only. Hardware breakpoints
remain Stage 11 and are explicitly rejected in Stage 10
(`BreakpointScopeUnsupported`). `Capability::MidHook` remains absent
(ADR-0016 entry-boundary scope unchanged).

## 2. Decision

### 2.1 Software breakpoint mechanism (Stage 10)

1. **One `0xCC` byte, one process VEH, claim only owned traps.**
   `EnableBreakpoint` writes `0xCC` over the first byte of the site
   instruction under thread coordination and publishes the site as armed. The
   library registers one process-wide VEH first-in-chain
   (`AddVectoredExceptionHandler(1, ...)`). The handler claims a
   `STATUS_BREAKPOINT` only when `ExceptionAddress` matches a live registered
   site whose `armed` flag is set; every other exception (including a foreign
   `0xCC` at an unregistered address, a retired site, or any non-breakpoint
   exception code) returns `EXCEPTION_CONTINUE_SEARCH`. Unrelated exceptions
   are never swallowed.
2. **Original instruction handling is trampoline execute-and-return.** Build
   prepares a one-instruction trampoline with the relocation planner
   (`minimum_displaced_size = 1`): the relocated original instruction followed
   by the continuation transfer to `site + displaced_size`. Build rejects
   control-transfer or otherwise unsupported site instructions with
   `BreakpointUnsupportedInstruction`. On a claimed hit the handler builds the
   canonical Stage 9 `X64SavedContext` from the faulting `CONTEXT`, runs the
   user callback inline through the Stage 9 `RegisterHookThunk` (same bundle,
   same inflight discipline), writes the possibly mutated registers back, and
   sets `RIP` to the trampoline entry. The trampoline executes the relocated
   original instruction with the edited register state live and falls through
   to the continuation. The site byte stays `0xCC` throughout dispatch: there
   is no restore window, no single-step `STATUS_SINGLE_STEP` dependency, and
   no missed hit while a callback runs.
3. **Lifecycle mirrors hooks (ADR-0008/0012).** `build()` validates and
   prepares the trampoline, reserves the `BreakpointId` (the site address,
   `0` invalid, no generation tag, mirroring `HookId`), and does not modify
   the site. `EnableBreakpoint` refuses a site whose byte no longer matches
   the captured original byte or is not committed executable.
   `DisableBreakpoint` stops new dispatch (`dispatching = false`) and restores
   the original byte under coordination; a hit that races the restore is still
   claimed while `armed` remains true and is redirected through the trampoline
   without invoking the callback (the disable-window semantics), so it can
   never be forwarded as an unrelated exception or crash on a restored byte.
   `RemoveBreakpoint` disables if enabled, retires the slot from handler
   lookup, and reclaims only after the handler epoch is quiescent and the
   trampoline range has been coordinated. If an invocation is still in flight
   it returns `ReclamationDeferred`; the caller retries after in-flight hits
   drain. Ownership is retained until reclamation completes.
4. **Reentrancy and lifetime.** A callback that hits its own breakpoint (or a
   nested breakpoint) recurses normally on the faulting thread. A throwing
   callback terminates inside the typed thunk (Stage 6/9 policy: unwinding
   across a synthetic dispatch frame is undefined). The registry is a
   process-lifetime leaked singleton, and its lock-free slot array holds
   heap-stable records, so the VEH handler never reads freed code or state.
5. **Explicit unsupported.** Unsafe mode is rejected with
   `BreakpointScopeUnsupported`. Hardware breakpoints are named on the
   builder vocabulary but rejected with `BreakpointScopeUnsupported` in
   Stage 10. `Capability::SoftwareBreakpoint` is advertised on the supported
   configuration; `Capability::HardwareBreakpoint` and `Capability::MidHook`
   remain absent.
6. **Slot exhaustion is an error, not a fallback.** The software registry uses
   a fixed 256-slot lock-free table; exceeding it returns
   `BreakpointSlotExhausted`. Stage 11's four debug-register slots likewise
   return `BreakpointSlotExhausted` rather than silently reusing one.

### 2.2 API and taxonomy

- Public header `include/VeilHook/Breakpoint.hpp`:
  `BreakpointId` (`std::uintptr_t`), `kInvalidBreakpointId`, trigger
  vocabulary (`TriggerKind`, `BreakpointType`, `ThreadScope`),
  `EnableBreakpoint`/`DisableBreakpoint`/`RemoveBreakpoint`, and
  `BreakpointBuilder` with `source(uintptr_t)`,
  `trigger_with_software_breakpoint()`, `trigger_with_hardware_breakpoint()`,
  `breakpoint_type(...)`, `thread_scope(...)`, `unsafe()`,
  `target(CreateRegisterHook(...))`, and `build()`.
- `BreakpointBuilder::target` reuses the Stage 9 register-context bundle,
  compile-time signature inspection (register views only; read-only callbacks
  cannot mutate), and thunk unchanged.
- Build request and dispatch kind are wired through
  `include/VeilHook/Hook.hpp` (`BreakpointBuildRequest`,
  `HookDispatchKind::SoftwareBreakpoint`); the breakpoint registry is
  separate from the hook registry.
- Errors (`include/VeilHook/Error.hpp`, `src/error.cpp`,
  `ErrorCategory::Breakpoint`): 900 `BreakpointSlotExhausted`, 901
  `BreakpointScopeUnsupported`, 902 `BreakpointHandlerConflict` (pre-existing
  breakpoint taxonomy), and Stage 10's 903 `BreakpointInvalid`, 904
  `BreakpointNotFound`, 905 `BreakpointAlreadyExists`, 906
  `BreakpointAlreadyEnabled`, 907 `BreakpointNotEnabled`, 908
  `BreakpointUnsupportedInstruction`, 909 `BreakpointStateIndeterminate`.

### 2.3 Hardware breakpoints (Stage 11, not implemented here)

Debug registers are thread state, so a hardware breakpoint's scope is
documented at creation (`CurrentThread` or explicit `AllThreads` management),
never implied. Only OS-supported modes are exposed; debug-slot exhaustion is
an explicit error. These decisions are retained for Stage 11; Stage 10 has no
hardware implementation and rejects the trigger kind.

## 3. Open questions — dispositions

- **VEH or a per-thread handler on Windows x64?** Resolved for Stage 10: one
  process-level VEH, registered first-in-chain. Per-thread handlers are not
  used; the Stage 9 saved-context thunk runs inline on the faulting thread.
- **Coexistence with a debugger that also uses breakpoints.** Resolved as a
  documented ordering contract, not automatic arbitration: handlers installed
  earlier in the VEH chain run first, and handlers installed later run after
  the library's handler. The library claims only registered armed sites;
  foreign `0xCC` bytes and unrelated exception codes are forwarded untouched.
  A debugger that must observe a trap at a registered library site has to be
  earlier in the chain; the library does not disable, step over, or rewrite
  another component's breakpoints.
- **Whether hardware breakpoints can be migrated across thread creation.**
  Deferred to Stage 11; Stage 10 rejects hardware triggers outright.

Bounded limitations carried forward and documented:

- Thread churn during the trap window (same class as ADR-0013's caveat): a
  thread created between coordination boundaries can reach the site before
  coordination suspends it; safe-mode preconditions still apply.
- A kernel-delivered `STATUS_BREAKPOINT` at a site that has just been removed
  can theoretically be forwarded by another handler after removal; the slot
  is retired from lookup and the byte restored before reclamation, and
  reclamation also coordinates the trampoline range.
- Unload/teardown lifecycle and multi-runtime VEH ownership remain open for
  the hardening stage (same disposition as ADR-0013 §8).

## 4. Consequences

- Breakpoint support is gated by an exception-handling policy that the whole
  process participates in. Accepting this ADR means accepting that the library
  is conservative about what it handles, which is preferable to hiding
  another component's faults.
- Register views map to the saved context built from the faulting `CONTEXT`;
  mutations apply before the relocated original instruction executes in the
  trampoline. Original instruction semantics are preserved for the supported
  straight-line instruction subset; unsupported sites fail at build time with
  `BreakpointUnsupportedInstruction`.
- Stage 5–9 guarantees are untouched: callback lifetime, Stage 6 RDI
  regression, patch transactions, rollback/failure-injection, thread
  coordination, and register-context semantics. The breakpoint path reuses
  the Stage 9 bundle/thunk and follows the existing reclamation coordination
  pattern.
- Hardware breakpoints remain Stage 11; `Capability::HardwareBreakpoint` and
  `Capability::MidHook` stay absent.

## 5. Approval

Accepted by the owner on 2026-12-19 with the Stage 10 selections recorded in
§1 and §2. Stage 10 signed off by the owner on 2026-12-19. Implemented in
`include/VeilHook/Breakpoint.hpp`,
`src/breakpoint/BreakpointRegistry.{hpp,cpp}`,
`src/platform/windows/Win32SoftwareBreakpoint.cpp`,
`src/platform/UnsupportedSoftwareBreakpoint.cpp`, the 900-series taxonomy in
`include/VeilHook/Error.hpp` / `src/error.cpp`, and
`Capability::SoftwareBreakpoint` in `src/platform.cpp`. Evidence:
`tests/test_software_breakpoint.cpp` (lifecycle, unsupported sites, context
delivery and mutation, flags, multiple sites, RIP-relative/one-byte
relocation, concurrent threads, reentrancy, in-flight removal deferral,
unrelated-exception pass-through, earlier-handler coexistence) and
`docs/implementation/stage-reports/stage-10.md`. Hosted CI run `50375625074`
on `82615d0` passed 9/9.
