# ADR 0010 — Breakpoint architecture

- Status: **Accepted**
- Date: 2026-12-15
- Last revised: 2026-12-19
- Stage: 10–11 (Stage 10 software breakpoints and Stage 11 hardware
  breakpoints implemented; Stage 11 owner selections approved 2026-12-19)
- Owner approval: approved 2026-12-19 (Stage 10 scope: separate
  `BreakpointBuilder` + `BreakpointId` API; trampoline execute-and-return for
  original-instruction handling; process VEH + single `0xCC` trap mechanism;
  Stage 11 scope: `CurrentThread` only, enable captures the owner thread and
  lifecycle calls may come from any thread, optional `breakpoint_size`
  selector); Stage 10 signed off by the owner on 2026-12-19; Stage 11 signed
  off by the owner on 2026-12-19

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

Stage 10 delivered software breakpoints on Windows x64; during Stage 10
hardware triggers were named on the surface and rejected with
`BreakpointScopeUnsupported`. Stage 11 implements hardware breakpoints on the
same builder/registry surface. The owner selected (2026-12-19) the Stage 11
scope:

- **`CurrentThread` only.** `ThreadScope::AllThreads` (and an unset scope,
  which defaults to `AllThreads`) is rejected with
  `BreakpointScopeUnsupported`; new threads do not inherit breakpoints and no
  process-wide coverage is claimed.
- **Enable arms the caller; lifecycle works from any thread.** `build()`
  validates and reserves without touching debug registers.
  `EnableBreakpoint` arms the calling thread and captures its owner handle.
  `DisableBreakpoint`/`RemoveBreakpoint` may be called from any thread
  (owner updated via suspend/get/set/resume) and treat an exited owner
  gracefully.
- **Optional `breakpoint_size(bytes)` selector.** `BreakpointType` remains
  `Execute`/`Write`/`ReadWrite` (x64 has no read-only data mode); data widths
  are 1/2/4/8 bytes (default 1) and must be naturally aligned; Execute requires
  size 1; unsupported widths or alignment fail at build with
  `BreakpointInvalid`.

`Capability::MidHook` remains absent (ADR-0016 entry-boundary scope
unchanged).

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
   `BreakpointScopeUnsupported`. In Stage 10 hardware triggers were rejected
   with `BreakpointScopeUnsupported`; Stage 11 supersedes that with the
   hardware implementation in §2.3. `Capability::SoftwareBreakpoint` and
   `Capability::HardwareBreakpoint` are advertised on the supported
   configuration; `Capability::MidHook` remains absent.
6. **Slot exhaustion is an error, not a fallback.** The software registry uses
   a fixed 256-slot lock-free table; exceeding it returns
   `BreakpointSlotExhausted`. Stage 11's four debug-register slots likewise
   return `BreakpointSlotExhausted` rather than silently reusing one.

### 2.2 API and taxonomy

- Public header `include/VeilHook/Breakpoint.hpp`:
  `BreakpointId` (`std::uintptr_t`), `kInvalidBreakpointId`, trigger
  vocabulary (`TriggerKind`, `BreakpointType`, `ThreadScope`; declared in
  `Hook.hpp` to avoid the include cycle and exposed through `Breakpoint.hpp`),
  `EnableBreakpoint`/`DisableBreakpoint`/`RemoveBreakpoint`, and
  `BreakpointBuilder` with `source(uintptr_t)`,
  `trigger_with_software_breakpoint()`, `trigger_with_hardware_breakpoint()`,
  `breakpoint_type(...)`, `thread_scope(...)`, `breakpoint_size(size_t)`,
  `unsafe()`, `target(CreateRegisterHook(...))`, and `build()`.
- `BreakpointBuilder::target` reuses the Stage 9 register-context bundle,
  compile-time signature inspection (register views only; read-only callbacks
  cannot mutate), and thunk unchanged.
- Build request and dispatch kind are wired through
  `include/VeilHook/Hook.hpp` (`BreakpointBuildRequest`,
  `HookDispatchKind::SoftwareBreakpoint`); the breakpoint registry is
  separate from the hook registry. Stage 11 hardware triggers share the
  breakpoint registry and ID space (one breakpoint per site address across
  trigger kinds).
- Errors (`include/VeilHook/Error.hpp`, `src/error.cpp`,
  `ErrorCategory::Breakpoint`): 900 `BreakpointSlotExhausted`, 901
  `BreakpointScopeUnsupported`, 902 `BreakpointHandlerConflict` (pre-existing
  breakpoint taxonomy), and Stage 10's 903 `BreakpointInvalid`, 904
  `BreakpointNotFound`, 905 `BreakpointAlreadyExists`, 906
  `BreakpointAlreadyEnabled`, 907 `BreakpointNotEnabled`, 908
  `BreakpointUnsupportedInstruction`, 909 `BreakpointStateIndeterminate`.
  Stage 11 adds no error codes: hardware validation and lifecycle reuse this
  taxonomy (`BreakpointInvalid` for type/size/alignment/address/target,
  `BreakpointScopeUnsupported` for `AllThreads`/unsafe/unsupported
  configuration, `BreakpointSlotExhausted` for debug slots or registry
  capacity, `BreakpointStateIndeterminate` for backend failures).

### 2.3 Hardware breakpoints (Stage 11)

1. **Supported trigger kinds and sizes.** Hardware breakpoints use the x64
   per-thread debug registers (DR0–DR3 address, DR7 control). Exposed modes are
   `Execute` (`RW=00`, `LEN=00`, size must be 1), `Write` (`RW=01`), and
   `ReadWrite` (`RW=11`); x64 has no read-only data-breakpoint mode, so none is
   exposed. Data widths are 1/2/4/8 bytes (default 1) and the data site must be
   naturally aligned to its width (`size > 1` requires `address % size == 0`).
   `build()` rejects unsupported widths, non-1 Execute sizes, misalignment,
   unsafe mode, `AllThreads`, missing address/target, and duplicate site
   addresses with the existing structured errors. A hardware breakpoint is a
   trigger, never a patch: no bytes are modified, no trampoline is prepared,
   and `build()` does not touch debug registers.
2. **Scope and thread policy.** Thread scope is explicit and `CurrentThread`
   only. `ThreadScope::AllThreads` (including the unset default) fails build
   with `BreakpointScopeUnsupported`; no process-wide coverage is claimed.
   New threads do not inherit hardware breakpoints (debug registers are
   initialized by the OS and not copied), and there is no thread-registration
   policy for new threads. `EnableBreakpoint` arms the calling thread and opens
   and retains an owning-thread handle so thread-id reuse cannot confuse
   ownership; a thread can have at most four enabled hardware breakpoints, and
   the lowest free DR0–DR3 slot on that thread is allocated. A fifth enabled
   hardware breakpoint on one thread returns `BreakpointSlotExhausted`.
   `DisableBreakpoint`/`RemoveBreakpoint` may be called from any thread and
   update the owner through the backend's suspend/get/set/resume seam; an
   owner that has already exited is treated as disarmed and its handle is
   released gracefully. Exited owners are also reaped on later hardware
   lifecycle calls. Handles are released on disable/remove/reset/destructor.
3. **Handler and context delivery.** The single process VEH installed for
   software breakpoints also handles `STATUS_SINGLE_STEP`. It claims the
   exception only when DR6 reports one of the four debug-register B bits and
   the registry finds a live armed hardware slot with that slot index owned by
   the current thread; otherwise it forwards untouched (a debugger
   single-step or unrelated single-step is never swallowed). For each claimed
   exception it builds the Stage 9 `X64SavedContext` from the faulting
   `CONTEXT`, dispatches every matching owned slot inline through the Stage 9
   register thunk (with the same inflight discipline as software), writes
   mutated GPR/flags/XMM state back, clears the handled DR6 B bits, and
   reconciles DR0–DR3/DR7 from the registry before continuing. Execute hits
   are delivered before the instruction executes (`Rip` = site,
   `ExceptionAddress` = site) and the handler sets the x64 resume flag (RF) so
   the instruction executes once without retriggering; Write/ReadWrite hits
   are delivered after the access (`Rip` = next instruction) and need no RF.
   A hit in a disable window is still claimed while the slot is armed, skips
   the callback, and is cleared by reconciliation.
4. **Lifecycle, reclamation, and failures.** The Stage 11 backend seam
   (`HardwareBreakpointBackend`) keeps Win32 calls out of the core registry:
   capture/current-thread identity, exited check, complete DR0–DR3/DR7
   programming, and handle release. Backend failures map to
   `BreakpointStateIndeterminate` with the platform error code; a failed
   disarm quarantines the entry rather than silently releasing ownership.
   Removal reuses the Stage 10 handler epoch and Stage 9 bundle reclaim path
   (hardware has no trampoline range to coordinate): while a callback is in
   flight, `RemoveBreakpoint` returns `ReclamationDeferred` and ownership is
   retained until a retry after the handler drains. `ResetForTesting` releases
   captured handles as well as entries.
5. **Debug-register ownership.** On a thread with enabled hardware
   breakpoints the library programs the complete DR0–DR3/DR7 state from its
   registry. It does not preserve or arbitrate foreign debugger debug
   registers on those threads; debug-register ownership is exclusive while a
   breakpoint is enabled. This is documented alongside the existing VEH chain
   order contract.
6. **Capability.** `Capability::HardwareBreakpoint` is advertised only on the
   supported Windows x64 configuration; unsupported configurations compile a
   stub backend returning `BreakpointScopeUnsupported` and do not advertise
   the capability. `Capability::MidHook` stays absent.

## 3. Open questions — dispositions

- **VEH or a per-thread handler on Windows x64?** Resolved for Stages 10–11:
  one process-level VEH, registered first-in-chain, serves both software traps
  and hardware single-step dispatch. Per-thread VEH handlers are not used; the
  Stage 9 saved-context thunk runs inline on the faulting thread.
- **Coexistence with a debugger that also uses breakpoints.** Resolved as a
  documented ordering contract, not automatic arbitration: handlers installed
  earlier in the VEH chain run first, and handlers installed later run after
  the library's handler. The library claims only registered armed sites and
  owned hardware B bits; foreign `0xCC` bytes, unrelated single-step
  exceptions, and any other exception code are forwarded untouched. A
  debugger that must observe a trap at a registered library site has to be
  earlier in the chain; the library does not disable, step over, or rewrite
  another component's breakpoints. Hardware debug-register ownership is
  exclusive on threads with enabled hardware breakpoints (§2.3.5).
- **Whether hardware breakpoints can be migrated across thread creation.**
  Resolved for Stage 11: not implemented. Scope is `CurrentThread` only,
  `AllThreads` is rejected with `BreakpointScopeUnsupported`, new threads do
  not inherit breakpoints, and no process-wide coverage is claimed. A future
  process-wide feature would need an explicit thread-registration/create
  policy first.

Bounded limitations carried forward and documented:

- Thread churn during the trap window (same class as ADR-0013's caveat): a
  thread created between coordination boundaries can reach the site before
  coordination suspends it; safe-mode preconditions still apply.
- A kernel-delivered `STATUS_BREAKPOINT` at a site that has just been removed
  can theoretically be forwarded by another handler after removal; the slot
  is retired from lookup and the byte restored before reclamation, and
  reclamation also coordinates the trampoline range.
- Hardware cross-thread disarm suspends the owner for get/set/resume; a
  handler reconciliation on the owner can theoretically race with that
  suspend window. `dispatching` is cleared first and handler reconciliation
  excludes disarmed/retired slots, so any stale debug-register hit is claimed
  and cleared without invoking a callback; a suspended owner resumes with the
  registry's current program.
- Hardware breakpoints do not preserve foreign debugger DR0–DR3/DR7 state on
  a thread while enabled (§2.3.5).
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
- Hardware breakpoints are implemented in Stage 11 and
  `Capability::HardwareBreakpoint` is advertised on the supported
  configuration; `Capability::MidHook` stays absent. Hardware triggers alter
  no code bytes and create no trampoline; debug registers are per-thread
  state, so scope and slot limits are explicit part of the contract.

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

Stage 11 owner selections were approved on 2026-12-19 (`CurrentThread` only,
enable captures the owner and lifecycle calls may come from any thread,
optional `breakpoint_size` selector); Stage 11 is signed off by the owner on
2026-12-19. Implemented in
`include/VeilHook/Breakpoint.hpp`, `include/VeilHook/Hook.hpp`,
`src/breakpoint/HardwareBreakpointBackend.hpp`,
`src/breakpoint/BreakpointRegistry.{hpp,cpp}`,
`src/platform/windows/Win32HardwareBreakpoint.cpp`,
`src/platform/windows/Win32SoftwareBreakpoint.cpp`,
`src/platform/UnsupportedHardwareBreakpoint.cpp`, and
`Capability::HardwareBreakpoint` in `src/platform.cpp`. Evidence:
`tests/test_hardware_breakpoint.cpp` (lifecycle, build validation/scope/size/
alignment, execute and data triggers across widths, read/write, slot
exhaustion and reuse, per-thread isolation/no inheritance/exited owner,
cross-thread disable, self-disable from callback, in-flight removal deferral,
unrelated single-step pass-through) and
`docs/implementation/stage-reports/stage-11.md`. Hosted CI run `50387808507`
on `8224cd4` passed 9/9.
