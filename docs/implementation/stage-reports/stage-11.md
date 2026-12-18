# Stage 11 — Hardware breakpoint

- Status: **implementation complete; owner sign-off pending** — ADR-0010
  Stage 11 decisions accepted by the owner (recorded below and in ADR-0010
  §1, §2.3, §5).
- Date: 2026-12-19
- Branch: `v2` @ `8224cd4` (Stage 10 baseline `f4caf1b`); hosted CI run
  `50387808507` passed 9/9 (see §7).
- Scope: PRD §6.8 hardware-breakpoint surface and §12 Stage 11 only.
  Per-thread Windows x64 debug-register trigger; no process-wide/`AllThreads`
  coverage, no new-thread registration policy, no foreign debug-register
  preservation, no change to Stage 5–10 guarantees. `Capability::MidHook`
  stays absent. Software breakpoints (Stage 10) are not behaviourally changed:
  the shared VEH adds a hardware single-step branch and the registry keeps
  the software path intact.

This report mirrors the Stage 10 report structure.

---

## 1. What Stage 11 required

PRD §6.8 and §12 Stage 11:

- Windows x64 supported debug-register breakpoint types.
- Per-thread management and documented scope.
- Resource/slot allocation policy.
- Thread registration policy for process-wide behaviour, if implemented.
- Tests: execute/read/write cases supported by the backend; slot exhaustion;
  per-thread behaviour; thread creation and exit; multiple breakpoints on one
  thread; removal while a breakpoint is in flight.
- Acceptance: only OS-supported modes exposed; thread scope explicit; useful
  resource-exhaustion error; no process-wide coverage claim unless new threads
  are correctly handled.
- ADR/PRD constraints: hardware breakpoints are a trigger mechanism, not a
  patch/jump strategy; debug registers are per-thread; unsupported modes
  return structured errors (`BreakpointScopeUnsupported`); `Capability::MidHook`
  stays absent.

Owner selections recorded before implementation (ADR-0010 §1, §2.3):

- **`CurrentThread` only.** Implement `ThreadScope::CurrentThread`; reject
  `ThreadScope::AllThreads` with `BreakpointScopeUnsupported`; no process-wide
  claim; new threads do not inherit breakpoints; test/document thread creation
  and exit.
- **Enable owns; lifecycle anywhere.** `build()` validates and reserves
  without touching debug registers; `EnableBreakpoint(id)` arms on the calling
  thread and captures the owning-thread handle; `DisableBreakpoint`/
  `RemoveBreakpoint` may be called from any thread (owner modified via
  suspend/get/set/resume) and handle an exited owner gracefully.
- **Add `breakpoint_size` selector.** Keep `BreakpointType::Execute/Write/
  ReadWrite` (no read-only mode on x64); add optional
  `.breakpoint_size(bytes)` on `BreakpointBuilder`; data widths 1/2/4/8
  (default 1), must be naturally aligned; Execute requires size 1;
  unsupported widths fail at build with a structured error.

---

## 2. Verification environment

- Windows x64, MSVC (VS 18 Insiders) and clang-cl, via `vcvars64.bat`.
- Five CMake presets: `msvc-x64-debug`, `msvc-x64-release`,
  `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`.
- Real debug-register backend tested against per-thread DR0–DR3/DR7; no
  bytes patched and no trampoline.

---

## 3. What was built

| Area | Files |
| --- | --- |
| Public API | `include/VeilHook/Breakpoint.hpp` — Stage 10/11 breakpoint docs; `BreakpointBuilder::breakpoint_size(std::size_t)` selector (default 1; copied/moved); hardware build fills the request instead of rejecting it; `unsafe()`/`source()` comments cover both triggers. `include/VeilHook/Hook.hpp` — trigger vocabulary (`TriggerKind`, `BreakpointType`, `ThreadScope`) declared here to avoid the Breakpoint/Hook include cycle and exposed through `Breakpoint.hpp`; `BreakpointBuildRequest` carries `trigger`, `breakpoint_type`, `thread_scope`, `breakpoint_size` |
| Backend seam | `src/breakpoint/HardwareBreakpointBackend.hpp` (new) — `HardwareDebugSlot`/`HardwareDebugProgram` (four DR slots), `HardwareThreadIdentity`, `EncodeDebugControl` (DR7 local enables + RW/LEN encoding; Execute RW=00/LEN=00; Write RW=01; ReadWrite RW=11; sizes 1->00, 2->01, 8->10, 4->11), `HardwareBreakpointBackend` interface (`CaptureCurrentThread`, `CurrentThreadId`, `IsThreadExited`, `ProgramThread`, `ReleaseThread`) |
| Win32 backend | `src/platform/windows/Win32HardwareBreakpoint.cpp` (new) — `OpenThread` owner handle with get/set/suspend/query/synchronize rights; `WaitForSingleObject(handle, 0)` exited detection; current-thread direct or cross-thread `SuspendThread` -> `GetThreadContext(CONTEXT_DEBUG_REGISTERS)` -> `SetThreadContext` (DR0–DR3/DR6/DR7) -> `ResumeThread` with an RAII resume guard that covers every error path; handle release; failures return `BreakpointStateIndeterminate` with the platform error code |
| Registry | `src/breakpoint/BreakpointRegistry.hpp` + `.cpp` — `BreakpointSlot` carries `trigger`, `hardware_type`, `hardware_size`, atomic `owner_thread_id`, atomic `hardware_slot`, plus the shared `armed`/`dispatching` flags; `BuildHardware` validates capability, safety, scope, address, bundle/callback, type/size/alignment, handler registration, duplicate ID, and fixed 256-slot capacity without touching debug registers; `EnableHardwareLocked` reaps exited owners, captures the calling-thread handle, allocates the lowest free DR0–DR3 slot among live enabled hardware entries on that thread, publishes slot metadata before programming, returns `BreakpointSlotExhausted` on the fifth slot, and rolls back wiring + handle on program failure; `DisableHardwareLocked` clears `dispatching`, handles a missing/exited owner gracefully, programs remaining slots for the owner via the backend, quarantines on backend failure, releases the handle, and clears `armed`; software lookup ignores hardware slots; `LookupHardware` and `BuildHardwareProgram` are lock-free handler helpers; `SetHardwareBackendForTesting` seam; `ResetForTesting` releases handles and resets the backend; `Impl` destructor releases any remaining handles |
| VEH handler | `src/platform/windows/Win32SoftwareBreakpoint.cpp` — shared process VEH now also handles `STATUS_SINGLE_STEP`: claims only when DR6 B bits match armed hardware slots owned by the current thread; builds Stage 9 `X64SavedContext` at `context.Rip` (Execute: site; Write/ReadWrite: next instruction); dispatches every matching owned slot inline through the Stage 9 thunk with the shared inflight increment; writes mutated GPR/flags/XMM back; sets RF (`EFlags |= 0x10000`) for Execute hits; clears handled DR6 B bits; reconciles DR0–DR3/DR7 from the registry before `EXCEPTION_CONTINUE_EXECUTION`; disable-window hits are claimed but skip the callback; non-DR/unowned/unrelated single-step and all non-breakpoint exceptions return `EXCEPTION_CONTINUE_SEARCH` |
| Unsupported backend | `src/platform/UnsupportedHardwareBreakpoint.cpp` (new) — stub backend returning `BreakpointScopeUnsupported` on capture/program; capability is not advertised on unsupported configurations |
| Platform / build | `src/platform.cpp` — `Capability::HardwareBreakpoint` advertised on the supported configuration (still absent on unsupported); `Capability::MidHook` absent; `CMakeLists.txt` and `tests/CMakeLists.txt` wiring for new sources and test executable |
| Errors | No new error codes: hardware reuses 900 `BreakpointSlotExhausted`, 901 `BreakpointScopeUnsupported`, 903 `BreakpointInvalid`, 904 `BreakpointNotFound`, 905 `BreakpointAlreadyExists`, 906 `BreakpointAlreadyEnabled`, 907 `BreakpointNotEnabled`, 909 `BreakpointStateIndeterminate` |
| Tests | `tests/test_hardware_breakpoint.cpp` (new, 11 cases / 186 assertions), `tests/test_platform.cpp` (HardwareBreakpoint now expected on supported configuration and absent on unsupported), `tests/test_software_breakpoint.cpp` (hardware rejection case now exercises `ThreadScope::AllThreads`), `tests/CMakeLists.txt` |
| Docs | `docs/adr/0010-breakpoint-architecture.md` (Stage 11 decisions/delivery/limitations), this report, `docs/implementation/roadmap.md` |

### Semantics (as implemented)

- **Trigger and build.** Hardware breakpoints program DR0–DR3/DR7; they never
  patch memory and never create a trampoline. Supported modes: `Execute`
  (size 1) triggers before the instruction; `Write` triggers after a write;
  `ReadWrite` triggers after a read or write. Data sizes 1/2/4/8 are encoded
  in DR7 length fields and data sites must be naturally aligned to the width.
  `AllThreads`/unset scope, unsafe mode, unsupported configuration, invalid
  size/alignment, missing address/target, and duplicates fail build with
  structured errors.
- **Scope and ownership.** Enabling arms only the calling thread; every
  successful enable captures an owning-thread handle (which stays stable even
  if thread IDs are later reused) and allocates the lowest free DR0–DR3 slot
  for that thread. There are four slots per thread; a fifth enabled hardware
  breakpoint on the same thread returns `BreakpointSlotExhausted`. New threads
  inherit no breakpoints; no process-wide coverage is claimed. Disable/remove
  from another thread updates the owner via suspend/get/set/resume; an exited
  owner is treated as disarmed and released. Exited owners are also reaped
  during later hardware enable/disable lifecycle calls. Handles close on
  disable/remove/reset/destructor.
- **Context delivery.** The Stage 9 `X64SavedContext` is built from the
  faulting `CONTEXT`: Execute sees `Rip` = site and executes after the handler
  resumes with RF set; Write/ReadWrite see `Rip` = next instruction. Mutable
  callbacks edit registers/flags/XMM state and the handler writes them back
  before continuing. Multiple owned DR6 bits dispatch every matching slot.
- **Disable window and removal.** Disabling clears `dispatching` first; a hit
  that races the disarm is still claimed while `armed` remains true, skips the
  callback, and is cleared by DR reconciliation. `RemoveBreakpoint` disables
  if enabled, retires the slot from lookup, and reclaims only after the handler
  epoch is quiescent; an in-flight callback makes it return
  `ReclamationDeferred` with the Stage 9 bundle/token retained until a later
  retry. Hardware removal has no trampoline range to coordinate.
- **Ordering and coexistence.** The same first-in-chain process VEH serves
  both triggers. A hardware hit is claimed only when DR6 reports a
  debug-register bit owned by an armed hardware slot on the current thread; a
  manually raised or foreign `STATUS_SINGLE_STEP` with no owned B bit is
  forwarded to later handlers (and earlier handlers run first by VEH order).
  On threads with enabled hardware breakpoints the library programs the
  complete DR0–DR3/DR7 state; foreign debug-register preservation is not
  provided (documented exclusive ownership).
- **Callback reentrancy/lifetime.** Hardware callbacks use the same Stage 9
  bundle, thunk, inflight accounting, and termination policy as software
  callbacks. A callback may disable its own breakpoint (handler reconciliation
  makes the disarm stick); a callback may re-enter and nested dispatches
  behave like Stage 10.

### Defects found and fixed during bring-up

- **Cross-preset test isolation for synthetic single-step.** The unrelated
  single-step test raised `EXCEPTION_SINGLE_STEP` on the main test thread
  while an owned hardware slot was armed; when prior hits had left a DR6 B bit
  set on that thread, the handler correctly claimed the synthetic exception as
  owned (an artificial condition, not a real debug hit). The test now raises
  the synthetic single-step on a fresh thread that inherits no debug
  registers and therefore has no owned DR6 bit.
- **Stale exited-owner slot reuse.** Exited owners now clear their lock-free
  slot wiring and release the handle during lifecycle reaping so a reused
  thread ID cannot observe a stale slot; removal of the exited entry remains
  graceful.
- **Tidy findings fixed before sign-off.** Signed-char slot indexing was cast
  through `unsigned char`; handler truncation uses `std::min`; the matched
  slot pointer is `const`; `Impl` declares its deleted special members; test
  fixtures are `const` where no page allocation is needed; the slot array is
  `std::array<volatile std::uint8_t, 5>`.
- **clang-cl warning-as-error.** An unused lambda capture in the build
  validation test removed.
- **Self-disable lifecycle coverage.** Added a callback self-disable case to
  prove handler DR reconciliation and re-enable after self-disarm.

---

## 4. Tests and evidence

`tests/test_hardware_breakpoint.cpp` — 11 cases / 186 assertions (Debug):

| Case | Coverage |
| --- | --- |
| capability and hardware breakpoint lifecycle | capability advertised; build reserves without touching debug registers; write before enable does not hit; enable/disable/remove; double enable `BreakpointAlreadyEnabled`; double disable `BreakpointNotEnabled`; re-enable; removed-id errors for enable/disable/remove |
| build validates hardware mode, scope, size and alignment | AllThreads and unset default scope `BreakpointScopeUnsupported`; unsafe `BreakpointScopeUnsupported`; missing address `BreakpointInvalid`; missing target `NotConfigured`; Execute size 2 `BreakpointInvalid`; data size 3 `BreakpointInvalid`; unaligned 8-byte `BreakpointInvalid`; duplicate site reservation `BreakpointAlreadyExists` |
| execute breakpoint fires before the instruction and applies register edits | Execute size 1 fires before execution; callback sees `Rip` = site and edits `rcx`, changing the function result; repeated calls hit each time; remove stops delivery |
| write breakpoints support 1, 2, 4 and 8 byte widths | all four DR slots enabled simultaneously on one thread; each width hits only its own site; written values preserved |
| read/write breakpoint fires on reads and writes | ReadWrite size 8 fires on both a write and a read; remove stops both |
| slot exhaustion and slot reuse on one thread | four enabled hardware breakpoints succeed; fifth returns `BreakpointSlotExhausted`; disabling one frees a slot and re-enabling the fifth succeeds |
| per-thread scope, no inheritance, and exited owner cleanup | child thread does not inherit main's Execute breakpoint; worker arms its own data breakpoint, main's write does not hit, worker's write hits; after worker exits, enabling a new main breakpoint reaps the exited slot; exited entry removes cleanly |
| disable from another thread disarms the owner | cross-thread `DisableBreakpoint` clears the owner's debug registers; later main-thread writes do not hit; re-enable on main works |
| a callback can disable its own breakpoint | callback calls `DisableBreakpoint` on its own id successfully; later writes do not dispatch; re-enable arms again and hits |
| removal while a hardware hit is in flight is deferred | callback blocks; concurrent `RemoveBreakpoint` returns `ReclamationDeferred`; shared token stays alive; after callback releases, retry removes and destroys token; site no longer triggers |
| unrelated single-step exceptions pass through | synthetic `STATUS_SINGLE_STEP` on a fresh thread reaches a trailing VEH and does not dispatch the breakpoint; the real hardware write hit still dispatches once and does not reach the trailing handler |

Existing suites updated where required (`tests/test_platform.cpp`,
`tests/test_software_breakpoint.cpp`, `tests/CMakeLists.txt`) and still
passing.

---

## 5. Commands run and results

All commands run locally (under `vcvars64.bat` where needed):

- `cmake --preset <preset> && cmake --build && ctest`
  - `msvc-x64-debug`: 22/22 passed
  - `msvc-x64-release`: 22/22 passed
  - `msvc-x64-shared`: 23/23 passed (includes `test_export`)
  - `clang-cl-x64-debug`: 22/22 passed
  - `msvc-x64-asan`: 22/22 passed
- Direct Stage 11 binary (Debug): 11 cases / 186 assertions passed.
- `clang-format --style=file -i` over the touched C++ set, followed by
  `--dry-run --Werror`: clean.
- `clang-tidy` with CI's flags over the first-party debug compile database
  (including the new hardware backend, handler, registry and tests): 0
  findings. Findings fixed during bring-up are listed in §3.
- `git diff --check`: clean (line-ending warnings only).

---

## 6. Unresolved items

- **Owner sign-off pending.** ADR-0010 Stage 11 decisions are accepted by the
  owner's selections; Stage 11 final review/sign-off remains.
- **`AllThreads`/process-wide scope is not implemented.** Hardware scope is
  explicit `CurrentThread` only; `AllThreads` and the unset default return
  `BreakpointScopeUnsupported`. New threads do not inherit breakpoints. A
  future process-wide feature requires an explicit thread-registration/create
  policy.
- **Debug-register ownership is exclusive** on threads with enabled hardware
  breakpoints: the library programs the complete DR0–DR3/DR7 state and does
  not preserve/arbitrate foreign debugger debug registers. VEH chain order
  remains the only coexistence contract with exception handlers/debuggers.
- **Bounded cross-thread disarm window.** Cross-thread disarm suspends the
  owner for get/set/resume; `dispatching` is cleared first and handler
  reconciliation excludes disarmed/retired slots, so any stale DR hit is
  claimed and cleared without a callback.
- **Mid-function sites remain a Stage 9 follow-on:** `Capability::MidHook`
  stays absent.
- **ADR-0013 §8 / ADR-0010 carried-forward gaps:** unload/teardown lifecycle,
  multi-runtime VEH ownership, thread churn during the software trap window,
  and the theoretical post-removal kernel `STATUS_BREAKPOINT` forwarding
  limitation.

---

## 7. Hosted CI final conclusion

**Passed.** Run `50387808507` on `8224cd4` (branch `v2`): all five presets
(`msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`,
`clang-cl-x64-debug`, `msvc-x64-asan`), `clang-format`, `clang-tidy`,
`unsupported configurations are rejected`, and
`x86 is rejected, opt-in does not claim support` — 9/9 jobs green. The
clang-tidy job ran CI's full `src` + `tests` invocation over the debug and
shared compile databases and passed with no findings.
