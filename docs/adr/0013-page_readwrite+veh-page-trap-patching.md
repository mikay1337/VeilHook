# ADR-0013 — PAGE_READWRITE + VEH Page-Trap Patching

- Status: **Accepted**
- Date: 2026-12-18
- Last revised: 2026-12-18
- Stage: 7
- Owner approval: approved (2026-12-18)

## 1. Context

The previous Stage 7 implementation used a patch-above strategy based on a project-defined x64 entry layout:

- Two `0x90` NOP bytes at the target entry.
- Five `0xCC` padding bytes immediately above the entry.
- A single-page patch block.
- Relative displacement validation.

This strategy is too dependent on a narrow target layout and is not suitable as the primary general-purpose patching strategy for VeilHook.

The project will investigate a page-protection-based patching strategy using:

- `PAGE_EXECUTE_READ` for normal executable state.
- `PAGE_READWRITE` during controlled patch transactions.
- Windows Vectored Exception Handling (VEH) for handling execute access violations.

This strategy is distinct from:

- MinHook-style patch-above.
- Windows x86 hotpatch ABI.
- `PAGE_GUARD`-based hooking.
- Hardware breakpoint hooking.

## 2. Decision

VeilHook will replace the previous Stage 7 HotPatchAbove implementation with a PAGE_READWRITE + VEH page-trap architecture.

The implementation must preserve the following principles:

1. Patch transactions and execution-fault recovery are separate responsibilities.
2. Page protection is managed at page granularity.
3. VEH handlers must remain minimal and must not perform complex patch operations.
4. Transparent execution recovery is a required design property.
5. Failure to restore bytes, page protection, or execution state must never be reported as successful.
6. Safe mode must reject configurations whose safety cannot be established.
7. There is no automatic fallback to HotPatchAbove or coldpatch.

This ADR authorizes architectural investigation and implementation planning. It does not establish that transparent recovery is already technically proven.

## 3. Terminology

### 3.1 Patch transaction

A controlled operation that changes target code bytes while managing page protection, verification, rollback, and publication of hook state.

### 3.2 Page trap

An execute access violation caused by attempting to execute a page currently protected as `PAGE_READWRITE` while DEP is active.

### 3.3 VEH recovery

The process-level exception-handling path that identifies a relevant execute access violation and coordinates recovery for a thread whose execution was interrupted.

### 3.4 Execution gate

A separately executable mechanism through which a trapped thread may wait for a page transaction to complete before resuming at its original instruction address.

The exact implementation of the execution gate remains an open technical decision.

### 3.5 Transparent execution recovery

After recovery, the affected thread must continue execution with the original architectural context preserved, including:

- General-purpose registers.
- RFLAGS.
- Stack pointer and stack contents.
- Relevant floating-point and SIMD state.
- Original instruction pointer and control-flow semantics.
- Any other context required by the supported Windows x64 ABI and execution environment.

## 4. Architecture

The design separates the following components.

### 4.1 PageProtectionManager

Responsibilities:

- Query and validate target page regions.
- Capture original page protection.
- Change protection to `PAGE_READWRITE`.
- Restore the original protection.
- Validate all pages affected by a patch range.
- Report protection transition and restoration failures.

Requirements:

- Never assume that all target pages use `PAGE_EXECUTE_READ`.
- Preserve the original protection information.
- Handle page boundaries explicitly.
- Do not claim that changing protection affects only the target function.
- Report incomplete or indeterminate restoration distinctly.

### 4.2 PageRegistry

Responsibilities:

- Track pages currently managed by VeilHook.
- Publish immutable or safely readable page metadata to the VEH handler.
- Associate page state with an active patch transaction.
- Prevent stale records from being accessed after removal.

Requirements:

- Exception-handler lookup must not require a blocking mutex.
- Registry records must remain alive while a VEH invocation may reference them.
- Publication and reclamation must have explicit synchronization semantics.
- Independent runtime or module copies must not be assumed to share a registry.

### 4.3 VehHandlerManager

Responsibilities:

- Register the process-level VEH handler.
- Maintain handler lifetime.
- Coordinate access to the PageRegistry.
- Deregister the handler only when it is safe to do so.

Requirements:

- Handler registration must be owned by a clearly defined runtime/module lifetime.
- No dangling handler code after module unload.
- No dynamic allocation, blocking mutex, or complex operating-system operations in the exception handler.
- Preserve correct behavior for exceptions not owned by VeilHook.

### 4.4 PageTrapHandler

Responsibilities:

1. Inspect the exception record.
2. Identify execute access violations.
3. Obtain the faulting instruction address.
4. Check whether the address belongs to a managed page.
5. Resolve the corresponding page transaction state.
6. Select the appropriate recovery path.
7. Return `EXCEPTION_CONTINUE_SEARCH` for unrelated exceptions.

The handler must not:

- Perform arbitrary patch construction.
- Allocate memory.
- Acquire blocking locks.
- Execute user callbacks.
- Perform complex logging.
- Assume that every access violation is a VeilHook page trap.

### 4.5 ExecutionGate

Responsibilities:

- Provide a safe continuation mechanism for a trapped thread.
- Wait until the associated page is executable and transaction state permits execution.
- Restore the original instruction context.
- Resume execution at the original faulting instruction.

Requirements:

- Preserve the complete relevant execution context.
- Avoid recursive execute faults.
- Avoid deadlocks with the patching thread.
- Avoid executing code from a page that is still non-executable.
- Handle transaction failure and cancellation.
- Have a defined behavior if the page cannot be restored.

The implementation mechanism is not yet approved.

### 4.6 PatchTransaction

Responsibilities remain consistent with the existing transaction architecture:

- Prepare.
- Snapshot.
- Coordinate.
- Revalidate.
- Commit.
- Flush instruction cache.
- Verify.
- Restore protection.
- Publish.
- Resume coordinated threads.
- Roll back on failure.

PatchTransaction must integrate with PageProtectionManager and PageRegistry without moving patching responsibilities into VEH.

## 5. Patch transaction lifecycle

The intended lifecycle is:

1. Prepare the patch and all required resources.
2. Validate every affected page and its original protection.
3. Register or activate the necessary page tracking.
4. Coordinate threads according to the supported thread-coordination policy.
5. Revalidate the target bytes and page state.
6. Change affected pages to `PAGE_READWRITE`.
7. Write the patch.
8. Verify the written bytes.
9. Flush the instruction cache.
10. Restore original executable protection.
11. Verify the restored protection.
12. Publish the new hook state.
13. Release coordinated threads.
14. Retire temporary tracking state only after it is safe.

The ordering must be refined alongside the execution-gate design. In particular, the project must not assume that all possible execution attempts are covered by a thread snapshot.

## 6. Failure semantics

The following outcomes must be distinguishable:

- `Failed`: operation failed and the original state is verified as restored.
- `RolledBack`: patch changes were reverted successfully.
- `Indeterminate`: byte state, page protection, or execution state cannot be proven.
- `Succeeded`: patch and required protection transitions were verified.

A failure to restore executable protection must not be treated as an ordinary patch failure.

A page left in `PAGE_READWRITE` must never be reported as a successfully enabled hook.

A failed rollback must not trigger an unsafe automatic retry.

## 7. Concurrency and safety constraints

### 7.1 Page granularity

Windows page protection applies to complete pages.

A target function may share a page with unrelated functions or data. All such content is affected by the temporary protection transition.

### 7.2 Thread coordination

Thread coordination remains necessary.

The existing thread coordinator has known limitations, including thread creation after a snapshot and limitations in determining whether a thread may execute affected code.

VEH recovery must not be treated as proof that these limitations have disappeared.

### 7.3 Exception context

The VEH handler executes in exception context.

The implementation must avoid operations that can block, allocate, or recursively trigger exceptions.

### 7.4 Transparent recovery

Transparent recovery is mandatory for the intended production design.

If the implementation cannot prove context preservation and safe continuation, the corresponding configuration must not be exposed as supported.

### 7.5 Safe mode

Safe mode must reject a configuration when:

- Page boundaries cannot be validated.
- Original protection cannot be captured or restored reliably.
- The required execution recovery mechanism is unavailable.
- The page registry cannot guarantee safe lifetime.
- Transaction rollback cannot establish a known state.
- The target or affected page state cannot be proven safe.

## 8. Testing requirements

### Page protection tests

- Capture and restore original protection.
- Multiple pages.
- Page-boundary patch ranges.
- Protection transition failure.
- Protection restoration failure.
- Original protection preservation.

### VEH tests

- Execute access violation filtering.
- Unrelated access violation forwarding.
- Unmanaged page forwarding.
- Managed page identification.
- Handler registration and deregistration.
- Concurrent handler invocation.
- Registry lifetime and reclamation.

### Execution gate tests

- Register preservation.
- RFLAGS preservation.
- Stack preservation.
- SIMD/FPU context preservation where required.
- Correct original instruction continuation.
- Multiple trapped threads.
- Transaction completion while threads are waiting.
- Transaction failure while threads are waiting.
- No recursive execute fault.
- No deadlock.

### Patch transaction tests

- Successful enable and disable.
- Failure at every transaction stage.
- Rollback verification.
- Protection restoration failure.
- Byte verification failure.
- Concurrent execution attempts.
- Thread churn.
- Page sharing with unrelated code.

### Build matrix

Retain the existing Stage 7 validation matrix:

- MSVC Debug.
- MSVC Release.
- Shared build.
- clang-cl.
- ASan where supported.

Hosted CI must be verified separately.

## 9. Migration from previous Stage 7

The following previous design elements are no longer the Stage 7 strategy:

- `BuildHotPatchPlan`.
- `patch_above_address` as the primary patch strategy.
- `kHotPatchEntryBytes`.
- The requirement for `90 90` entry bytes and five `CC` padding bytes.
- `Capability::InlineHotPatch`.

The following work should be preserved where still applicable:

- RDI nonvolatile-register regression test.
- OriginalView lifetime tests.
- Patch transaction tests.
- WriteBlock bounds and overlap validation where relevant to the replacement design.
- Existing thread coordination tests.
- Existing rollback and failure-injection infrastructure.

The old implementation must not be committed as the new Stage 7 implementation.

## 10. Open questions

The following questions require technical investigation before implementation is approved:

1. Can an execution gate transparently preserve the complete Windows x64 execution context?
2. How can a trapped thread safely wait without deadlocking the transaction owner?
3. How should the system handle a thread that begins executing a managed page after the thread snapshot?
4. How should multiple simultaneous execute faults on the same page be coordinated?
5. What happens when protection restoration fails while threads are waiting?
6. Can the design safely support pages shared by unrelated executable code?
7. What are the guarantees and limitations when several HookRuntime instances share one process-level VEH manager?
8. What is the safe teardown protocol when the library or module is unloaded?

These questions must be answered before declaring the execution-recovery architecture production-ready.

## 11. Consequences

### Positive

- No dependency on a special function-entry padding layout.
- A page-oriented patching architecture.
- Clear separation between patch transactions and exception recovery.
- Explicit failure semantics.
- A foundation for further investigation of page-trap-based execution control.

### Negative

- More complex process-level exception handling.
- Page-wide concurrency implications.
- More demanding lifetime and synchronization requirements.
- Execution-gate context preservation is technically difficult.
- Transparent recovery cannot be assumed without experimental proof.

## 12. Approval

Accepted by the owner on 2026-12-18, with Stage 7 signed off the same day.
The PAGE_READWRITE + VEH page-trap strategy is implemented in
`src/patch/PageTrap.{hpp,cpp}` (page registry and protection manager),
`src/platform/windows/Win32PageTrap.cpp` (VEH handler and execution
gate), and the `PatchTransaction`/`HookRegistry` integration; the
superseded patch-above layout is removed from the strategy. Hosted CI
run `50289579817` on `d934077` passed all five build presets,
clang-format, and both negative-gate jobs; its clang-tidy job failed on
one readability finding, fixed locally in `1b47179` (explicit
`PatchKind` enumerator values, local tidy exit 0) and pending a rerun.
Evidence: `docs/implementation/stage-reports/stage-7.md`. The strategy
remains GATED at the public surface (`Capability::PageTrapPatching` not
advertised; `patch_with_page_trap()`/`patch_with_hotpatch()` refused)
until the ExecutionGate safety proof's residual limitations (§8 gaps:
unload lifecycle, multi-runtime ownership, thread churn) are closed —
acceptance authorizes the architecture, not automatic exposure.