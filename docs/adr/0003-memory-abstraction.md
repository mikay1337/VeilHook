# ADR 0003 — Memory abstraction

- Status: **Proposed**
- Date: 2026-12-15
- Last revised: 2026-12-17
- Stage: 1
- Owner approval: pending

## Context

PRD §12 Stage 1 requires all memory operations behind platform interfaces:
query, read/write validation, protection change and restoration, executable
allocation, near-allocation for branch reachability, instruction-cache
maintenance, and RAII wrappers. PRD §10.3 requires memory operations to be a
separate layer: core code must not call Win32 directly, the decoder and
relocator must not own platform memory-protection policy, and unsupported
functionality must return a capability error rather than placeholder code.

ADR-0011 (`Accepted`) defines the concepts this layer consumes: `Platform`,
`Architecture`, `InstructionSet`, and `Abi` are separate (ADR-0011 §1);
`InstructionSet` selection may be target-specific rather than process-wide
(ADR-0011 §1); capability bits are grouped, only implemented features are
advertised, and runtime failures are not missing capabilities (ADR-0011 §3);
and Stage 0 `platform::Capabilities()` returns `Capability::None` because no
memory backend exists yet (ADR-0011 §3, §5).

Stage 0 currently declares no `MemoryOperations` or `ProtectionGuard` type in
`include/VeilHook/`. This ADR records the contract Stage 1 must implement; the
names used here describe that planned contract and are not existing source
declarations. Existing contracts referenced below are the Stage 0 error model
(`VeilHook::Result<T> = std::expected<T, Error>`, `ErrorCode` values in
`include/VeilHook/Error.hpp`, ADR-0002) and the capability model (ADR-0011).

## Proposed decision

1. **One interface, `MemoryOperations`, with value-typed results.** Every
   fallible method returns `Result<T>` (`VeilHook::Result<T>`) with
   `ErrorCode` values from ADR-0002 and never throws. A method that succeeds
   returns success; a backend operation that is not implemented fails with an
   explicit unsupported-capability error (`UnsupportedCapability`, 202) rather
   than a placeholder implementation. `MemoryOperations` does not advertise
   capabilities itself; what a compiled backend implements is reported through
   `platform::Capabilities()` (ADR-0011 §3). Runtime failures such as
   protection, access, page state, CPU availability, or synchronization errors
   are operation failures, not missing capabilities.

2. **Protection changes are RAII scoped, with explicit restoration and a
   non-throwing destructor fallback.** A `ProtectionGuard` owns the obligation
   to restore the previous protection of a region. Because a C++ destructor
   cannot return `Result<T>`, the contract distinguishes two paths:
   - **Explicit restoration.** `restore()` is the explicit operation through
     which the caller receives restoration success or failure as
     `Result<void>`. Failure is reported as
     `ErrorCode::MemoryProtectionRestoreFailed` (302), with the platform error
     code attached when available. On success the guard becomes inactive.
   - **Destructor fallback.** If the guard is still active when destroyed, the
     destructor attempts restoration of the saved protection. The destructor is
     non-throwing (`noexcept`) and never propagates an exception. It cannot
     return a `Result` and must not pretend it can.
   - **Destructor failure is not silently discarded.** A restoration failure
     during destructor fallback must be observable by some non-throwing
     mechanism. The repository has no global error-reporting subsystem in
     Stage 0; this ADR does not invent one. The choice of mechanism (for
     example a diagnostics sink, a configurable policy hook, a recorded failure
     counter, or another non-throwing observable outcome) is an explicit open
     question for Stage 1/owner decision, and must be settled before the guard
     is implemented. Until then the requirement is that the failure must not be
     silently ignored.
   - **Move-only.** `ProtectionGuard` is move-only: copying is deleted so two
     guards cannot both claim the obligation to restore one saved protection
     state. A moved-from guard is inactive. Moving transfers the restoration
     obligation; the moved-to guard is responsible for restoration.
   - **Ownership / lifetime relationship with the backend.** The guard holds a
     reference/pointer to the `MemoryOperations` implementation that performed
     the protection change and must not outlive that implementation. The guard
     must not be used after its backend is destroyed. The exact representation
     (reference, pointer, or internal token) is an implementation detail to be
     fixed in Stage 1; no public declaration is added by this ADR.
   - **Repeated restoration and failed explicit restoration.** Calling
     `restore()` on an inactive (already successfully restored, moved-from, or
     never-active) guard is a no-op that returns success without touching
     memory. If an explicit `restore()` fails, the guard remains active because
     the previous protection may not have been restored; the caller may retry
     `restore()`, and the destructor will still attempt fallback restoration if
     the guard is later destroyed while active. The destructor fallback follows
     the same non-throwing rule after a failed explicit restoration.
   - A failed restoration must not be reported as success, and callers must not
     assume the region protection was restored to the exact prior state after a
     failure.

3. **Near allocation is a separate operation with caller-supplied constraints.**
   Allocate-near is a distinct `MemoryOperations` operation, not a flag on an
   ordinary allocation, and the memory abstraction does not depend on any
   instruction encoding (in particular it does not know x64 `rel32`). The
   caller — normally the relocation layer (ADR-0004) — derives and supplies
   the address constraints from the target architecture's branch reachability
   rules; different architectures and instruction sets have different
   reachability constraints. The memory backend attempts to allocate within
   those constraints; it does not understand instruction encoding.
   - The operation must fail explicitly if no valid allocation satisfies the
     constraints (`ErrorCode::MemoryNearAllocationFailed`, 304), and invalid
     constraint/range inputs are rejected explicitly (`MemoryRangeInvalid`,
     305). It must never silently fall back to an allocation outside the
     requested range: a far allocation that silently breaks a branch is worse
     than a clear failure.
   - Constraint semantics must be unambiguous before implementation: the
     caller-supplied inputs (target anchor/reference address or allowed address
     range, required size, required alignment) must have explicit meaning,
     including whether an address range is inclusive/exclusive, whether the
     anchor is a reference address from which reachability is computed, and
     how alignment constrains candidate addresses. A constraint object carrying
     these fields is a possible design example only; this ADR adds no public
     API. The exact field/type shape remains a Stage 1/ADR decision.
   - The relocation layer (ADR-0004) owns translating an architecture's branch
     reachability (for example x64 `rel32` range as one architecture-specific
     example) into memory-allocation constraints; `MemoryOperations` only
     honors supplied constraints. No circular dependency is created: memory
     does not call the decoder/relocator, and the relocator does not perform
     allocation or protection changes itself.

4. **Instruction cache maintenance is explicit.** Cache maintenance is a
   `MemoryOperations` responsibility (on Windows this is the platform
   instruction-cache flush operation) performed after writes and never by the
   emitter or code generator. Failure of cache maintenance is a memory-layer
   operation failure; a generated code region is not ready for execution until
   cache maintenance has succeeded (see item 5 and ADR-0004).

5. **Executable-memory publication and W^X direction.** The responsibility
   boundary is:
   - **Code generation / emitter** produces bytes only. It does not allocate
     memory, change page protection, write to target memory, or flush
     instruction caches.
   - **`MemoryOperations`** owns allocation, protection changes, writing of
     generated bytes, and instruction-cache maintenance. `ProtectionGuard`
     owns the scoped protection save/restore contract.
   - **Code validator** (ADR-0004) validates the generated instruction stream
     before publication; validation is not the memory layer's role.
   - **Generated code is not considered ready for execution** until required
     validation, the required protection transition, and required cache
     maintenance have succeeded.
   - The intended policy direction is write-then-execute / W^X: do not use
     permanent RWX memory as the default. The exact per-platform sequence is
     not over-specified here because it is not yet implemented or proven on
     Windows x64; Windows protection APIs are a future implementation detail,
     not a claimed implementation fact. No Stage 1 prototype is implied to
     already satisfy W^X until tested.
   - Failed publication steps must not produce a partially active hook. The
     hook installation/lifecycle layer owns the overall transaction and
     rollback (ADR-0005); `MemoryOperations` reports each step's result and
     does not itself publish hooks. Thread coordination belongs to
     `ThreadCoordinator` (ADR-0006), outside `MemoryOperations`; hook lifecycle
     and publication are outside `MemoryOperations`.

6. **Mapped/executable validation is query-driven and time-local.** `Query()`
   reports memory-region information at query time: mapping, protection, and
   state as observed by that call. Query results do not guarantee that a
   subsequent `Read()` or `Write()` will succeed; memory state and protection
   may change between query and use. `Read()` and `Write()` must independently
   report their actual runtime failures rather than assuming a prior query
   authorized the operation. A successful query must never be treated as a
   permanent authorization or guarantee for future operations. The
   query-driven validation policy is preserved: validation is based on query
   results (for example for mapped/executable checks) and is not inferred from
   whether a read happens to succeed; validation must be repeated where the
   lifecycle requires current state (for example revalidation before patch
   commit, PRD §7.4).

## Layer boundaries (cross-ADR)

The boundary table below is shared with ADR-0004; memory rows are owned by
this ADR, decoder/relocation/validation rows by ADR-0004, and conceptual
platform/capability semantics by ADR-0011.

| Concern | Responsible layer |
|---|---|
| Decode bounded instruction bytes | `InstructionDecoder` (ADR-0004) |
| Interpret instruction metadata | Decoder/relocator (ADR-0004) |
| Calculate relocation and branch mappings | Relocator (ADR-0004) |
| Validate generated instruction stream | Code validator (ADR-0004) |
| Allocate memory | `MemoryOperations` |
| Change and restore protection | `MemoryOperations` / `ProtectionGuard` |
| Write generated bytes | `MemoryOperations` |
| Flush instruction cache | `MemoryOperations` |
| Synchronize threads | `ThreadCoordinator` (ADR-0006) |
| Activate/publish hooks | Hook installation/lifecycle layer (ADR-0005) |

Consequences of these boundaries: the decoder and relocator must not own
memory protection; the emitter must not perform memory allocation, protection
changes, or cache maintenance; the memory abstraction must not need to
understand x86 or ARM instruction encodings; the relocation layer derives
memory-allocation constraints without leaking instruction-specific logic into
the memory backend; dependencies point downward only, with no circular
dependency between memory, decoder/relocator, codegen, and hook lifecycle.

## Open questions requiring prototype evidence

Preserve these unresolved questions rather than pretending they are settled:

- **Destructor-fallback failure reporting mechanism.** How a non-throwing
  destructor fallback restoration failure is made observable without a global
  error subsystem (and without polluting the interface) requires an owner
  decision.
- **Guard/backend ownership representation and repeated-restore edge details.**
  The exact representation of the guard's link to the backend and the
  observable result of repeated failed restores need Stage 1 design/tests.
- **Region-query caching.** Start without caching unless a correct invalidation
  strategy is proven; a cache is a correctness risk if mappings change
  underneath it.
- **Near-allocation search strategy.** Satisfy caller constraints first;
  backend search preference (lower address, nearby hole, caller-supplied hint,
  etc.) is an implementation detail, not part of the memory contract.
- **Failure injection.** Prefer test doubles/decorators or fake
  `MemoryOperations` implementations instead of test-only methods in the
  production interface.
- **Write/cache-maintenance error code selection.** Existing `ErrorCode` has
  `MemoryReadFailed` (306) but no dedicated write-failure or cache-flush-failure
  code in Stage 0; mapping those failures to existing codes is an open
  decision (no new error code is added by this ADR).

## Consequences if accepted

Stage 2 and later depend on these exact semantics, so changing them later is
expensive. The interface must therefore be small enough to be defensible and
specific enough to be testable. In particular: Stage 1 acceptance requires
failure paths to restore prior protection where possible (PRD §12 Stage 1);
tests must cover region boundaries, invalid/unmapped addresses, protection
restoration, allocation alignment and near-range constraints, allocation
failure injection, and repeated allocation/free stress. Capability bits for
memory (`QueryMemory` 0, `ChangeProtection` 1, `ExecutableAllocation` 2,
`NearAllocation` 3, `FlushInstructionCache` 4; ADR-0011 §3) must only be
advertised once the corresponding operations are actually implemented. Stage 0
advertises `Capability::None` and this ADR does not change that.

## Stage 1 implementation notes (2026-12-17; pending owner review)

The status above remains `Proposed` / owner approval pending. This section
records how Stage 1 resolved the open questions in code and tests; it does not
retroactively approve the ADR. Evidence is in
`docs/implementation/stage-reports/stage-1.md`.

- **Destructor-fallback failure reporting.** `MemoryOperations` exposes
  non-throwing observability: per-backend atomic counters
  `DestructorRestoreFailures()` / `LastDestructorRestoreFailure()` (and
  `DestructorReleaseFailures()` / `LastDestructorReleaseFailure()` for
  `Allocation` destruction). `ChangeProtection` additionally accepts an optional
  `RestoreFailureHandler` callback plus opaque context, invoked from the
  non-throwing fallback with the `MemoryProtectionRestoreFailed` error. A failed
  explicit `restore()` is not counted as a destructor fallback failure.
- **Guard/backend ownership representation.** `ProtectionGuard` stores a raw
  `MemoryOperations*`, the applied spans and their previous protection, and the
  optional handler/context. It is move-only; moved-from and successfully restored
  guards clear that state and become inactive. Repeated `restore()` on an
  inactive guard succeeds without touching memory; a failed explicit `restore()`
  leaves the guard active and retryable.
- **Region-query caching.** Not implemented; each `Query()` calls
  `VirtualQuery` and query results are time-local. `Read()`, `Write()`,
  `Protect()`, and cache flush validate independently.
- **Near-allocation search.** `NearAllocationRequest` carries `anchor` as a
  search preference only, plus the hard constraints
  `[lowest_address, highest_address_exclusive)`, page-rounded `size`, and
  `alignment`. The Win32 backend searches upward from the anchor then downward
  in allocation-granularity steps, never outside the range, and fails with
  `MemoryNearAllocationFailed` when no candidate qualifies.
- **Failure injection.** Implemented through a test double
  (`tests/test_memory_fake.cpp`), not test-only methods in the production
  interface.
- **Write/cache-maintenance error codes.** Stage 1 appended
  `MemoryWriteFailed = 307` and `MemoryCacheFlushFailed = 308` in the 3xx group
  (ADR-0002: new codes are appended, never renumbered). `MemoryReadFailed = 306`
  remains the read-failure code.
- **Capability advertisement.** On the supported Windows x64 configuration
  `platform::Capabilities()` now advertises the five implemented memory bits
  (`QueryMemory`, `ChangeProtection`, `ExecutableAllocation`, `NearAllocation`,
  `FlushInstructionCache`). Other opt-in configurations report
  `Capability::None` and the memory factory returns an explicit
  `UnsupportedMemoryOperations` backend whose operations fail with
  `UnsupportedCapability`.
