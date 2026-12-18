# ADR 0012 — Single-hook ownership and dispatch

- Status: **Accepted**
- Date: 2026-12-18
- Last revised: 2026-12-18
- Stage: 5–6
- Owner approval: approved (2026-12-18)

## Context

The owner removed same-address multihook and foreign-hook interoperability from
product scope on 2026-12-18 (ADR-0007 and ADR-0009 are Rejected). The remaining
product decisions are fixed:

- One registered VeilHook hook owner per target address per runtime instance
  (PRD §8.1).
- No callback chains or `call_next()` (PRD §6.4).
- No foreign-hook adapters, named-library detection, or chaining (PRD §9).
- No implicit multiple-manager sharing or process-wide ownership guarantee
  (PRD §8.2, §11.2).

The owner also selected the Stage 5 API shape on 2026-12-18: a MinHook-style
raw-address `HookId` (`std::uintptr_t`), free lifecycle and batch functions
(`EnableHook`, `DisableHook`, `RemoveHook`, `EnableAll`, `DisableAll`), and a
typed non-owning `GetOriginal<Fn>(id)` trampoline view. There is no move-only
hook handle and no destructor-based cleanup. `EnableAll` and `DisableAll`
operate on one documented hook table per loaded VeilHook runtime instance.

Stage 5 and Stage 6 still need an ownership, dispatch, and lifecycle contract
that is compatible with:

- ADR-0005 (Accepted): a patch is a transaction; nothing is published before
  verification; rollback and indeterminate outcomes are distinct.
- ADR-0008 (Accepted): trampolines and callback state are never freed while
  in-flight execution can still reach them.
- PRD §6.7 (HookId and lifecycle), §8 (single-hook dispatch and library
  copies), §10.3 (internal boundaries), and §11.2 (prohibitions).

Accepted by the owner on 2026-12-18, with Stage 5 signed off the same day.
The Stage 5 subset (builder, `HookId` lifecycle, batch, `GetOriginal<Fn>`)
is implemented in `include/VeilHook/Hook.hpp` and
`src/hook/HookRegistry.{hpp,cpp}`. Hosted CI run `50178168099` (`acd9cae`)
passed all nine jobs. Evidence:
`docs/implementation/stage-reports/stage-5.md`. Mechanism choices needing
prototype evidence (callback exception policy, deferred-reclamation
completion, batch failing-`HookId` reporting) remain open for Stage 6; they
do not block this acceptance.

## Decision

### 1. One registered owner per target address per runtime instance

Within one runtime instance, a target address has at most one registered
VeilHook owner. Ownership is reserved by `build()` and remains with that hook
while it is prepared, enabled, or disabled, until verified rollback or removal
satisfies the release conditions below. Same-address multihook,
multiple-handler composition, callback chains, `call_next()`,
ordering/priority models, and multiple-manager sharing are not supported. The
single-hook dispatcher must not reintroduce handler-chain behavior.

This rule is per target address only: ordinary independent hooks at different
target addresses are unaffected and expected (PRD §8.1).

### 2. Runtime-instance scope and the hook table

The ownership boundary is the in-process VeilHook runtime instance: one loaded
copy of the library. A shared-library build has one runtime instance per loaded
library instance (shared by modules using that loaded copy); each independently
statically linked copy of VeilHook in one process is a separate runtime
instance. The current runtime instance owns one internal hook table keyed by
target address. The public free functions operate on that table. No public
runtime or manager object is defined by the Stage 0 headers or this ADR; the
internal representation and synchronization of the table require Stage 5
design evidence.

This documented module-scoped table is permitted and required for `EnableAll`
and `DisableAll`; it is not a process-wide singleton guarantee.

- Independent runtime instances do not share hook-table state.
- Separate statically linked copies do not share ownership or batch coverage.
- `EnableAll()` and `DisableAll()` affect only hooks in the calling runtime
  instance's hook table. They do not operate on hooks owned by another runtime
  instance or static copy.
- No process-wide or cross-module duplicate-detection, ownership-coordination,
  or batch-coverage guarantee is claimed. These limitations must be visible in
  public documentation (PRD §8.2, §11.2).
- Byte validation can reject an already-modified target, but it is not a
  universal replacement for shared ownership coordination: it checks the
  validated range at build or revalidation and cannot coordinate two runtime
  instances or copies that race to modify the same target.

### 3. HookId reservation and published hook state

Reservation and publication are distinct concerns.

#### 3.1 HookId identity and build-time reservation

- `build()` returns `Result<HookId>`. `HookId` is a plain target address
  (`std::uintptr_t`; `0` is invalid). It has no generation tag. On Windows x64,
  converting a function pointer to this address type is a documented platform
  convention; callers must not assume that conversion is portable beyond the
  documented ABI contract.
- Before any target mutation, a successful `build()` must atomically insert an
  ownership reservation entry into the current runtime instance's hook table,
  keyed by target address. Concurrent builds for the same address in one
  runtime instance are serialized; exactly one wins and the others fail with
  `HookAlreadyExists` (600, lifecycle). Only one reservation/transaction may own
  the address.
- `build()` validates and prepares resources without modifying target execution
  flow. It does not publish active dispatcher state. The reservation is an
  ownership/lifecycle entry, not proof that the target has been patched.
- Reservation is held from successful build while the hook is prepared,
  enabled, or disabled, and until the release conditions in §4 are met. A
  prepared-but-disabled hook therefore retains ownership; a second build or
  hook at the same address in the same runtime instance is refused with
  `HookAlreadyExists` and must not overwrite the existing owner.
- On a verified rollback (pre-state restored and verified, ADR-0005
  `RolledBack`), the pending reservation must be released. The caller must
  rebuild the hook before trying again.
- On an indeterminate transaction outcome (`RollbackFailed` /
  `TargetStateIndeterminate`, or a resume failure after commit and publish per
  ADR-0005), ownership must not be silently released for another hook to
  overwrite an uncertain target. The entry is retained/quarantined and the
  caller must not proceed as if nothing happened.
- Because `HookId` is an address without a generation tag, after removal
  completes and the same address is hooked again, an old ID value refers to the
  new hook. Stale-ID/ABA behavior is a documented caller responsibility; a
  caller must not reuse an ID across removal and rebuild.

#### 3.2 Published hook state

- Active dispatcher state becomes visible only after patch verification,
  consistent with ADR-0005 item 6 and PRD §7.4 step 8. The build-time
  reservation entry must not redirect execution or be advertised as an active
  hook before verification.
- The registry stores the single published hook record per address, not code.
  It must not depend on a particular instruction decoder or own instruction
  encoding (PRD §10.3).
- The registry must be safe for concurrent dispatch once published, using
  state published consistently after the patch is verified (safety-model §5).
- Exact registry synchronization and publication mechanics require prototype
  evidence; the behavioral guarantees above are required regardless of
  mechanism.

### 4. Lifecycle, removal, and batch operations

- `EnableHook(id)` performs the ADR-0005 activation transaction. It must
  revalidate the target immediately before commit, publish active dispatcher
  state only after verification, release the reservation after a verified
  rollback, and retain/quarantine ownership after an indeterminate outcome.
  Unknown, removed, invalid, or already-enabled IDs must produce structured
  lifecycle errors (`HookNotFound`, `HookRemoved`, `HookInvalid`,
  `HookAlreadyEnabled`, or an equivalent existing code as defined by Stage 5).
- `DisableHook(id)` stops new dispatches and disables/restores the interception
  according to the backend contract. Existing in-flight calls may continue
  (PRD §6.7, §7.6; ADR-0008). Disabling does not release target ownership and
  may retain callback/trampoline resources for later re-enablement. A second
  hook at the same address in the same runtime instance remains refused with
  `HookAlreadyExists`; disabling is not a path to a second owner.
- `RemoveHook(id)` is the full-removal operation. It requests target
  restoration/removal and eventual resource reclamation. Ownership is released
  only after the reclamation contract in ADR-0008 is satisfied: no in-flight
  execution can still reach the trampoline, callback closure, hook record, or
  generated code. It may fail or return `ReclamationDeferred`. Deferred
  reclamation is a reported outcome, not a hidden success; while it is
  deferred, the hook entry and address ownership remain and the ID must not be
  treated as reusable. There is no `RemoveAll` operation in this API.
- A built-but-never-enabled reservation does not need target restoration, but
  it must still be released explicitly by `RemoveHook(id)` (or by a verified
  rollback during activation). There is no RAII handle or destructor to do
  this automatically. Callers must call `RemoveHook(id)` for prepared, enabled,
  or disabled hooks, including before unloading code that contains a hooked
  target.
- `EnableAll()` and `DisableAll()` operate on the current runtime instance's
  hook table in deterministic order. Each hook's lifecycle transaction is
  independent and the batch is not atomic. They attempt all hooks, keep prior
  successful changes applied, return the first structured error, and stop
  immediately if an outcome is indeterminate (`RollbackFailed` /
  `TargetStateIndeterminate`). `DisableAll()` does not release ownership or
  reclaim resources. Their exact handling of hooks already in the requested
  state is an open Stage 5 detail.
- Patch-modifying transitions follow ADR-0005 transaction and revalidation
  rules; a partially modified target or indeterminate outcome must not be
  reported as ordinary success.

### 5. `GetOriginal`, `HookContext`, and `call_original()`

- `GetOriginal<Fn>(id)` is a free function returning a non-owning typed view of
  the hook's trampoline entry. The caller supplies the signature/ABI contract,
  matching the responsibility for raw-address sources. It invokes the
  trampoline entry: the relocated original instructions followed by the
  mandatory transfer to the original continuation address
  (`target + block_size`), as defined by ADR-0004 and
  `docs/architecture/instruction-relocation.md` §4 (Stage 3 trampoline
  construction). It is not a direct call to the continuation address that
  skips the displaced instructions.
- The `GetOriginal` view is valid only while the hook remains registered and its
  trampoline is retained. It does not pin or extend lifetime and must not be
  used after `RemoveHook` / reclamation or with a stale/removed ID. Whether the
  view is callable while the hook is prepared or disabled, and whether invalid
  IDs are reported through `Result`, remain open Stage 5 details.
- `HookContext<Fn>` is a Stage 6 borrowed view passed as
  `const HookContext<Fn>&` (PRD §6.4). It offers only `call_original()`; there
  is no `call_next()`, chain position, or handler ordering, and no
  self-disable API (owner decision, 2026-12-18).
- `HookContext::call_original(args...)` invokes the same trampoline entry, only
  when a valid original continuation exists (PRD §6.4). The relocated
  instructions plus mandatory continuation contract from ADR-0004 applies
  identically to `GetOriginal<Fn>(id)` and `call_original()`.
- `HookContext` is a borrowed view, not an owning object. The reference is
  valid only during the callback invocation that received it. Retaining,
  copying, or using it after the callback returns is not supported by the
  current contract; whether any retained context needs an explicit ownership
  contract is an open question, and this ADR adds no public declaration for
  one.
- There is no self-disable operation. A patch/disable transaction must never
  run on a dispatching thread: the thread coordinator refuses a caller whose
  return chain passes through the hooked target, which is always true inside
  a callback (owner decision, 2026-12-18; both a flag+bypass self-disable
  model and a defer+epilogue-finalization model were deleted after crashing
  for this reason). Lifecycle operations happen on normal threads;
  `RemoveHook` returns `ReclamationDeferred` while a callback is in flight and
  the caller retries after calls drain.
- Actual interception removal/restoration and resource reclamation follow the
  ADR-0005 transaction rules and the ADR-0008 reclamation rules. Trampoline and
  callback storage must remain alive until no in-flight execution can access
  them.
- ADR-0008 remains authoritative for the reclamation algorithm. This ADR does
  not invent an asynchronous worker, epoch system, reference counter, or public
  API; the dispatch/scheduling mechanism remains an open question requiring
  prototype evidence.

### 6. Foreign or unexpected target patches are refused, not chained

- ADR-0009 remains Rejected and the owner decision of 2026-12-18 stands:
  foreign-hook adapters, named-library detection, foreign chaining, and the
  removed interoperability capability bits and error codes are out of scope.
- Safe mode rejects unexpected target state that it detects during generic
  build validation (PRD §7.2 item 11, for example `PatchStrategyUnavailable` or
  `PatchVerificationFailed`) or during enable revalidation (a target whose
  bytes changed between build and enable is rejected with `PatchTargetModified`,
  PRD §9; ADR-0005).
- This is detection of unexpected bytes within the validated range, not
  universal detection of all possible third-party hook modifications. VeilHook
  does not claim universal foreign-hook detection, and byte validation is not
  a substitute for shared ownership coordination across runtime instances (§2).
- No adapter contract exists, so no foreign continuation or automatic chaining
  is available. VeilHook must not infer a trampoline from bytes and label it
  safe without evidence (PRD §11.2). Unsafe mode does not silently create a
  valid original continuation where no supported continuation contract exists;
  it remains an explicit per-operation opt-in that still preserves internal
  integrity checks (PRD §7.3).

### 7. Cross-ADR consistency

- **ADR-0005 (Accepted):** build reserves ownership before mutation;
  publication is only after verification; verified rollback releases the
  reservation; indeterminate outcomes retain ownership and are never ordinary
  failures.
- **ADR-0007 (Rejected):** same-address multihook is removed; the single-hook
  dispatcher has no handler chain, `call_next()`, ordering, or priority.
- **ADR-0008 (Accepted):** in-flight execution and deferred reclamation are
  authoritative; removal releases ownership only after the reclamation
  contract is satisfied, with `RemoveHook` reporting deferred outcomes.
- **ADR-0009 (Rejected):** foreign-hook interoperability is removed.
- **ADR-0011 (Accepted):** the platform/capability model is unchanged; this ADR
  adds no capability bit and no process-wide runtime singleton guarantee. The
  Stage 5 public surface is documented in PRD §6.7.
- **PRD §10.3:** the registry must not depend on a specific instruction decoder;
  core must not call Win32 directly.

## Open questions requiring prototype evidence

- What internal abstraction and synchronization implement the runtime-instance
  hook table, including its module boundary and safe concurrent dispatch, while
  preserving atomic build-time reservation and publication-after-verification?
- Exact `ErrorCode` mapping and result shape for invalid, removed, or stale
  `HookId` values, and whether `GetOriginal<Fn>(id)` returns a plain view or a
  checked `Result` for invalid/removed IDs.
- Whether `GetOriginal<Fn>(id)` is callable while a hook is prepared or
  disabled, and how long its non-owning view remains valid across re-enable and
  deferred removal.
- In `EnableAll()` / `DisableAll()`, whether hooks already in the requested
  state are skipped or reported (`HookAlreadyEnabled` / `HookNotEnabled`), and
  how a caller identifies the failing `HookId` within the existing `Error`
  shape (which has no hook-ID field).
- Whether any retained `HookContext` use case requires an explicit ownership
  contract beyond the callback invocation. Lifecycle functions may not be
  called from inside a callback (owner decision, 2026-12-18; see §5).
- The deferred reclamation driver (ADR-0008's epoch/quiescence vs
  control-block question) under Stage 6 stress tests. ADR-0008 remains
  authoritative.
- How an indeterminate transaction outcome is surfaced and quarantined without
  a handle, how callers later resolve or retry cleanup, and how completion of
  deferred reclamation is observed before the `HookId` becomes reusable.
- Whether any explicit supported cross-runtime-instance coordination mechanism
  is ever introduced; none is part of current scope, and any such mechanism
  would need a new architectural decision.

## Consequences if accepted

The MinHook-style free-function surface keeps dispatch small — one hook, one
trampoline entry, no handler chain — while making the lifecycle explicit. The
behavioral guarantees (atomic build-time reservation before mutation,
publication only after verification, disabled hooks retaining ownership,
`RemoveHook` releasing ownership only after ADR-0008 reclamation) are explicit
and testable.

Because there is no RAII hook handle, callers own the obligation to call
`RemoveHook(id)`; prepared or active hooks are not reclaimed by scope exit.
Raw-address `HookId` values have no generation tag, so stale IDs and the
remove/rebuild ABA hazard are documented caller responsibilities. The
runtime-instance hook table makes deterministic `EnableAll` / `DisableAll`
possible, but batch scope is limited to that loaded library copy and claims no
process-wide or cross-module coverage.

Ordinary independent hooks at different target addresses remain unaffected.
Reintroducing same-address multihook, multiple-handler composition, or callback
chaining would require an explicit new architectural decision superseding
ADR-0007 and this ADR, and may require a breaking API change.
