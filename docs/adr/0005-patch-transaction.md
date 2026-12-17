# ADR 0005 — Patch transaction

- Status: **Accepted**
- Date: 2026-12-15
- Last revised: 2026-12-18
- Stage: 4
- Owner approval: approved (2026-12-18)

## Context

PRD §7.4 defines a ten-step activation transaction and requires that a patch
which can leave executable code partially modified never reports ordinary
success. PRD §11.2 forbids silently downgrading Safe to Unsafe. PRD §7.5
requires Safe mode to reject cases where coordination cannot establish its
conditions.

## Proposed decision

1. **A patch is a plan plus a transaction.** The plan is pure data (target,
   original bytes, replacement bytes, strategy, trampoline reference). The
   transaction applies it.
2. **The ten steps are explicit and individually observable**: prepare, snapshot,
   coordinate, revalidate, commit, flush, verify, publish, resume, and on failure
   roll back. Each step can be failure-injected in tests.
3. **Revalidation is mandatory and separate from the snapshot.** It exists
   precisely to catch an external writer between preparation and commit.
4. **Rollback failure is a distinct outcome.** `RollbackFailed` and
   `TargetStateIndeterminate` are not "the patch failed"; they mean the target
   state is unknown and the caller must not continue as if nothing happened.
5. **Strategy selection is explicit.** Coldpatch and hotpatch are separate plans;
   hotpatch is only chosen when the layout is proven compatible
   (`PatchLayoutNotHotpatchable` otherwise).
6. **Nothing is published before verification.** The dispatcher/registry state
   becomes visible only after the committed bytes are verified.

## Open questions requiring prototype evidence

- Whether the commit can be made atomic for the whole displaced region, or whether
  a torn read is unavoidable and must be described instead.
- How to bound the time threads are held during coordination so the library
  cannot deadlock against a thread that is itself hooking.
- Whether verification should re-decode or byte-compare (both are proposed; cost
  differs).

## Consequences if accepted

The transaction boundary is what makes rollback meaningful. It also makes every
failure path a designed state rather than an accident, which is why failure
injection is a Stage 4 acceptance criterion rather than an afterthought.

## Implementation note (Stage 4, 2026-12-18)

Implemented as proposed in `src/patch/PatchTransaction.{hpp,cpp}`; see
`docs/architecture/patch-transaction.md` and
`docs/implementation/stage-reports/stage-4.md`. Status: **Accepted** by the
owner on 2026-12-18, with Stage 4 signed off the same day; hosted CI run
`50142298572` (`a8757a5`) was still running its `clang-tidy` job at the
time of approval — the other eight jobs had passed — and its final
conclusion is recorded in the stage report. Evidence gathered:

- All six items are realized in code: plan-as-data, ten observable steps,
  separate mandatory revalidation under coordination, distinct
  Indeterminate outcome, explicit hotpatch rejection (501), and
  publish-after-verify-only.
- Failure injection exists at every phase (`TransactionControls::inject_failure`)
  plus coordinator/memory/sink fakes; tests assert byte-exact rollback and
  outcome classification for each injected phase.
- Open questions: the commit is **not** atomic (quiescence is relied upon,
  a torn read past coordination is not excluded); no coordination time bound
  exists yet; verification is byte-compare (chosen over re-decode for cost).
  These remain open for Stage 5.
