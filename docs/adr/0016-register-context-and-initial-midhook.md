# ADR-0016 — Register-context hooks and the initial MidHook scope

- Status: **Accepted**
- Date: 2026-12-18
- Last revised: 2026-12-19
- Stage: 9 (PRD §6.6, §12 Stage 9)
- Owner approval: approved (2026-12-18, "A: entry-boundary (Recommended)");
  Stage 9 signed off by the owner on 2026-12-19

## 1. Context

PRD §12 Stage 9 requires an **x64 saved-context representation**,
`CreateRegisterHook` in read-only and mutable variants, typed register views
for selected x64 GPRs, an explicit instruction-site / mid-hook mode, and
resume semantics for the original instruction stream. Acceptance (§12 Stage 9,
roadmap):

- Register views map to saved context, not live register references.
- Read-only callbacks cannot mutate.
- MidHook resumes at a correct instruction boundary.
- Unsupported context components are explicit.

The PRD's §6.6 examples are entry-shaped (the callback observes `rax`/`rcx`
before the function body runs), and the existing Stages 5–8 machinery already
has everything an **entry-boundary** register hook needs: the trampoline
planner (displaced block + continuation), the cold/page-trap patch
transactions, the Stage 6 owned-bundle + `lock inc [r10]` inflight guard, and
the registry's build/enable/remove lifecycle. A true mid-function site would
additionally need a new raw-instruction source kind, mid-body patch plumbing
with murkier `GetOriginal` semantics, and boundary validation against a
function the library does not otherwise model — a materially larger surface.

The owner chose (2026-12-18) **option A: entry-boundary** for Stage 9:
the register hook fires at function entry, the saved context is the
pre-prologue state (rcx/rdx/r8/r9 hold the first arguments; stack arguments
sit past the shadow space), resume is into the trampoline entry, and true
mid-function sites are a documented follow-on. `Capability::RegisterContext`
is advertised; `Capability::MidHook` remains **absent** (no mid-site API is
offered, and no shadow API may pretend otherwise — PRD §10.3).

## 2. Decision

### 2.1 Canonical saved context + typed views

One canonical structure, `X64SavedContext`
(`include/VeilHook/RegisterContext.hpp`):

- `gprs[16]` in canonical register-number order (0=rax … 15=r15);
- `rflags`, `rip` (the hook site);
- `xmm[6]` (xmm0..xmm5, 16 bytes each).

Typed proxies are non-owning views over slots of this structure — never
references to live registers:

- `RegisterProxy<IsMutable>`; read-only aliases `RegRax`, `RegRcx`, …,
  `RegRsp`, `RegRip`; mutable aliases `RegRaxMutable`, … `RegR15Mutable`
  (no mutable rsp/rip alias exists).
- `FlagsProxy<IsMutable>` with per-flag accessors
  (`carry()`, `zero()`, `sign()`, `overflow()`, …).
- `CpuContextView<IsMutable>` (aliases `Reg`, `RegMutable`) — the full
  context: `rax()`…`r15()`, `flags()`, `rip()`, `rsp()`, `xmm(i)`,
  `set_xmm(...)`.
- `XmmProxy<IsMutable>` for individual xmm parameters.

**Read-only enforcement is type-level.** `RegisterProxy<false>` and
`FlagsProxy<false>` declare no assignment operators, so a callback typed
`[](const Reg& reg)` / `[](const RegRax& rax)` cannot mutate the saved
context through the public types. `RegRsp`/`RegRip` are read-only in both
modes. A mutable hook may modify only registers represented as mutable —
the `gpr<N>()` accessors on `CpuContextView<true>` return
`RegisterProxy<true>` except `rsp()`, which always returns
`RegisterProxy<false>`.

### 2.2 Compile-time signature inspection

`CreateRegisterHook(callable)` wraps the callback in
`RegisterHookTarget<Callable>`. At `.target(...)` the builder inspects the
callable's `operator()` signature (`detail::CallableTraits`):

- every parameter must be a supported view (GPR proxy, flags proxy, full
  context, or XMM proxy; by value or by reference) — anything else is a
  `static_assert` failure with a PRD §6.6 message;
- at most six XMM parameters are accepted (xmm0..xmm5 assigned in parameter
  order) — a seventh is a compile-time error, not a silent truncation;
- mutability is derived from the parameter types: a non-const parameter
  (or a by-value mutable proxy) makes the hook mutable; all-const
  parameters make it read-only.

The thunk (`RegisterHookThunk::Invoke(bundle, context*)`) materializes the
requested views as lvalues over the single canonical context and invokes the
callable. A throwing callback is terminated inside the thunk (same policy as
Stage 6: unwinding across the synthetic detour frame is undefined,
ADR-0008). The callback itself is owned by the hook in a
`RegisterHookBundle` (control block + callable), reusing the Stage 6
`HookControl` inflight discipline verbatim: the detour does
`lock inc [r10]` before the thunk, the thunk's `DispatchGuard` decrements
exactly once, and `RemoveHook` refuses with `ReclamationDeferred` while a
dispatch is in flight.

### 2.3 Generated detour and resume semantics

`BuildRegisterDetourStub` (HookRegistry.cpp) emits, for each dispatch:

1. `r10 = bundle`; `lock inc [r10]` (inflight++);
2. `sub rsp, FRAME` where FRAME = `sizeof(X64SavedContext)` (multiple of
   16, so the thunk `call` is ABI-aligned: entry rsp is 8 mod 16);
3. save rax, rip (= target), rsp (= entry rsp), the remaining GPRs, rflags
   (`pushfq`/`pop`), and xmm0..xmm5 into the frame at their canonical
   offsets;
4. `call rax` = `thunk(bundle, &context)` (rcx = bundle, rdx = rsp);
5. restore xmm0..xmm5, rflags (`push`/`popfq`), and GPRs 1..15 except rsp;
   restore rsp from its saved slot (== entry rsp); restore rax through r11;
6. `jmp [rip+0]` to the **trampoline entry** (inline absolute address).

Resume is trampoline-entry, deliberately **not** the continuation: the
restored (possibly mutated) registers must be live when the displaced block
executes, and the trampoline then falls into the continuation itself.
`GetOriginal` therefore keeps its Stage 5 meaning unchanged.

The frame never touches the caller's return-address cell or shadow space:
every slot is strictly below entry rsp. No push/pop imbalance is possible —
the only stack traffic is the balanced `sub`/`call`/restore sequence and the
`pushfq`/`pop` pair, both closed before the trampoline jump.

### 2.4 Availability and explicit unsupported components

Stage 9 advertises exactly: all 16 GPRs (mutable, except rsp which is
read-only), rflags (mutable via the flags proxy), rip (read-only), and
xmm0..xmm5 (mutable). Everything else is **explicitly unsupported**:

- xmm6..xmm15, YMM/ZMM state, MXCSR and x87 state: not preserved and not
  part of the Stage 9 contract. The public types simply do not offer them
  (a seventh XMM parameter is a compile-time error).
- True mid-function instruction sites: `Capability::MidHook` absent; there
  is no mid-site source API in this stage.
- Unsafe mode for register hooks: `build()` fails with
  `RegisterContextUnsupported`.

New error codes (1100s group, `ErrorCategory::RegisterContext` = 11):
`RegisterContextUnsupported` (1100), `RegisterHookInvalidParameter` (1101),
`RegisterHookInstructionSiteUnsupported` (1102). The last is reserved for
the follow-on mid-site work so the taxonomy exists before the feature does;
Stage 9 has no call site that throws it.

### 2.5 Capability gating

`Capability::RegisterContext` (bit 26) is advertised on the supported
configuration. `HookRegistry::Build` rejects a register-context request
when the capability is absent (`RegisterContextUnsupported`), when the
bundle is not configured (`RegisterHookInvalidParameter`), or when Unsafe
mode is selected (`RegisterContextUnsupported`) — never a silent downgrade
(PRD §5.4, §11.2).

## 3. Consequences

- Register views map to the saved context by construction; mutations apply
  exactly when the context is restored, before the displaced block runs.
- Read-only callbacks cannot mutate through the public types (no assignment
  operators on the const proxies) — compile-time tested.
- Stage 6/7 guarantees are untouched: callback lifetime, RDI rotation,
  patch transactions, rollback/failure-injection, thread coordination. The
  register detour reuses the owned-bundle inflight guard and the registry's
  reclamation coordination (the detour range is coordinated on removal
  exactly like a generated-code hook).
- Stage 9's PRD acceptance line "MidHook resumes at a correct instruction
  boundary" is satisfied in its entry-boundary form: resume is the
  trampoline entry, whose first byte is the correctly relocated displaced
  block, and the continuation is `target + displaced_size` by construction
  (Stage 3/4). True mid-function sites are deferred (below).

Deferred, documented:

- True mid-function instruction sites (`Capability::MidHook`, a Builder
  `.site(...)` source kind, mid-body patch plumbing, and its `GetOriginal`
  semantics) — a follow-on stage reusing this saved-context representation
  unchanged: only the patch site, the saved `rip`, and the resume target
  change.
- xmm6..xmm15 / YMM preservation if a later stage needs wider FP state.
- The `RegisterHookInstructionSiteUnsupported` (1102) code has no Stage 9
  throw site; it is reserved for that follow-on.

## 4. Approval

Accepted by the owner on 2026-12-18 ("A: entry-boundary (Recommended)").
Stage 9 signed off by the owner on 2026-12-19.
Implemented in `include/VeilHook/RegisterContext.hpp` (canonical context,
proxies, signature inspection), `include/VeilHook/Hook.hpp`
(`RegisterHookBundle`/`RegisterHookThunk`, `.target(RegisterHookTarget<...>)`
overload), `src/hook/HookRegistry.cpp` (`BuildRegisterDetourStub`, capability
gating, reclamation coordination), the 1100s error codes in
`include/VeilHook/Error.hpp` / `src/error.cpp`, and
`Capability::RegisterContext` in `src/platform.cpp`. Evidence:
`tests/test_register_hook.cpp` (read-only type constraints, mutable
writeback, individual proxies, all GPRs/flags, preservation, stack/ABI,
multi-thread, nested dispatch) and
`docs/implementation/stage-reports/stage-9.md`. Hosted CI run
`50359031972` on `5bd7ccd` passed 9/9 (the preceding run `50341258726`
failed only `clang-tidy` on test-only findings, fixed in `5bd7ccd`).
