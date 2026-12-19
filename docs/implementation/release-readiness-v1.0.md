# VeilHook v1.0.0 — Release Readiness Report

- Status: **APPROVED by the Project Owner on 2026-12-19; `v1.0.0` tag and release authorized.**
- Version: `1.0.0` (Windows x64, MSVC ABI — MSVC and clang-cl, static and
  shared)
- Date: 2026-12-19
- Branch / commit: `v2` @ `207b401` (Stage 13; based on the Stage 11 baseline
  `e106d73`). Hosted CI run `50420267532` is green.
- Review gate: ADR-0017 §2.2 — tag `v1.0.0` only after the owner reviews and
  accepts this report and the [Stage 13 report](stage-reports/stage-13.md).
- Related: [`../architecture/public-api.md`](../architecture/public-api.md),
  [`../architecture/safety-model.md`](../architecture/safety-model.md),
  [`../architecture/testing-strategy.md`](../architecture/testing-strategy.md),
  [`v1.0-api-abi-review.md`](v1.0-api-abi-review.md),
  [`stage-reports/stage-13.md`](stage-reports/stage-13.md), ADR-0017.

## 1. Release summary

VeilHook `1.0.0` is the first public Windows x64 release: a modern C++23,
Safe-by-default, in-process function and execution-flow hooking library. It
provides transactional coldpatch inline function hooks, generated-code hooks,
entry-boundary register-context hooks, software breakpoints, and per-thread
hardware breakpoints, with structured errors and explicit capability gating.

All Stages 0–11 deliverables are implemented, tested, documented, and
previously signed off except that Stage 3 remains marked `[~]` pending owner
review in the roadmap (its implementation and acceptance-criteria evidence are
green, including in the Stage 13 final suite; this report does not silently
change that status). Stage 12 (foreign-hook interoperability) was withdrawn by
owner decision and ADR-0009 is rejected; no interoperability surface ships.
Stage 13 adds hardening, stress/fuzz coverage, static analysis and ASan
coverage, report-only benchmarks, runnable examples, installed-consumer tests,
MIT licensing/notices, CPack ZIP packaging, documentation refresh, and the
API/ABI review.

No new backend capability was added in Stage 13. The advertised capability set
is unchanged from the signed-off Stage 11 baseline. No known critical
memory-safety, race, or lifecycle defect is open; all remaining issues are
documented limitations or open PRD §16 policy decisions (§4–§5).

## 2. Supported configuration

| Item | Supported v1.0.0 |
|---|---|
| OS / mode | Windows x64 user-mode, in-process |
| Language | C++23 |
| Compilers | MSVC and clang-cl (MSVC ABI / Win64) |
| Library kind | Static and shared DLL (`VeilHook.dll` + import library) |
| Presets verified | `msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan` |
| Sanitizer | MSVC/clang-cl AddressSanitizer |
| Package | CPack ZIP + CMake package (`find_package(VeilHook CONFIG)`, target `VeilHook::VeilHook`) |
| License | MIT (`LICENSE`), dependency notices in `THIRD_PARTY_NOTICES.md` |

Any other OS, architecture, or non-MSVC ABI is rejected at configure time
unless `VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON` is explicitly set; that opt-in
path reports itself as unsupported and advertises `Capability::None`.

### 2.1 Capability matrix

| Capability | Advertised | Boundary |
|---|---|---|
| `QueryMemory`, `ChangeProtection`, `ExecutableAllocation`, `NearAllocation`, `FlushInstructionCache` | Yes | Win32 x64 backend |
| `InstructionDecoding` | Yes | Zydis 4.1.1 / Zycore 1.5.1 x64 backend, private to the library |
| `InstructionRelocation` | Yes | x64 relocation/trampoline; unsupported patterns rejected explicitly |
| `InlineColdPatch` | Yes | Advertised patch strategy |
| `ThreadCoordination` | Yes | Windows x64 coordinator; may refuse; residual limits in §4 |
| `FunctionHook` | Yes | Direct, capturing/move-only owned, and `HookContext` callbacks; Safe mode |
| `GeneratedCode` | Yes | AsmJit 1.18.1 `CodeBuilder`; Safe default, explicit `.unsafe()` opt-in |
| `RegisterContext` | Yes | Entry-boundary saved context; GPR/flags/xmm0–xmm5 subset |
| `SoftwareBreakpoint` | Yes | `0xCC` + process VEH + execute-and-return trampoline |
| `HardwareBreakpoint` | Yes | x64 DR0–DR3/DR7, `ThreadScope::CurrentThread` only |
| `PageTrapPatching` | **No** | Internal ADR-0013 machinery gated; `patch_with_page_trap()` and deprecated `patch_with_hotpatch()` fail explicitly, no coldpatch fallback |
| `InlineHotPatch` | **No** | Deprecated alias value 0; old patch-above layout unsupported |
| `MidHook` | **No** | True mid-function instruction-site hooks deferred; register hooks are entry-boundary only |
| Foreign-hook interoperability | **No** | Stage 12 withdrawn / ADR-0009 rejected; no adapters, chaining, or `call_next()` |

## 3. Verification evidence

See the [Stage 13 report](stage-reports/stage-13.md) for full commands and
details.

- **Final local CTest matrix:** `msvc-x64-debug` 33/33, `msvc-x64-release`
  33/33, `msvc-x64-shared` 34/34 (adds `test_export`), `clang-cl-x64-debug`
  33/33, `msvc-x64-asan` 33/33. Inventory: 24 test executables + optional
  export test + 8 examples + `installed_consumer`.
- **Stress (§13.2):** `tests/test_stage13_stress.cpp` — 11 cases / 740
  assertions mapping scenarios 1–4 and 6–12 (PRD numbering has no scenario 5),
  with deterministic seeds (`VEILHOOK_STRESS_SEED`), bounded waits, explicit
  handling of documented coordination refusals, cleanup on failure, and
  failure injection for exhaustion/rollback.
- **Fuzz:** decoder and relocation fuzz suites retained; new
  `tests/test_codebuilder_fuzz.cpp` — 1 case / 46,166 assertions
  (`VEILHOOK_FUZZ_SEED`), 6,000 bounded Safe/Unsafe generated-code validation
  iterations with structured results and no crash/hang.
- **Static analysis:** `clang-format` 22.1.3 dry-run clean over
  `include,src,tests,examples,benchmarks,cmake` + `CMakePresets.json`;
  `clang-tidy` clean over `src,tests,examples,benchmarks` on the debug compile
  database and `tests/test_export.cpp` on the shared database (0 findings).
- **Sanitizer:** `msvc-x64-asan` passes the full 33-test inventory including
  stress, fuzz, examples, and installed consumer. No TSan/MSan/UBSan run is
  claimed on this Windows toolchain.
- **Examples:** all eight PRD §14 examples compile and run as CTest
  `example_*` on every preset/CI leg (basic replacement, capturing lambda,
  `HookContext` + `call_original()`, `call_original()` bypass, safe failure
  handling, explicit Unsafe generated code, register-context
  inspection/modification, lifecycle/batch).
- **Benchmark:** local full Release run (`schema veilhook-benchmark-v1`, 7
  measurements, 200,000 iterations/sample, 20,000 warmup, 7 samples, full
  CPU/OS/compiler/build/hook-config/method metadata) recorded in the Stage 13
  report. CI runs report-only smoke with no threshold.
- **Packaging / consumer:** static and shared CPack ZIPs verified to contain
  the library, public headers + generated `Config.hpp`, CMake package files,
  installed dependency artifacts, docs, `LICENSE`, and `THIRD_PARTY_NOTICES.md`;
  `installed_consumer` passes on all five presets.
- **API/ABI:** [review](v1.0-api-abi-review.md) found all documented public
  exports present among 158 shared-DLL exports, headers self-contained,
  package/version consistent at `1.0.0`; documented internal-export hygiene
  limitation and AsmJit public dependency.
- **Hosted CI:** green on the Stage 13 commit `207b401` — run
  [`50420267532`](https://github.com/mikay1337/VeilHook/actions/runs/50420267532),
  all nine jobs successful, 8 artifacts (`ci-evidence-*` per preset,
  `benchmark-msvc-x64-release`, `package-msvc-x64-{release,shared}`). Details,
  including the two hosted-only clang-cl/clang-tidy fixes, are in the
  [Stage 13 report](stage-reports/stage-13.md) §4 and §8.

## 4. Known limitations and unsupported cases

These are deliberate v1.0.0 boundaries, documented rather than silent gaps:

1. **Platform scope.** Windows x64 user-mode, MSVC ABI (MSVC/clang-cl), C++23
   only. Other platforms/architectures/ABIs are configure-time errors or
   explicitly unsupported opt-in builds advertising `Capability::None`.
2. **Mid-function hooks absent.** `Capability::MidHook` is not advertised.
   `CreateRegisterHook` operates only at function entry on the pre-prologue
   saved context; true mid-function sites are deferred and
   `RegisterHookInstructionSiteUnsupported` is reserved.
3. **Register-context subset.** Saved/mutable: all 16 GPRs except `rsp`
   (read-only) and `rip` (read-only), `rflags`, and `xmm0`–`xmm5`. `xmm6`–
   `xmm15`, YMM/ZMM, MXCSR, x87, and debug state are neither offered nor
   preserved. Views are borrowed for the callback invocation only.
4. **Page-trap/hotpatch gated.** `PageTrapPatching` is not advertised;
   `patch_with_page_trap()` and deprecated `patch_with_hotpatch()` fail
   explicitly. `InlineHotPatch` is absent. There is no silent downgrade to
   coldpatch.
5. **Unsafe scope.** Explicit `.unsafe()` is supported only for generated-code
   hooks (`CreateCodeHook`), relaxing ABI/clobber analysis while retaining
   structural validation (terminal flow, stack balance, decoding, etc.).
   Unsafe requests for function hooks, register hooks, and breakpoints fail
   with structured errors.
6. **Thread-coordination residual limits (Stage 4, carried).** Coordination is
   a stop-the-window rendezvous with heuristic caller-stack detection, not a
   stop-the-world guarantee. Post-snapshot thread creation races, loader-lock
   deadlock hazards, non-atomic five-byte commit against uncoordinated readers,
   and absence of a coordination watchdog/time bound remain. Coordination may
   refuse with `ThreadCoordinationFailed`; callers must treat refusals as
   normal outcomes and must not retry indefinitely. Lifecycle operations can
   refuse a caller whose return chain passes through the protected target.
7. **No atomic commit guarantee.** Coldpatch byte commit is not atomic against
   a thread that is not coordinated; revalidation aborts on external target
   modification (`PatchTargetModified`), and pre-existing unexpected target
   patches/`0xCC` sites are rejected in Safe build or revalidation.
8. **Deferred removal and manual cleanup.** `RemoveHook`/`RemoveBreakpoint`
   may return `ReclamationDeferred` while in-flight state has not drained;
   ownership remains until a later retry. There is no handle/destructor
   automatic cleanup: callers must remove every prepared/enabled/disabled
   hook and registered breakpoint, including before unloading code containing a
   target or site. Executable memory is never freed while another thread may
   still execute in it.
9. **Stale IDs and borrowed views.** `HookId` and `BreakpointId` are raw
   addresses with no generation tag; stale-ID/ABA behavior is caller
   responsibility. `GetOriginal<Fn>`, `HookContext<Fn>`, register views,
   breakpoint views, and `Error::Message()` are non-owning/borrowed with
   documented lifetimes. `Error::ToString()`/`Version::ToString()` allocate and
   are diagnostic-only.
10. **Callback exception policy (shipped behavior; PRD §16 item).**
    Function/register callback exceptions must not unwind across detour
    boundaries; a throwing callback terminates (`std::terminate`) at runtime. A
    throwing generated-code emission callback fails the build without
    unwinding into generated code. This behavior is documented and tested, but
    the broader PRD §16 exception-policy decision is listed as open below.
11. **Hook-table scope.** Coordination and duplicate-build rejection are
    per-runtime-instance (ADR-0012). Independent static copies inside one
    process do not coordinate duplicate builds, batches, or removal; no
    cross-copy guarantee is claimed.
12. **Breakpoint scope.** Software breakpoints displace only the first byte
    and require a relocatable first instruction; unrelated exceptions and
    unregistered `0xCC` bytes are forwarded untouched. Hardware breakpoints
    are per-thread `CurrentThread` only: `AllThreads` fails with
    `BreakpointScopeUnsupported`, there is no new-thread inheritance, each
    thread has four debug slots (`BreakpointSlotExhausted` on the fifth), and
    debug-register ownership is exclusive (foreign debugger DR state is not
    preserved/arbitrated; VEH chain order is the only coexistence contract).
    `EnableBreakpoint` arms the calling thread and captures its owner handle;
    disable/remove work cross-thread and tolerate an exited owner. Removal may
    defer while handler invocations are in flight. The process VEH and registry
    singleton live for the process lifetime; module unload while armed or
    registered state exists is unsupported. Carried forward from ADR-0010/0013:
    multi-runtime VEH ownership, thread churn during the software trap window,
    and the theoretical post-removal kernel `STATUS_BREAKPOINT` forwarding case
    remain limitations.
13. **Foreign interoperability absent.** Stage 12 was withdrawn (ADR-0009
    rejected): no MinHook/PolyHook adapters, foreign-hook detection/chaining,
    compatibility levels, `call_next()`, or Unsafe foreign continuation.
    Pre-existing/unexpected patches are rejected generically in Safe mode.
14. **Relocation/ABI subset.** Only supported x64 instructions/relocation
    patterns are accepted; unsupported patterns fail with a structured
    relocation error. Callers must supply a correct typed signature; the
    library cannot verify the target's actual signature. Callback behavior and
    state corruption inside callbacks are outside the library's guarantee.
15. **Shared-DLL export hygiene.** The shared DLL exports internal
    implementation symbols required by in-tree tests that include internal
    headers, alongside the documented public API and `detail::` inline-template
    ABI shims (`GetOriginalEntry`, `BuildHook`, `BuildBreakpoint`). Internal
    symbols are not installed or supported consumer API; consumers must use
    only installed public headers. Reducing the export table is a future
    hygiene improvement, not a v1.0.0 blocker.
16. **Public dependency / ABI.** `CodeBuilder` derives from
    `asmjit::x86::Assembler`, making AsmJit 1.18.1 a public installed ABI
    dependency (Zydis remains private; static consumers resolve it through the
    installed package config). Public ABI requires a compatible MSVC standard
    library/C++23 environment. `CheckVersionCompatibility()` requires exact
    runtime/header version equality; CMake `find_package` compatibility is
    `SameMajorVersion`; no cross-version binary ABI promise is made.
17. **Generated-code and register-context limits.** Safe generated code is
    validated for the documented rules (default safe; explicit Unsafe relaxes
    ABI/clobber analysis only); arbitrary code outside those rules is not
    claimed Safe. `Capability::MidHook`/true mid-function sites remain absent.
18. **Tooling coverage.** Only AddressSanitizer is supported/run on this
    toolchain; TSan/MSan/UBSan are not claimed. Local clang-tidy version
    (22.1.3) differs from CI's pinned 22.1.8; both are clean. Benchmarks are
    report-only single-machine measurements with no performance threshold or
    performance guarantee.
19. **Documentation/process status.** Stage 3 remains marked `[~]` pending
    owner review in the roadmap (implementation and criteria are green).
    Hosted CI for Stage 13 is green (run `50420267532` on `207b401`); the
    remaining gate is owner review of this report and the Stage 13 report.

## 5. PRD §16 open decisions

Only the license decision is newly resolved by ADR-0017; all other PRD §16
items remain open or are recorded with the documented scope below rather than
being silently treated as settled:

| PRD §16 item | v1.0.0 status |
|---|---|
| 1. Thread coordination strategy and guarantees under concurrent thread creation | ADR-0006 records the implemented strategy; concurrent-thread-creation guarantees and the residual races/deadlock/watchdog gaps remain open and documented (§4.6) |
| 2. Hotpatch semantics | Not advertised (`InlineHotPatch`/`PageTrapPatching` absent); old layout removed and page-trap machinery gated (§4.4). Full supported semantics remain open |
| 3. Runtime-instance hook table / independent static copies | ADR-0012 records the per-runtime-instance table and documents that cross-copy coordination is not claimed; cross-copy coordination remains open |
| 4. (Not present in PRD §16 numbering) | — |
| 5. Callback exception policy | Shipped behavior is explicit and tested (terminate at runtime for function/register callbacks; build failure for code-emission callbacks, §4.10), but the formal PRD §16 policy remains an open decision |
| 6. Move-only callable support | Implemented and tested in Stage 6 (owned move-only closures in hook bundles, lifetime reclaimed after drain); formalization of the policy as a standalone §16 decision remains open |
| 7. CodeBuilder safety boundary | ADR-0015 records the implemented Safe/Unsafe contract and validation rules; extending the Safe guarantee beyond ADR-0015 remains open |
| 8. Register context coverage | ADR-0016 records the entry-boundary GPR/flags/xmm0–xmm5 subset; broader SIMD/FP/debug coverage and true mid-function sites remain open |
| 9. Breakpoint handler ownership | ADR-0010 records the process VEH/chain-order contract; broader handler ownership/coexistence and debugger arbitration remain open (§4.12) |
| 10. ARM32 code generation | Not scheduled/implemented; open |
| 11. License | **Resolved by ADR-0017:** MIT project license with Zydis/Zycore MIT, AsmJit Zlib, test-only Snitch BSL 1.0 notices |
| 12. Stage 5 HookId edge semantics | ADR-0012 records the implemented mapping and behavior; any further edge-semantics policy beyond ADR-0012 remains open (§4.8–§4.9) |

## 6. Risks and release assessment

- **Critical defects:** none known in memory safety, race handling, or
  lifecycle after the Stage 13 stress/fuzz/ASan/static-analysis work and fixes
  recorded in the Stage 13 report.
- **Residual risk:** documented coordination races and breakpoint/unload
  limitations remain inherent to the accepted design; they are explicit in
  §4 and tested/refused where detectable. Unsafe generated-code opt-in and
  callback behavior remain caller responsibility.
- **Release blockers:** none technical and none procedural. Local verification
  on all five presets and hosted CI run `50420267532` are green, and the owner
  approved the release on 2026-12-19 (see §7 and
  [`releases/v1.0.0.md`](../releases/v1.0.0.md)).

## 7. Owner review and sign-off

- [x] Owner has reviewed the Stage 13 report and this release-readiness report.
- [x] Owner has reviewed and accepted the API/ABI review findings and known
      limitations (§4–§5).
- [x] Hosted Windows x64 CI on the final Stage 13 commit is green and recorded
      (run `50420267532` on `207b401`, 9/9 jobs, 8 artifacts).
- [x] Owner authorizes tagging `v1.0.0` at commit `207b401`.

- Decision: **APPROVED — AUTHORIZE v1.0.0 RELEASE**
- Approval authority: Project Owner
- Authorized commit: `207b401` (branch `v2`)
- Authorized tag: `v1.0.0`
- Owner decision date: 2026-12-19
- Full approval text: [`releases/v1.0.0-approval.md`](../releases/v1.0.0-approval.md)
