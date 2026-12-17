# Stage 1 - Memory and executable allocation primitives

- Status: **complete and signed off by owner (2026-12-17); ready for Stage 2**
- Date: 2026-12-17
- Branch: `v2` (Stage 1 commit `bd4d3f2`; owner review/CI commit `ae8e938`)

> **Dependency-policy update (Stage 2):** the vcpkg manifest/toolchain recorded
> in this historical report was removed when Stage 2 replaced it with validated
> repository-local or pinned SHA-256 verified FetchContent static Zydis 4.1.1 /
> Zycore 1.5.1 resolution. The historical commands and evidence below are kept
> as the record of Stage 0/1; use the current presets and README for builds.

- Scope: PRD §12 Stage 1 only. No instruction decoding, relocation, patching or
  hooking work was started.

This report records what was built, the commands that were run with their real
exit statuses, and what is still unresolved. Every number below came from a run
on the machine described in §2.

---

## 1. What Stage 1 required

From PRD §12

- Memory query, protection/restoration, executable allocation and release,
  near-allocation, instruction-cache maintenance, and RAII wrappers behind
  platform interfaces.
- Tests for region boundaries, invalid/unmapped addresses, protection
  restoration, allocation alignment/near-range, allocation failure injection,
  and repeated allocation/free stress.
- Acceptance: all memory operations behind platform interfaces; failure paths
  restore prior protection; leak and ownership tests pass; region boundary,
  unmapped address and alignment tests pass; no patching or hook dispatch yet.
- PRD §10.3: core must not call Win32 directly; decoder/relocator must not own
  protection policy (not yet implemented); codegen must not directly modify
  target memory (not yet implemented); unsupported functionality returns
  capability errors, never placeholder behavior.

From ADR-0003 (`Accepted` 2026-12-17; contract implemented in this stage):

- `MemoryOperations` methods return `Result<T>` and never throw; unimplemented
  operations fail with `UnsupportedCapability` (202).
- `ProtectionGuard`: explicit `restore() -> Result<void>` reporting
  `MemoryProtectionRestoreFailed` (302), non-throwing destructor fallback,
  move-only, backend-lifetime bound, idempotent on an inactive guard, active and
  retryable after a failed explicit restore.
- Near allocation takes caller-supplied constraints, never silently falls back,
  and has no instruction-encoding knowledge.
- Query results are time-local; Read/Write/Protect independently validate.
- W^X / write-then-execute direction; no permanent RWX default.
- Failure injection via test doubles/decorators, not production test methods.

From ADR-0011 (`Accepted`):

- Preserve capability bit assignments; advertise a capability only when
  implemented; `platform::Capabilities()` describes the compiled backend
  implementation while runtime failures are operation failures. Stage 1 may
  advertise the implemented memory bits 0-4 only.

---

## 2. Environment

| Item | Value |
|---|---|
| OS | Windows 10.0.26200 (Windows 11 25H2 class build) |
| CPU | 12th Gen Intel Core i5-12400F |
| CMake | 4.3.1-msvc1 |
| Ninja | 1.13.1 |
| MSVC (local default) | 19.52.37032.0 (VS 18 Insiders, toolset 14.52.37025) |
| MSVC (CI runner toolset, validated locally) | 19.44.35230.0 (toolset 14.44.35207) |
| clang-cl | 22.1.3, target `x86_64-pc-windows-msvc` |
| clang-format | 22.1.3 (pinned in `.pre-commit-config.yaml` and CI) |
| clang-tidy | 22.1.3 local; CI pins 22.1.8 |
| Shell used | `cmd /c "call vcvars64.bat && ..."` from PowerShell |
| Hosted CI | Run `49970846478` (`v2` @ `ae8e938`): **success**, 9/9 jobs passed (§10) |

---

## 3. Files changed

### 3.1 New files

| File | Purpose |
|---|---|
| `src/memory/MemoryOperations.hpp` | Internal `MemoryOperations` interface, `PageProtection`, `PageState`, `MemoryRegionInfo`, `NearAllocationRequest`, `ProtectionGuard`, `Allocation`, `ChangeProtection`, destructor-failure counters, factory declaration. |
| `src/memory/UnsupportedMemoryOperations.hpp` | Explicit fallback backend for configurations without a compiled backend: every operation fails with `UnsupportedCapability`. |
| `src/memory/PlatformMemory.cpp` | Backend selection factory (`CreatePlatformMemoryOperations()`); Win32 backend only on the supported configuration, otherwise `UnsupportedMemoryOperations`. |
| `src/platform/windows/Win32Memory.hpp` | Win32 memory backend declarations/helpers (the only memory-layer code including Win32). |
| `src/platform/windows/Win32Memory.cpp` | Windows x64 backend: `VirtualQuery`, `VirtualAlloc`, `VirtualProtect`, `VirtualFree`, `FlushInstructionCache` translation and validation. |
| `tests/test_memory.cpp` | Real Win32 backend integration tests (15 cases, 1031 assertions). |
| `tests/test_memory_fake.cpp` | Fake-backend unit/failure-injection/RAII contract tests (12 cases, 135 assertions). |

### 3.2 Modified Stage 1 files

| File | Change |
|---|---|
| `include/VeilHook/Error.hpp` | Appended `MemoryWriteFailed = 307` and `MemoryCacheFlushFailed = 308` in the 3xx group (ADR-0002). Also contains pre-existing owner formatting edits in the same file. |
| `src/error.cpp` | Names for 307/308 in the code-to-name table. |
| `src/platform.cpp` | Advertises the five memory capabilities on the supported configuration, `Capability::None` otherwise. Also contains pre-existing owner rename (`IsSupportedBuildConfiguration`) and formatting edits. |
| `CMakeLists.txt` | Adds `src/memory/PlatformMemory.cpp`; conditionally adds `src/platform/windows/Win32Memory.cpp`; private `src` include directory on the library target. |
| `tests/CMakeLists.txt` | Registers `test_memory.cpp` and `test_memory_fake.cpp`; adds a private `src` include directory to test executables. |
| `tests/test_platform.cpp` | Stage 1 capability advertisement test (supported configuration has the five memory bits and no unimplemented bits; opt-in unsupported reports `Capability::None`); includes pre-existing owner rename updates. |
| `tests/test_error.cpp` | Adds 307/308 to the documented-code completeness test. |
| `docs/adr/0003-memory-abstraction.md` | Added "Stage 1 implementation notes" recording how the open questions were resolved. Owner approved the ADR (`Accepted`, 2026-12-17). |
| `docs/architecture/platform-abstraction.md` | Stage 1 status, `MemoryOperations` marked implemented, `InstructionDecoder` naming aligned with ADR-0004, capability bits and fallback backend documented. |
| `docs/architecture/overview.md` | Stage 1 scope/capability status. |
| `README.md` | Stage 1 status line. |
| `docs/implementation/roadmap.md` | Stage 1 checkboxes and evidence link. |
| `docs/implementation/stage-reports/stage-1.md` | This report. |

### 3.3 Unrelated pre-existing working-tree changes left untouched

The working tree also contains owner edits made before Stage 1 (ADR status
updates for 0001/0002/0011, `IsSupportedBuildConfiguration()` rename, CI toolset
and formatter pins, Stage 0 report sign-off, formatting changes in
`include/VeilHook/Error.hpp`, `src/platform.cpp`, `tests/test_platform.cpp`,
and others). They were preserved, not reverted or rewritten. Shared files are
noted in §3.2.

---

## 4. Design decisions

1. **Interface placement.** Stage 1 keeps the memory interface internal
   (`src/memory/MemoryOperations.hpp`, not installed). The public surface
   remains the Stage 0 headers; no public hooking or memory API is claimed.
2. **Explicit unsupported backend.** `PlatformMemory.cpp` returns
   `UnsupportedMemoryOperations` on opt-in unsupported configurations; each
   method fails with `UnsupportedCapability`, matching PRD §10.3 and ADR-0003.
3. **Project-owned protection vocabulary.** `PageProtection` is a `uint8_t`
   bitmask (`None`, `Read`, `Write`, `Execute`, `CopyOnWrite`, `Guard`,
   `NoCache`, `WriteCombine`). Unknown bits and `CopyOnWrite` without `Write`
   are rejected as `MemoryRangeInvalid`. `Guard` makes the derived
   readability/writability/executability predicates false.
4. **New error codes.** `MemoryWriteFailed` (307) and `MemoryCacheFlushFailed`
   (308) were appended in the 3xx group rather than reusing
   `MemoryProtectionFailed`; existing values were not renumbered.
5. **`ProtectionGuard`.** Holds a raw `MemoryOperations*`, per-span previous
   protections, and optional `RestoreFailureHandler` + context. `restore()` is
   `noexcept`, reports `MemoryProtectionRestoreFailed` with the first platform
   code, keeps the guard active on failure for retry, and is a no-op success
   when inactive. The destructor fallback records a failure on the backend and
   invokes the optional handler.
6. **Destructor-fallback observability.** Per-backend atomic counters
   (`DestructorRestoreFailures`, `LastDestructorRestoreFailure`,
   `DestructorReleaseFailures`, `LastDestructorReleaseFailure`) plus the optional
   handler. A failed explicit `restore()` is not counted as fallback failure.
7. **Partial-failure rollback.** `ChangeProtection` validates range overflow
   and queries all spans before applying any; if a later `Protect` fails it
   rolls back already-applied spans using local state and returns the original
   failure. If rollback itself fails it reports
   `MemoryProtectionRestoreFailed` with the first rollback platform code.
8. **Allocation handle.** `Allocation` is move-only, non-default-constructible;
   `Allocate` over-reserves for alignments above 64 KiB. Explicit `Release()`
   failure leaves the handle valid; destructor release failure is recorded on
   the backend. `TryAllocateAt` fixed-address path uses `PAGE_EXECUTE_READ`.
9. **Near allocation constraints.** `NearAllocationRequest` has hard constraints
   (aligned visible address, page-rounded size within
   `[lowest_address, highest_address_exclusive)`); `anchor` is search preference
   only; backend enforces allocation granularity; no candidate returns
   `MemoryNearAllocationFailed`.
10. **W^X direction.** `AllocateExecutable` returns `PAGE_EXECUTE_READ`
    (read+execute, not writable). Writing requires an explicit
    `ChangeProtection` to read+write followed by `ChangeProtection` to
    read+execute and `FlushInstructionCache`.
11. **Query caching.** None. Each query calls `VirtualQuery`; results are
    time-local and Read/Write/Protect/Flush validate independently.
12. **Failure injection.** Test double in `tests/test_memory_fake.cpp`; no
    production test-only method exists.
13. **Capabilities.** `platform::Capabilities()` advertises the five memory bits
    only on `kSupportedConfiguration`; unsupported opt-in builds report
    `Capability::None`.

---

## 5. Commands and exit statuses

All commands were run from `C:\Users\mikay\source\repos\VeilHook` after entering
a developer environment with `vcvars64.bat`. Builds were incremental on the
existing Stage 1 preset trees; the toolset-14.44 tree was configured from
scratch in a separate build directory.

### 5.1 Full preset matrix

For each preset: `cmake --build --preset <p>`, `ctest --preset <p>`.

| Preset | build | test | Result |
|---|---|---|---|
| `msvc-x64-debug` | 0 | 0 | 100% tests passed, 0 failed of 6 |
| `msvc-x64-release` | 0 | 0 | 100% tests passed, 0 failed of 6 |
| `msvc-x64-shared` | 0 | 0 | 100% tests passed, 0 failed of 7 |
| `clang-cl-x64-debug` | 0 | 0 | 100% tests passed, 0 failed of 6 |
| `msvc-x64-asan` | 0 | 0 | 100% tests passed, 0 failed of 6 |
| `msvc-x64-no-vcpkg` | 0 | 0 | 100% tests passed, 0 failed of 6 |

`msvc-x64-shared` runs a seventh executable because `test_export` is built only
for the shared configuration.

### 5.2 Test detail

Snitch's own summary, run per executable against the debug build:

| Executable | Cases | Assertions |
|---|---|---|
| `veilhook_test_compile_time` | 1 | 2 |
| `veilhook_test_error` | 11 | 180 |
| `veilhook_test_memory` | 15 | 1031 |
| `veilhook_test_memory_fake` | 12 | 135 |
| `veilhook_test_platform` | 8 | 51 |
| `veilhook_test_version` | 6 | 20 |
| `veilhook_test_export` (shared only) | 4 | 16 |

Stage 1 test coverage maps to the acceptance criteria:

- Region boundaries and unmapped addresses: `test_memory.cpp` query boundary
  checks (first/last/one-past page, null and high user address), protection
  change rejection of null/overflow/unmapped ranges, read/write null, overflow
  and non-readable page tests.
- Protection restoration: explicit `restore()`, scope-exit restoration, W^X
  write-then-execute sequence, failed change leaves prior protection; fake tests
  cover multi-region span splitting, failed explicit restore and retry,
  destructor fallback with and without handler, partial-failure rollback, and
  rollback failure reporting.
- Leak and ownership: `Allocation` static_asserts (not default-constructible,
  move-only, nothrow move/destruct), destructor release, move assignment,
  explicit release failure/retry, destructor release failure counters; real
  backend 200-iteration executable alloc/free stress.
- Alignment and near-range: executable allocation page alignment, caller
  alignment above granularity, invalid alignment rejection, near allocation
  honoring range/alignment, near failure for occupied/unreachable ranges,
  repeated protection stress.

### 5.3 Formatting and static analysis

```
clang-format 22.1.3 --style=file --dry-run --Werror <22 files>     -> 0
clang-tidy 22.1.3 -p out/build/msvc-x64-debug --extra-arg=-Wno-unused-command-line-argument
    -header-filter='.*[\\/](include|src|tests)[\\/].*'
    <11 debug sources/tests>                                       -> 0
clang-tidy 22.1.3 -p out/build/msvc-x64-shared ... tests/test_export.cpp
                                                                   -> 0
```

The 22 formatted files are the CI-enumerated `*.cpp`, `*.hpp`, `*.json` under
`include`, `src`, `tests`, `cmake` plus `CMakePresets.json` and `vcpkg.json`.
`CMakeLists.txt` and `tests/CMakeLists.txt` are not passed to clang-format
(the formatter mangles CMake files).

### 5.4 Install

```
cmake --install out/build/msvc-x64-debug   -> 0
```

Installed tree remains the Stage 0 public header set plus `VeilHook.lib` and
CMake package files; no Stage 1 internal headers are installed.

### 5.5 Toolset-14.44 validation (local CI emulation)

A separate tree configured from scratch with `VCToolsVersion=14.44.35207`
(compiler 19.44.35230) configured, built and passed tests:

```
out/build/stage1-1444  configure/build/ctest -> 0, 6 of 6 tests passed
  veilhook_test_memory: 15 cases, 1031 assertions
```

This confirms the new Stage 1 code and tests compile cleanly under the older CI
toolset with `/W4 /WX`.

---

## 6. Negative controls

- **Failure injection has teeth.** `test_memory_fake.cpp` injects protect and
  free failures through the fake backend and asserts exact rollback calls,
  `MemoryProtectionRestoreFailed` (302) with platform code, guard active/retry
  state, destructor counters and handler invocation. Without the rollback or
  counters these tests fail.
- **W^X has teeth.** On the real backend a write to an executable allocation is
  rejected with `MemoryWriteFailed` (307); the test then switches protection to
  RW, writes, switches back to RX and flushes cache, proving the direction is
  enforced rather than assumed.
- **Unsupported backend has teeth.** `UnsupportedMemoryOperations` is tested for
  every operation returning `UnsupportedCapability`.
- **Near allocation never escapes constraints.** A too-tight range around an
  existing allocation fails with `MemoryNearAllocationFailed` or
  `MemoryRangeInvalid` rather than returning a far allocation.

---

## 7. Unresolved decisions and risks

| Id | Item | Status | Impact | Mitigation / next step |
|---|---|---|---|---|
| S1 | ADR-0003 was `Proposed` / owner approval pending. | **Resolved** (2026-12-17) | Stage 1 implementation predated formal ADR acceptance. | Owner approved ADR-0003 (`Accepted`, owner approval 2026-12-17); see §10. |
| S2 | Hosted CI had not run on the Stage 1 change. | **Resolved** (2026-12-17) | Local green did not yet match hosted `windows-2022`. | Hosted run `49970846478` (`v2` @ `ae8e938`) passed 9 of 9 jobs; see §10. |
| S3 | ADR-0011 (`Accepted`) §implementation status still describes Stage 0 (`Capabilities()` returns `None`). | Open (documentation) | A reader of ADR-0011 alone could miss Stage 1 advertisement. | Owner decision whether to append a Stage 1 status note to the accepted ADR or leave accepted ADRs historical; Stage 1 report and ADR-0003 notes record the change. |
| S4 | `Error` messages remain non-owning `string_view` (Stage 0 R4). | Open (accepted) | Dynamically formatted message would dangle; Stage 1 uses literals only. | Track under Stage 0 R4. |
| S5 | No W^X enforcement inside `Protect()` beyond mapping caller-requested protection and executable-allocation default. | Open design boundary | Caller can still request RWX explicitly. | Publication/lifecycle layer (ADR-0005) owns policy; memory layer honors explicit caller requests. |
| S6 | Near-allocation search is linear in allocation-granularity steps over the requested range. | Open (performance) | Very large ranges could take many `VirtualAlloc` attempts. | Acceptable for Stage 1; relocation layer should derive tight ranges (ADR-0004). |
| S7 | Destructor fallback restoration failure cannot be forced to succeed after it is lost; guard remains logically active until destruction completes. | Open (inherent) | Protection may remain changed if fallback fails. | Failure is observable via counters/handler; documented ADR-0003 behavior. |

---

## 8. Explicitly not done

- No instruction decoding, relocation, trampoline, code emission, patch
  transaction, thread coordination, registry, callback, breakpoint, foreign
  adapter or hook API.
- No public header additions for the memory layer; `MemoryOperations.hpp` and
  `Win32Memory.hpp` remain internal under `src/`.
- No region-query cache.
- No changes to accepted ADR bodies for 0001/0002/0011 beyond the pre-existing
  owner edits; ADR-0011 was not given a Stage 1 addendum (open documentation
  note in §10).
- Stage 1 was pushed to `origin/v2` for hosted CI as part of the owner
  review/CI-pin commit `ae8e938` (see §10).

---

## 9. Recommendation

Stage 1 satisfies the PRD §12 checklist and acceptance criteria locally across
all six presets, with format and tidy clean and toolset-14.44 validation green.
ADR-0003 is approved and the stage is signed off (§10); Stage 2 may begin.

---

## 10. Owner review and Stage 1 sign-off (2026-12-17)

Owner review completed on 2026-12-17:

1. **ADR approval:** `docs/adr/0003-memory-abstraction.md` is **`Accepted`**
   with `Owner approval: approved (2026-12-17)`. The "Stage 1 implementation
   notes" section records how the open questions (destructor-fallback
   observability, guard/backend ownership, query caching, near-allocation
   search, failure injection, write/cache error codes) were resolved in code.
2. **Hosted CI:** run
   [`49970846478`](https://github.com/mikay1337/VeilHook/actions/runs/49970846478)
   on `v2` @ `ae8e938` concluded **success**, all 9 of 9 jobs passed:
   - `msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`,
     `clang-cl-x64-debug`, `msvc-x64-asan`
   - `clang-format`, `clang-tidy`
   - `gate`, `gate-x86`
3. **Branch state:** `v2` pushed to `origin/v2`; local and remote are in sync
   at `ae8e938` (Stage 1 implementation `bd4d3f2`, owner review/CI-pin commit
   `ae8e938`).
4. **Stage 1 signed off:** the owner signed off Stage 1 on 2026-12-17. Stage 2
   (x64 instruction decoding and analysis) is cleared to begin.
5. **Open documentation item retained:** ADR-0011's Stage 0
   implementation-status section was not amended with a Stage 1 note; the
   Stage 1 status is recorded in ADR-0003, the roadmap, and this report.
