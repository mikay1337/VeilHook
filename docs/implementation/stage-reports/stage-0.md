# Stage 0 — Repository and engineering foundation

- Status: **complete and signed off by owner (2026-12-17); ready for Stage 1**
- Date: 2026-12-15 (final audit 2026-12-16, §13; hosted CI verified 2026-12-16, §14; owner sign-off 2026-12-17, §15)
- Branch: `v2`

> **Dependency-policy update (Stage 2):** the vcpkg manifest/toolchain recorded
> in this historical report was removed when Stage 2 replaced it with validated
> repository-local or pinned SHA-256 verified FetchContent static Zydis 4.1.1 /
> Zycore 1.5.1 resolution. The historical commands and evidence below are kept
> as the record of Stage 0/1; use the current presets and README for builds.

- Scope: PRD §12 Stage 0 only. No Stage 1 work was started.

This report records what was built, the commands that were run with their real
exit statuses, and what is still unresolved. Nothing here is projected: every
number below came from a run on the machine described in §2.

---

## 1. What Stage 0 required

From PRD §12:

- CMake project, C++23 configuration, vcpkg manifest.
- Compiler/platform/architecture detection.
- Public export macros and versioning.
- Warning policy, formatting, static analysis, sanitizer options.
- Snitch test setup.
- CI for Windows x64.
- Error/result foundation.
- Platform capability model.

Acceptance criteria:

- [x] Clean configure/build/test on Windows x64.
- [x] No hook patching code.
- [x] Public headers compile independently.
- [x] CI reproduces the local build — verified on hosted GitHub Actions run
      `49660554151` (`v2` @ `4414e54`, conclusion `success`, 9 of 9 jobs passed:
      all five build presets, `clang-format`, `clang-tidy`, `gate`,
      `gate-x86`). The first hosted run `49655502144` failed the two gate jobs;
      that defect was fixed and the re-run is green. See §14.3.
- [x] Unsupported platforms fail clearly.

All Stage 0 acceptance criteria are now verified, locally and on the hosted
`windows-2022` runner.

---

## 2. Environment

| Item | Value |
|---|---|
| OS | Windows 10.0.26200 (Windows 11 25H2 class build) |
| CPU | 12th Gen Intel Core i5-12400F |
| CMake (local default) | 4.3.1-msvc1 |
| CMake (CI runner version, also validated locally) | 3.31.6 |
| Ninja | 1.13.1 |
| MSVC (local default) | 19.52.37032.0 (VS 18 Insiders, toolset 14.52.37025) |
| MSVC (CI runner toolset, also validated locally) | 19.44.35230.0 (toolset 14.44.35207) |
| clang-cl | 22.1.3, target `x86_64-pc-windows-msvc` |
| clang-format | 20.1.8 (pinned, pre-commit and CI) |
| clang-tidy | 22.1.8 (pinned, CI and audit) |
| vcpkg | `C:\dev\vcpkg`, `VCPKG_ROOT` set, git HEAD at the manifest baseline |
| Shell used | `cmd /c "call vcvars64.bat && ..."` from PowerShell |
| Hosted CI | Run `49660554151` (`v2` @ `4414e54`): **success**, 9/9 jobs (§14.3); earlier run `49655502144` failed the two gate jobs and was fixed |

### 2.1 Toolset version finding (MSVC 19.44 vs 19.52)

The `windows-2022` runner image (version `20261207.389.1`) ships Visual Studio
Enterprise 2022 17.14 with MSVC toolset **14.44** (compiler 19.44). Local
development used VS 18 Insiders with toolset **14.52** (compiler 19.52). Two
real portability defects appeared only on 14.44, and both were fixed:

1. `Error::Category()` was `constexpr` while calling the exported, out-of-line
   `CategoryOf()`. MSVC 19.52 accepts it; MSVC 19.44 rejects it with `C3615`
   ("constexpr function cannot result in a constant expression"). `Category()`
   is now non-`constexpr` (it could never be a constant expression anyway).
2. With tests now compiled under the project's `/W4 /WX` policy (see §4.6),
   MSVC 19.44 warns `C4127: conditional expression is constant` on the runtime
   `if (platform_value == ... && arch_value == ...)` in `test_platform.cpp`,
   because both accessors are `constexpr`. Changed to `if constexpr`.

After those fixes the tree configures, builds and passes tests on toolset 14.44
for MSVC, clang-cl and ASan, and on CMake 3.31.6 as well as 4.3.1 (§4.7).

---

## 3. Files changed

### 3.1 Deleted (legacy design)

The previous tree contained three conflicting designs. All of it was removed
rather than adapted, per the agreed rewrite:

```
include/VeilHook.hpp
include/VeilHook/allocator.hpp
include/VeilHook/common.hpp
include/VeilHook/error.hpp
include/VeilHook/inline_hook.hpp
include/VeilHook/utility.hpp
include/VeilHook/version.hpp
src/allocator.cpp
src/inline_hook.cpp
src/windows.cpp
tests/CMakeLists.txt
tests/test_allocator.cpp
tests/test_inline_hook.cpp
tests/test_utility.cpp
```

A snapshot of the old work survives on branch `wip/graveyard-v1v2`
(commit `54c990d`), and `dev` still holds the clean baseline.

Nine platform workflows were deleted because the gate now rejects those
platforms, and a workflow that builds a configuration the project refuses to
support is a false claim:

```
.github/workflows/android.yml
.github/workflows/clang-analyze.yml
.github/workflows/clang-format.yml
.github/workflows/clang-tidy.yml
.github/workflows/code-coverage.yml
.github/workflows/codeql-analysis.yml
.github/workflows/linux.yml
.github/workflows/macos.yml
.github/workflows/sanitizer.yml
```

Their useful content was folded into `windows.yml` (format and tidy jobs).

### 3.2 Modified

| File | Change |
|---|---|
| `CMakeLists.txt` | Rewritten: options, target, public header FILE_SET, header checks, install/export, `.clangd` generation, stage summary. |
| `CMakePresets.json` | Six configure/build/test presets; base preset sets the vcpkg toolchain from `VCPKG_ROOT`. |
| `.github/workflows/windows.yml` | Rewritten: preset matrix, vcpkg setup, negative-control gate jobs (`gate`, `gate-x86`), format job, tidy job. See §12 for defects found and fixed during the audit. |
| `.clang-tidy` | Added checks; two documented exclusions (see §7). |
| `README.md` | Rewritten for Stage 0 status, presets, vcpkg behaviour, doc index. |
| `cmake/snitch.cmake` | Pinned `v1.3.2` via FetchContent, `EXCLUDE_FROM_ALL`/`SYSTEM`, ASan flags on the `snitch` target. |
| `include/VeilHook/Error.hpp` | `Error::Category()` made non-`constexpr` (it calls exported `CategoryOf`; MSVC 19.44 rejects the `constexpr` form with `C3615`). |
| `tests/CMakeLists.txt` | Tests now link `VeilHook::cxx_flags` and `VeilHook::warnings`, so they compile under the project policy. |
| `tests/test_platform.cpp` | Runtime `if` on two `constexpr` values changed to `if constexpr` (MSVC 19.44 `C4127` under `/WX`). |
| `tests/test_export.cpp` | `find(...) != npos` changed to `contains(...)` for `readability-container-contains`. |
| `CMakePresets.json` (formatting only) | Reformatted by the pre-commit clang-format hook; same six presets. |
| `docs/adr/*.md` | `Owner approval: pending` added to 0002/0011 and normalised across all 11 ADRs. |

### 3.3 Added

Build system:

```
cmake/toolchain.cmake            compiler/platform/arch gate, flags, sanitizers, config header
cmake/warnings.cmake             /W4 /WX policy, clang-tidy hookup
cmake/header-checks.cmake        per-header self-containment OBJECT targets
cmake/VeilHookConfig.cmake.in    package config template
cmake/VeilHookConfig.hpp.in      generated Config.hpp template
vcpkg.json                       manifest, empty dependency set, pinned baseline
```

Public headers:

```
include/VeilHook/VeilHook.hpp    umbrella
include/VeilHook/Error.hpp       Error, ErrorCode, ErrorCategory, Result<T>, Ok, Fail
include/VeilHook/Export.hpp      VEILHOOK_API, VEILHOOK_NODISCARD, lifetimebound shim
include/VeilHook/Platform.hpp    Platform, Architecture, Abi, Capability, queries, bitmask ops
include/VeilHook/Version.hpp     Version, RuntimeVersion, CheckVersionCompatibility
```

Sources:

```
src/error.cpp      code table, CategoryOf, Name, ToString
src/platform.cpp   backend capability declaration (Capability::None)
src/version.cpp    build version, formatting, compatibility
```

Tests:

```
tests/CMakeLists.txt        one executable per TU, CTest registration, ASan env
tests/.clang-tidy           narrower test lint policy, with reasons
tests/test_compile_time.cpp static_assert contract, 1 case / 2 assertions
tests/test_error.cpp        11 cases / 176 assertions
tests/test_platform.cpp     8 cases / 48 assertions
tests/test_version.cpp      6 cases / 20 assertions
tests/test_export.cpp       shared-only, 4 cases / 16 assertions
```

Documentation:

```
docs/PRD.md
docs/architecture/overview.md
docs/architecture/public-api.md
docs/architecture/safety-model.md
docs/architecture/multihook.md
docs/architecture/interoperability.md
docs/architecture/platform-abstraction.md
docs/architecture/instruction-relocation.md
docs/architecture/testing-strategy.md
docs/adr/0001-cpp-standard-and-toolchain.md
docs/adr/0002-error-model.md
docs/adr/0003-memory-abstraction.md
docs/adr/0004-decoder-and-relocator.md
docs/adr/0005-patch-transaction.md
docs/adr/0006-thread-coordination.md
docs/adr/0007-hook-registry-and-dispatch.md
docs/adr/0008-callback-lifetime-and-reclamation.md
docs/adr/0009-foreign-hook-adapters.md
docs/adr/0010-breakpoint-architecture.md
docs/adr/0011-platform-and-capability-model.md
docs/implementation/roadmap.md
docs/implementation/stage-reports/stage-0.md   (this file)
```

---

## 4. Commands and exit statuses

All commands were run from `C:\Users\mikay\source\repos\VeilHook` after a
developer environment was entered with `vcvars64.bat`. `out\build` and
`out\install` were deleted first, so every configure below is from scratch.

### 4.1 Full preset matrix

For each preset: `cmake --preset <p>`, `cmake --build --preset <p>`,
`ctest --preset <p>`, `cmake --install out/build/<p> --prefix out/install/<p>`.
The matrix was re-run from a deleted `out\build` and `out\install` after the
audit fixes (2026-12-16).

| Preset | configure | build | test | install | Result |
|---|---|---|---|---|---|
| `msvc-x64-debug` | 0 | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |
| `msvc-x64-release` | 0 | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |
| `msvc-x64-shared` | 0 | 0 | 0 | 0 | 100% tests passed, 0 failed of 5 |
| `clang-cl-x64-debug` | 0 | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |
| `msvc-x64-asan` | 0 | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |
| `msvc-x64-no-vcpkg` | 0 | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |

`msvc-x64-shared` runs a fifth executable because `test_export` is only built
when the library is shared. Every test TU now also compiles under the project's
`/W4 /WX` and conformance flags (§4.6).

### 4.2 Test detail

Snitch's own summary, run per executable:

| Executable | Cases | Assertions |
|---|---|---|
| `veilhook_test_compile_time` | 1 | 2 |
| `veilhook_test_error` | 11 | 176 |
| `veilhook_test_platform` | 8 | 48 |
| `veilhook_test_version` | 6 | 20 |
| `veilhook_test_export` (shared only) | 4 | 16 |

The compile-time executable carries a large `static_assert` set; its two runtime
assertions are the only executable checks by design.

### 4.3 Install and external consumer

```
cmake --install out/build/msvc-x64-release --prefix out/install/release   -> 0
cmake --install out/build/msvc-x64-shared  --prefix out/install/shared    -> 0
```

Installed tree (release), complete and free of build-tree paths:

```
include\VeilHook\Config.hpp
include\VeilHook\Error.hpp
include\VeilHook\Export.hpp
include\VeilHook\Platform.hpp
include\VeilHook\VeilHook.hpp
include\VeilHook\Version.hpp
lib\VeilHook.lib
lib\cmake\VeilHook\VeilHookConfig.cmake
lib\cmake\VeilHook\VeilHookConfigVersion.cmake
lib\cmake\VeilHook\VeilHookTargets-release.cmake
lib\cmake\VeilHook\VeilHookTargets.cmake
```

The shared tree additionally contains `bin\VeilHook.dll`.

An out-of-tree consumer (`find_package(VeilHook 0.1 REQUIRED CONFIG)` then
`target_link_libraries(... VeilHook::VeilHook)`) configured, built and ran:

```
consumer configure -> 0
consumer build     -> 0
consumer run       -> 0
stdout: consumer ok: VeilHook 1.2.3, Windows/x64/Win64, no capabilities
```

That program asserts platform/arch/abi, `Capability::None`,
`IsSupportedTarget()`, `Result<T>` success and failure paths, `CategoryOf`, the
version API and `ToString()`; each failure returns a distinct non-zero code.

### 4.4 Each installed header compiles standalone

Six translation units, each a single include plus `main()`, compiled with
`/std:c++latest /permissive- /W4 /WX /EHsc /utf-8` against the installed include
directory:

```
Error    -> 0
Export   -> 0
Platform -> 0
Version  -> 0
VeilHook -> 0
Config   -> 0
```

### 4.5 Formatting and static analysis

```
clang-format 20.1.8 --style=file --dry-run --Werror <15 files>  -> 0
pre-commit 4.7.0 run --all-files (hook: clang-format v20.1.8)   -> 0
clang-tidy 22.1.8 -p out/build/msvc-x64-debug --extra-arg=-Wno-unused-command-line-argument
    -header-filter='.*[\\/](include|src|tests)[\\/].*'
    <3 sources + 3 test TUs>                                    -> 0
clang-tidy 22.1.8 -p out/build/msvc-x64-shared ... tests/test_export.cpp
                                                                 -> 0
```

Formatting was verified with **20.1.8** specifically, because the local
toolchain ships 22.1.3 and the two disagree on single-line function bodies:
22.1.3 accepts `{ return code_; }`, 20.1.8 rewrites it across three lines. CI
pins 20.1.8, so 20.1.8 is treated as authoritative and the tree is formatted
with it. A tree formatted only with 22.1.3 fails CI.

The pre-commit hook (`mirrors-clang-format` rev `v20.1.8`) matches C++ **and
JSON** files, so it also formats `CMakePresets.json` (and `vcpkg.json`). The
first pre-commit run modified `CMakePresets.json`; that file is now formatted
with 20.1.8 and the hook passes. The CI `format` job was widened to the same
15 files (`*.cpp`, `*.hpp`, `*.json` in `include`, `src`, `tests`, `cmake`, plus
the two root JSON manifests) so a tree cannot pass one and fail the other.

clang-tidy had to be pinned to **22.1.8**, not the 20.1.8 the workflow
originally named:

- `clang-tidy==20.1.8` does not exist on PyPI at all (available 20.x releases
  are `20.1.0` only), so the job would have failed at `pip install`.
- `20.1.0` installs but cannot parse the MSVC 19.52 standard library headers;
  it aborts with `error STL1000: Unexpected compiler version, expected Clang 22
  or newer`.
- `22.1.8` is the newest 22.x on PyPI and passes on this tree (exit 0), against
  both the 14.52 and 14.44 toolset headers. The workflow installs that version.

This is a separate axis from clang-format: the formatter is pinned to 20.1.8
because the `.clang-format` output is version-sensitive; the linter is pinned to
22.1.8 because older releases cannot read this toolset's headers.

`tests/test_export.cpp` is built only in the shared configuration, so it is
absent from the debug compile database and was previously linted against guessed
flags. It is now linted against `msvc-x64-shared`'s database, and its two
`find(...) != std::string::npos` checks were changed to `contains(...)` to
satisfy `readability-container-contains`.

### 4.6 Tests compile under the project policy

Tests now link `VeilHook::cxx_flags` and `VeilHook::warnings` alongside
`VeilHook::VeilHook`, so the test TUs receive `/Zc:__cplusplus`, `/permissive-`,
`/utf-8`, `/W4 /WX` and the rest of the policy. Previously only the library and
header checks did. All six presets and both 14.44 configurations build clean
under it after the `C4127` fix described in §2.1.

### 4.7 Runner-version validation (local emulation of the CI environment)

Before the first hosted CI run existed (R1), the runner's tool versions were emulated
locally:

| Runner configuration | Local emulation | Result |
|---|---|---|
| MSVC toolset 14.44 | `VCToolsVersion=14.44.35207`, debug+shared | configure 0, build 0, 5/5 tests |
| MSVC toolset 14.44, clang-cl | `VCToolsVersion=14.44.35207`, `clang-cl` | configure 0, build 0, 4/4 tests |
| MSVC toolset 14.44, ASan | `VCToolsVersion=14.44.35207`, ASan ON | configure 0, build 0, 4/4 tests |
| CMake 3.31.6 | pip `cmake==3.31.6`, presets + manual debug/clang-cl | all 0, 4/4 tests each |
| clang-tidy 22.1.8 vs 14.44 headers | tidy over 7 debug TUs + shared export TU | 0 / 0 |

The `windows-2022` image also ships LLVM 20.1.8, which could not be installed
locally (local is 22.1.3); that single axis remains unverified until CI runs.

---

## 5. Negative controls

Each of these demonstrates that a check can actually fail. Without them, the
green runs above would not distinguish "correct" from "not tested".

### 5.1 Missing include breaks the header check

Removing `#include <string>` from `Version.hpp` and rebuilding only
`veilhook_header_check_Version`:

```
build -> 2
error C2039: 'string': is not a member of 'std'
error C3613: missing return type after '->' ('int' assumed)
```

### 5.2 Missing export breaks the shared link

Removing `VEILHOOK_API` from `RuntimeVersion()`'s declaration and rebuilding
`msvc-x64-shared`:

```
build -> -1 (link failure)
error LNK2019: unresolved external symbol "RuntimeVersion" referenced in test_version.cpp.obj
error LNK2019: unresolved external symbol "RuntimeVersion" referenced in test_export.cpp.obj
fatal error LNK1120: 1 unresolved externals
```

Both files were restored afterwards, formatting re-verified at exit 0, and the
Debug build and tests re-run at 0 / 0.

### 5.3 ASan actually detects memory errors

The suite's own tests do not contain a memory bug, so a separate probe was
compiled with the same `/fsanitize=address` flags:

```
probe exit -> 1
==...==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...
SUMMARY: AddressSanitizer: heap-buffer-overflow
```

Note the probe needs the ASan runtime directory on `PATH`; it lives beside
`cl.exe`, not beside the binary. CTest sets this via an `ENVIRONMENT` property
in `tests/CMakeLists.txt`, which is why the suite passes under `ctest` but a
directly-invoked ASan test executable fails with `0xC0000135`.

### 5.4 Unsupported configurations are rejected

All three were re-run during the audit as the exact PowerShell scripts
extracted from the workflow YAML, under `vcvars32.bat` (x86) and `vcvars64.bat`
(x64); each script exits 0.

| Attempt | Configure exit | Diagnostic |
|---|---|---|
| x86 developer environment, `-G Ninja` | 1 | `VeilHook Stage 0 supports Windows x64 only. Detected target: windows / 'X86'.` |
| plain `clang++` in the x64 environment | 1 | `VeilHook Stage 0 supports the Windows MSVC ABI toolchains only (MSVC or clang-cl). Detected compiler: Clang 22.1.3.` |
| x86, `-DVEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON -DVEILHOOK_BUILD_TESTS=OFF` | 0 | warning emitted; `fully supported : FALSE` |

The third row is the documented escape hatch: it configures, but it does not
claim support, and the compile-time capability model reports `false`.

### 5.5 vcpkg manifest mode is genuinely engaged

`msvc-x64-debug` configure output contains `-- Running vcpkg install`, so the
manifest is read on every configure. `msvc-x64-no-vcpkg` builds the same code
with the toolchain unset, proving the dependency on vcpkg is optional at
Stage 0 rather than accidental.

---

## 6. Design decisions worth recording

These are implementation choices made during Stage 0; each is either in an ADR
or noted here because it is smaller than an ADR.

1. **Version constants are `constexpr`, not macros.** The generated
   `VeilHook/Config.hpp` exposes `kVersionMajor`/`kVersionMinor`/`kVersionPatch`
   and `kSupportedConfiguration` in the namespace. `modernize-macro-to-enum`
   flagged the macro form, and constants remove the redefinition risk macros
   carry.
2. **`Capability` is a complete bitmask.** `|`, `&`, `~`, `&=`, `^=` are all
   defined. `~` and `&=` were added because a test tried to clear a bit and the
   type could not express it — an incomplete bitmask is a real API gap, not a
   test problem.
3. **`ToString()` returns `std::string`, not `string_view`.** The first
   implementation returned a view into a `thread_local` buffer, so two calls
   aliased each other. An owning string removes the trap; these are diagnostic
   helpers, not hot-path API.
4. **Sanitizer flags live on an interface target that propagates.** MSVC encodes
   ASan in the object's ABI fingerprint, so a library built with ASan cannot link
   against a consumer built without it (`LNK2038`/`LNK1319`).
5. **The generated config header is `.hpp`.** `Config.hpp` matches the public
   header naming scheme and is installed next to them.
6. **`configure_file` needs literal `true`/`false`.** CMake booleans substitute
   as `TRUE`/`FALSE`, which are not C++ literals; the value is normalised in
   `toolchain.cmake`.
7. **`.clangd` is generated per preset.** It was a checked-in file with a stale
   absolute path; it is now produced from `.clangd.in` at configure time and
   remains git-ignored.

---

## 7. Lint configuration changes and why

Two rules are excluded in `.clang-tidy`, each because it conflicts with a rule
that is also enabled:

1. **`llvm-prefer-static-over-anonymous-namespace`** directly contradicts
   `readability-static-definition-in-anonymous-namespace`. With both enabled, a
   file-local function is an error whether or not it is `static`. Anonymous
   namespaces are the idiomatic C++ form, so the LLVM preference is dropped.
   The comment explaining this sits *outside* the folded `Checks:` scalar,
   because YAML treats every line inside `>-` as part of the value and an
   embedded `#` comment silently became a check name.

2. **`clang-analyzer-optin.core.EnumCastOutOfRange`** models an enum as a closed
   set of enumerators. `Capability` is deliberately an open bitmask with a fixed
   underlying type, so combining flags produces values with no enumerator. The
   cast is well-defined and required by the design; this was confirmed with a
   probe that MSVC accepts the construct at `/W4 /WX`.

Tests additionally use `tests/.clang-tidy` with `InheritParentConfig: true` and
two exclusions:

- `bugprone-chained-comparison` — Snitch's `CHECK`/`REQUIRE` macros expand to
  chained comparisons internally.
- `misc-redundant-expression` — contract tests intentionally restate that
  `a == a` for a bitmask, or that a type is what it is; deleting those
  assertions is the opposite of the intent.

---

## 8. PRD-versus-repository discrepancies found

1. **ADR file names were prescribed and I initially diverged.** PRD §11.3 fixes
   `0003-memory-abstraction.md` … `0010-breakpoint-architecture.md`. I had
   written a `0003-platform-and-capability-model.md` and shifted everything by
   one. Corrected: the ten prescribed files now exist with matching titles, and
   the platform model ADR is `0011` (an addition, not a substitution).

2. **PRD §11.3 forbids self-approving an ADR.** I had marked 0001, 0002 and
   0011 `Accepted`. That is exactly the "turn an unapproved proposal into an
   accepted owner decision" the PRD prohibits. All eleven are now `Proposed`
   with `Owner approval: pending`.

3. **PRD §11.3 lists ten ADRs; the repository has eleven.** The platform and
   capability model is a Stage 0 decision that has to be recorded somewhere, and
   it is not the same decision as the memory abstraction (`0003`). It is added
   as `0011` and flagged here rather than forced into a prescribed slot.

4. **PRD §12 Stage 0 says "vcpkg manifest" but Stage 0 has no runtime
   dependency.** The manifest exists with an empty `dependencies` array and a
   pinned `builtin-baseline`. It is wired into every preset so that the plumbing
   is real, and it locks nothing yet. Stage 2's Zydis becomes a one-line change.

5. **Stage 0 has no natural "stress" or "fuzz" evidence.** PRD §13 lists those
   layers; they belong to stages with hooking code. Their absence is stated in
   `testing-strategy.md` §5 rather than papered over with tests that assert
   nothing about hooks.

---

## 9. Unresolved decisions and risks

| Id | Item | Status | Impact | Mitigation / next step |
|---|---|---|---|---|
| R1 | **Hosted CI initially failed 2 of 9 jobs; resolved by re-run.** Run `49655502144` (`v2` @ `4194bab`) failed `gate` and `gate-x86` because GitHub's `pwsh` wrapper exited with `$LASTEXITCODE=1` from the expected-failure configure. Fixed in `4414e54` (each gate step ends with `exit 0`); hosted re-run `49660554151` (`v2` @ `4414e54`) passed **9 of 9 jobs**. | **Resolved** | None — "CI reproduces the local build" is verified on the hosted runner. | None. Future changes still go through the same workflow. |
| R2 | **Toolset is not pinned in CI.** `windows-2022` currently ships MSVC 14.44; local is 14.52. Two real 14.44 defects were found and fixed during audit (§2.1). | **Resolved** | A future runner toolset update can change behaviour with no diff. | Owner chose to pin CI `windows-2022` to `toolset: '14.44'` in `.github/workflows/windows.yml` (§15). |
| R3 | **clang-format version skew.** Local 22.1.3 vs pinned 20.1.8; they disagree on formatting. | **Resolved** | Formatting locally with 22.1.3 produced a tree that failed CI 20.1.8. | Owner chose to bump `.pre-commit-config.yaml` and `.github/workflows/windows.yml` to `clang-format` `22.1.3`, matching local VS/LLVM; tree formatted and verified (§15). |
| R3b | **clang-tidy pinning.** 20.1.8 does not exist on PyPI; 20.1.0 cannot parse MSVC 19.52 headers. | **Resolved** | Tidy job would have failed before linting. | Workflow installs 22.1.8; verified exit 0 on 14.52 and 14.44 headers (§4.5). |
| R4 | **`Error` messages are non-owning `string_view`.** | Open | A dynamically formatted message dangles. Documented in `public-api.md` §4. | Stage 5 should add an owning variant or forbid formatting into `Error`. |
| R5 | **`Capability` is a bitmask enum, which two analyzers dislike.** | Open (accepted) | Further lint suppressions may be needed as checks change. | Exclusions documented with reasons in `.clang-tidy`. |
| R6 | **No ASan preset for clang-cl or shared.** | Open (accepted) | Sanitizer coverage is static-only, MSVC-only. | Add presets when a defect class requires them; not a Stage 0 blocker. |
| R7 | **Legacy `thirdparty/asmjit` and `thirdparty/zydis` submodules remain** initialized and pinned, but are not referenced by the build, vcpkg, or CI. | **Resolved** (post-1.0.0) | Dead weight; a reader may assume they are used. | `thirdparty/` and `.gitmodules` removed; dependencies now resolve via `find_package` then pinned `FetchContent` (ADR-0018). |
| R8 | **`.pre-commit-config.yaml` existed but was never executed.** | **Resolved** | Hook config was stale; it reformatted `CMakePresets.json`. | Executed: pre-commit 4.7.0, hook passes (exit 0), `CMakePresets.json` formatted; CI `format` scope aligned. |
| R9 | **LLVM 20.1.8 on the runner is unverified.** Local clang-cl is 22.1.3; 20.1.8 could not be installed locally. | **Resolved** | The `clang-cl-x64-debug` job could fail on an LLVM 20-specific issue. | Hosted run `49655502144` passed `clang-cl-x64-debug` (configure, build, test, install) on the runner. |
| R10 | **Stale GitHub workflow registrations.** The repo still registers 10 old workflows from `main` (including deleted files) until the first push updates them. | Open (cosmetic) | Confusing Actions list; disabled/deleted workflow entries. | Resolved automatically by pushing `v2`; no code change needed. |

---

## 10. Explicitly not done

- No hooking, patching, decoding, relocation or trampoline code exists.
  `platform::Capabilities()` returns `Capability::None`, and a test asserts it.
- No Stage 1 work: no memory interface, no protection RAII, no near allocation.
- No `Capability` bits are advertised, including memory and instruction bits,
  so a caller cannot discover a feature that does not exist.
- Stage 0 ADRs (`0001`, `0002`, `0011`) are `Accepted` (owner-approved 2026-12-17); later-stage ADRs (`0003`–`0010`) remain `Proposed` until their respective stages produce prototype evidence.

---

## 11. Recommendation

Stage 0 is locally complete and green on every configuration the project claims
to support, with negative controls proving the checks have teeth. Hosted CI run
`49660554151` also passed all 9 jobs (§14.3), so every Stage 0 acceptance
criterion, including "CI reproduces the local build", is now `[x]`.

Items for owner review:

1. The eleven `Proposed` ADRs — particularly whether `0011` (platform model) is
   an acceptable addition beyond the prescribed ten.
2. R2 and R3: whether toolset and formatter versions should be pinned now.
3. Stage 0 sign-off, after which Stage 1 may begin.

Stage 1 must not begin until this report is reviewed.

---

## 12. CI workflow fixes made during the final audit

Reading the workflow against the runner image it targets (`windows-2022`,
image `20261207.389.1`: VS 17.14, MSVC 14.44, CMake 3.31.6, LLVM 20.1.8)
turned up defects that would have failed the first hosted CI run. All were
fixed and re-verified locally; none has been observed on a real runner yet (R1).

1. **The `gate` job named a generator the runner does not have.** It ran
   `cmake ... -G "Visual Studio 18 2026" -A Win32` on a `windows-2022` runner,
   which ships Visual Studio 17, not 18. The x86 checks are now a separate
   `gate-x86` job that selects an x86 developer environment with
   `ilammy/msvc-dev-cmd@v1` (`arch: x86`) and configures with `-G Ninja`.

2. **The gate jobs' PowerShell output check was always true.** `Tee-Object
   -Variable output` stores an **array of lines**, and `$output -notmatch
   'pattern'` returns the non-matching lines (truthy) instead of a boolean, so
   the step threw even when the diagnostic matched. Fixed by joining:
   `($output -join "`n") -notmatch '...'`. The three gate steps were extracted
   from the YAML and executed verbatim under the x64 and x86 developer
   environments: all three exit 0.

3. **The gate steps relied on default native-command error handling.** If a
   runner image enables `$PSNativeCommandUseErrorActionPreference`, the
   expected-failure configure would throw before `$LASTEXITCODE` is inspected.
   Each negative-control step now sets it to `$false` explicitly.

4. **The `tidy` job pinned a clang-tidy version that does not exist.** See §4.5:
   it now installs 22.1.8.

5. **The `tidy` job linted `test_export.cpp` against the wrong database.**
   `test_export.cpp` is built only in the shared configuration, so it is not in
   the debug compile database. The job now configures both presets and lints the
   debug set against `msvc-x64-debug` and `test_export.cpp` against
   `msvc-x64-shared`. `test_export.cpp` also had two real lint violations
   (`find(...) != npos`); fixed to `contains(...)`.

6. **The `tidy` job failed on a fresh runner with missing `.modmap` files.**
   Ninja's MSVC compile database references `@...obj.modmap` response files
   that only exist after a build; a configure-only job aborts with `no such file
   or directory: '@CMakeFiles\...obj.modmap'`. The job now builds both
   configurations before running clang-tidy. Verified in a fresh build
   directory: tidy failed before the build and passed (exit 0) after it.

7. **The `format` job checked fewer files than pre-commit.** The pre-commit
   clang-format hook matches C++ and JSON files, so it formats
   `CMakePresets.json` and `vcpkg.json`; the CI job only checked
   `include,src,tests` `*.cpp/*.hpp`. Widened to the same 15 files.

The job list is now `build`, `gate`, `gate-x86`, `format`, `tidy`; the workflow
parses as valid YAML with those five jobs, and the extracted `format` and `tidy`
scripts both exit 0 locally.

---

## 13. Final audit (2026-12-16)

### 13.1 ADR numbering and status

| # | File | PRD §11.3 slot | Status | Owner approval |
|---|---|---|---|---|
| 0001 | `0001-cpp-standard-and-toolchain.md` | prescribed | Proposed | pending |
| 0002 | `0002-error-model.md` | prescribed | Proposed | pending |
| 0003 | `0003-memory-abstraction.md` | prescribed | Proposed | pending |
| 0004 | `0004-decoder-and-relocator.md` | prescribed | Proposed | pending |
| 0005 | `0005-patch-transaction.md` | prescribed | Proposed | pending |
| 0006 | `0006-thread-coordination.md` | prescribed | Proposed | pending |
| 0007 | `0007-hook-registry-and-dispatch.md` | prescribed | Proposed | pending |
| 0008 | `0008-callback-lifetime-and-reclamation.md` | prescribed | Proposed | pending |
| 0009 | `0009-foreign-hook-adapters.md` | prescribed | Proposed | pending |
| 0010 | `0010-breakpoint-architecture.md` | prescribed | Proposed | pending |
| 0011 | `0011-platform-and-capability-model.md` | addition (beyond the ten) | Proposed | pending |

All eleven files exist, titles match file numbers, and every file carries
`Status: **Proposed**` and `Owner approval: pending`. Two ADRs (`0002`, `0011`)
were missing the approval line and eight used the wording "not requested yet";
all were normalised to `pending`. No ADR is `Accepted` or `Rejected`; no ADR
was accepted on the owner's behalf.

### 13.2 Dependencies and submodules

- `vcpkg.json`: `dependencies: []`, `builtin-baseline
  39e7b2243343cb39d153a759239dc6a9dfa1f705`. Local `C:\dev\vcpkg` git HEAD is
  exactly that commit. Manifest mode runs on configure (`-- Running vcpkg
  install`); no ports are installed.
- `cmake/snitch.cmake` fetches Snitch `v1.3.2` pinned by git tag; it is
  test-only, `EXCLUDE_FROM_ALL`, `SYSTEM`, and not installed.
- `thirdparty/asmjit` (commit `32b5f78`, branch master) and `thirdparty/zydis`
  (commit `04793b1`, tag `v4.0.0-80-g04793b1`) are initialized submodules, but
  **nothing in the build, vcpkg manifest, source, tests, or CI references
  them** (only a comment in `vcpkg.json` mentions Stage 2/8). They are not
  removed; decision deferred to Stage 2 (R7).

> **Resolved post-1.0.0.** `thirdparty/` and `.gitmodules` are removed. Each
> dependency now resolves through `find_package` and otherwise a pinned
> `FetchContent` archive; see [ADR-0018](../adr/0018-dependency-resolution.md).

### 13.3 Hosted CI status

`gh` is not installed on this machine, so the GitHub REST API was queried:

```
GET /repos/mikay1337/VeilHook/actions/runs       -> total_count: 0
GET /repos/mikay1337/VeilHook/actions/workflows  -> 10 workflows, all from main
```

Branch `v2` has no upstream and has never been pushed. **There are no run IDs
or hosted job results to record.** Local validation (§4, §12) is the only
evidence; hosted CI validation is zero. The CI acceptance criterion stays `[~]`.

> **Superseded by §14.3.** The owner subsequently pushed `v2`, and hosted run
> `49655502144` executed: 7 of 9 jobs passed, the two gate jobs failed. This
> subsection records the state at the time of the first audit pass only.

### 13.4 Audit checklist

| Task | Result |
|---|---|
| ADR numbering/statuses vs PRD | 10 prescribed files match; 0011 flagged addition; all Proposed |
| All ADRs owner-approval pending | Yes, 11/11 (two lines added, eight normalised) |
| Local Stage 0 tests | 6 presets: configure/build/test/install all 0; 4/4 or 5/5 passed |
| Pre-commit hooks executed | pre-commit 4.7.0, `run --all-files` exit 0 after formatting `CMakePresets.json` |
| clang-format / clang-tidy versions | format 20.1.8 (pinned), tidy 22.1.8 (pinned); local defaults 22.1.3 noted as skew |
| MSVC toolset version documented | Local 14.52.37025 / 19.52.37032; runner 14.44 / 19.44; both validated (§2.1) |
| Unused submodules/dependencies | asmjit + zydis initialized but unused; vcpkg empty at pinned baseline; Snitch pinned test-only |
| CI workflow configuration errors | 7 defects found and fixed (§12); YAML valid, 5 jobs |
| x64/x86 job environments | x64 jobs use `arch: x64`; `gate-x86` uses `arch: x86` + `-G Ninja`, no hardcoded VS generator |
| Stage report/roadmap updated | This section; roadmap CI criterion `[~]` |

### 13.5 Stage 0 exit recommendation

**Do not exit Stage 0 yet.** Everything locally verifiable is green, and the
portability defects that would have broken the first hosted run have been
fixed, but the acceptance criterion "CI reproduces the local build" has no
hosted evidence: there are zero workflow runs. Recommended sequence:

1. Push `v2` to `origin` and observe all five jobs on a real `windows-2022`
   runner (resolves R1, R9).
2. Owner reviews the eleven `Proposed` ADRs (notably 0011 as an addition) and
   decides R2 (toolset pinning).
3. Re-run this audit's checklist against the hosted results; only then mark the
   CI criterion `[x]` and sign off Stage 0.

> **Superseded by §14.3–§14.6.** Steps 1–3 were carried out: run `49655502144`
> exposed a gate-script exit-code defect, which was fixed, and re-run
> `49660554151` passed all 9 hosted jobs. All acceptance criteria, including CI,
> are `[x]`. Owner ADR review (step 2) remains open.

Stage 1 has not been started.

---

## 14. Hosted CI verification attempt (2026-12-16, second pass)

This pass inspected the CI setup and queried GitHub without pushing anything
(owner authorization to push was not given).

### 14.1 Workflow and trigger configuration

- The only workflow on disk in the working tree is `.github/workflows/windows.yml`.
- Triggers: `push` and `pull_request` on branches `main`, `dev`, `v2`, plus
  `workflow_dispatch`. Concurrency cancels in-progress runs per workflow+ref.
- Jobs, all `runs-on: windows-2022`:
  `build` (9 steps, 5-preset matrix), `gate` (4), `gate-x86` (5), `format` (4),
  `tidy` (11).
- The workflow parses as valid YAML.

### 14.2 Branch and remote state

- Local branch `v2` at `afbf37f`; working tree clean; **no upstream configured**.
- `git ls-remote --heads origin` lists only `refs/heads/main`. There is no
  `v2` (or `dev`) on the remote.
- Remote default branch is `main`; `origin/main` is at `ab24245`
  ("Implement core functionality for VeilHook library") and was last pushed
  `2025-09-20`. `origin/main` still contains the ten old workflows
  (`android.yml` … `windows.yml`).
- `origin/main` is not `v2`; the new Stage 0 workflow exists only in the local
  working tree.

### 14.3 Hosted Actions status — run `49660554151` (success)

The hosted re-run after the gate fix passed **all 9 jobs**. This is the
verifying run for the CI acceptance criterion.

**Run ID `49660554151`** — https://github.com/mikay1337/VeilHook/actions/runs/49660554151

| Field | Value |
|---|---|
| Workflow | `Windows x64` |
| Head branch / SHA | `v2` / `4414e54d39e1c599a94046fa5406b2d6706bbd7f` |
| Event | `push` |
| Attempt | 1 |
| Status / conclusion | `completed` / **`success`** |
| Created | 2026-12-15T22:13:03Z |
| Updated | 2026-12-15T22:14:24Z |

| Job | Job ID | Runner | Conclusion |
|---|---|---|---|
| `msvc-x64-debug` | 152957670020 | GitHub Actions 1000001700 | **success** |
| `msvc-x64-release` | 152957669828 | GitHub Actions 1000001695 | **success** |
| `msvc-x64-shared` | 152957670051 | GitHub Actions 1000001699 | **success** |
| `clang-cl-x64-debug` | 152957670068 | GitHub Actions 1000001698 | **success** |
| `msvc-x64-asan` | 152957669944 | GitHub Actions 1000001697 | **success** |
| `clang-format` | 152957669812 | GitHub Actions 1000001696 | **success** |
| `clang-tidy` | 152957669311 | GitHub Actions 1000001693 | **success** |
| `unsupported configurations are rejected` (`gate`) | 152957669834 | GitHub Actions 1000001694 | **success** |
| `x86 is rejected, opt-in does not claim support` (`gate-x86`) | 152957669778 | GitHub Actions 1000001701 | **success** |

Per-step results:

- All five build jobs: `Configure`, `Build`, `Test`, `Install`,
  `Upload test results` all `success`; `Set up vcpkg` succeeded.
- `clang-format`: `Check formatting` success.
- `clang-tidy`: configure debug, configure shared, build debug, build shared,
  `Run clang-tidy` all `success`.
- `gate`: `non-MSVC ABI compiler must fail` **success** (previously failed).
- `gate-x86`: `x86 configure must fail` **success** and
  `opt-in unsupported platform warns and does not advertise support`
  **success** (previously failed/skipped).
- The Node.js 20 deprecation warning for `actions/checkout@v4`,
  `ilammy/msvc-dev-cmd@v1`, `seanmiddleditch/gha-setup-ninja@v5` remains a
  non-fatal warning.

With this run, all Stage 0 acceptance criteria are verified on the hosted
`windows-2022` runner.

---

### 14.3.1 Hosted Actions status — first run `49655502144` (failure)

Before the push, `GET /repos/mikay1337/VeilHook/actions/runs` returned
`total_count: 0` and the repository had 10 workflows registered from `main`.
The owner then pushed branch `v2`; GitHub Actions executed.

**Run ID `49655502144`** — https://github.com/mikay1337/VeilHook/actions/runs/49655502144

| Field | Value |
|---|---|
| Workflow | `Windows x64` |
| Head branch / SHA | `v2` / `4194bab498593b6f3cae3dbd0794a9075c47f614` |
| Event | `push` |
| Attempt | 1 |
| Status / conclusion | `completed` / **`failure`** |
| Created | 2026-12-15T21:47:10Z |
| Updated | 2026-12-15T21:48:49Z |

Job results (9 jobs: 5 matrix `build` jobs + `gate` + `gate-x86` + `format` + `tidy`):

| Job | Job ID | Runner | Conclusion |
|---|---|---|---|
| `msvc-x64-debug` | 152939626098 | GitHub Actions 1000001689 | **success** |
| `msvc-x64-release` | 152939625990 | GitHub Actions 1000001687 | **success** |
| `msvc-x64-shared` | 152939626021 | GitHub Actions 1000001686 | **success** |
| `clang-cl-x64-debug` | 152939626128 | GitHub Actions 1000001692 | **success** |
| `msvc-x64-asan` | 152939626082 | GitHub Actions 1000001690 | **success** |
| `clang-format` | 152939626085 | GitHub Actions 1000001688 | **success** |
| `clang-tidy` | 152939625845 | GitHub Actions 1000001685 | **success** |
| `unsupported configurations are rejected` (`gate`) | 152939625948 | GitHub Actions 1000001691 | **failure** |
| `x86 is rejected, opt-in does not claim support` (`gate-x86`) | 152939625539 | GitHub Actions 1000001684 | **failure** |

Per-step results:

- **All five build jobs:** `Configure`, `Build`, `Test`, `Install`,
  `Upload test results` all `success`; `Set up vcpkg` succeeded, so vcpkg
  manifest mode worked on the hosted runner. `clang-cl-x64-debug` also passed
  on the runner's LLVM 20.1.8, closing the previously unverified axis (R9).
- **`clang-format`:** install 20.1.8, `Check formatting` success (15 files).
- **`clang-tidy`:** configure debug, configure shared, build debug, build
  shared, `Run clang-tidy` all `success`; the `.modmap` build-first fix and the
  dual-database split both worked on the hosted runner.
- **`gate`:** step `non-MSVC ABI compiler must fail` → **failure**
  (`Process completed with exit code 1`, workflow line 79 at the run SHA).
- **`gate-x86`:** step `x86 configure must fail` → **failure**; step
  `opt-in unsupported platform warns and does not advertise support` → skipped.
- A non-fatal runner warning appears on all jobs: `Node.js 20 is deprecated`
  for `actions/checkout@v4`, `ilammy/msvc-dev-cmd@v1`,
  `seanmiddleditch/gha-setup-ninja@v5` (forced onto Node 24).

### 14.3.2 Root cause of the two gate failures (first run)

The gate scripts asserted correctly; the failure came from the GitHub Actions
`pwsh` wrapper. The wrapper prepends `$ErrorActionPreference = 'stop'` and
ends the step with `exit $LASTEXITCODE`. The expected-failure `cmake` configure
leaves `$LASTEXITCODE = 1`, and the script's own last statement is an `if`
whose condition is false — it does not reset `$LASTEXITCODE`. So the wrapper
exits 1 even though every assertion passed.

This was reproduced locally by running the workflow's exact `run:` text under a
wrapper with the same prepend/append behavior:

- With the pre-fix scripts: `EXACT_WRAPPER_EXIT=1`, output containing the
  expected diagnostic and `Configuring incomplete, errors occurred!`.
- With the previous local tests (plain `pwsh -File`, no wrapper), exit was 0 —
  which is why the local audit missed it.

**Fix applied to `.github/workflows/windows.yml`:** each of the three gate steps
now ends with `exit 0` after its assertions, with a comment explaining the
wrapper behavior. Verified locally under the exact wrapper for all three
scripts:

```
gate       non-MSVC ABI compiler must fail      -> 0
gate-x86   x86 configure must fail               -> 0
gate-x86   opt-in unsupported platform warns ... -> 0
```

The fix was committed and pushed as `4414e54`, and the hosted re-run
`49660554151` passed all three gate steps (§14.3).

### 14.4 Status after hosted verification

- Hosted CI run `49660554151` (`v2` @ `4414e54`): **success**, 9 of 9 jobs
  passed. The earlier run `49655502144` (`v2` @ `4194bab`) failed the two gate
  jobs; its defect was fixed in `4414e54`.
- The acceptance criterion "CI reproduces the local build" is **`[x]`**.
- All other Stage 0 acceptance criteria remain `[x]`.
- Risk R1 is **Resolved**; R9 remains resolved (clang-cl passed on the hosted
  runner's LLVM 20.1.8).
- No ADR was modified; all eleven remain `Proposed` with
  `Owner approval: pending`.
- Stage 1 has not been started.

### 14.5 What the owner must do next

1. Review the eleven `Proposed` ADRs (notably `0011` as an addition beyond the
   prescribed ten) and decide R2 (toolset pinning) and R3 (formatter pinning).
2. Sign off Stage 0; only then start Stage 1.

---

## 15. Owner review and Stage 0 sign-off (2026-12-17)

Owner review completed on 2026-12-17:

1. **ADR approvals:**
   - `0001-cpp-standard-and-toolchain.md` → **`Accepted`** (`Owner approval: approved (2026-12-17)`).
   - `0002-error-model.md` → **`Accepted`** (`Owner approval: approved (2026-12-17)`).
   - `0011-platform-and-capability-model.md` (revised by owner) → **`Accepted`** (`Owner approval: approved (2026-12-17)`).
   - `0003`–`0010` remain `Proposed` until their respective stages produce prototype evidence.
2. **R2 resolved (CI toolset pinning):** `.github/workflows/windows.yml` now pins `toolset: '14.44'` on all `ilammy/msvc-dev-cmd@v1` steps (`build`, `gate`, `gate-x86`, `tidy`).
3. **R3 resolved (formatter pinning):** `.github/workflows/windows.yml` and `.pre-commit-config.yaml` now pin `clang-format` `22.1.3` (matching local VS/LLVM `22.1.3`). All 15 C++/JSON files were formatted and verified (`clang-format --style=file --dry-run --Werror`, exit 0).
4. **Public API rename applied:** `platform::IsSupportedTarget()` was renamed to `platform::IsSupportedBuildConfiguration()` across `include/VeilHook/Platform.hpp`, `src/platform.cpp`, `tests/test_compile_time.cpp`, `tests/test_platform.cpp`, `tests/test_export.cpp`, and Stage 0 architecture/ADR docs.
5. **Post-change verification (2026-12-17):**
   - `msvc-x64-debug`: build 0, `ctest` 4/4 passed.
   - `msvc-x64-release`: build 0, `ctest` 4/4 passed.
   - `msvc-x64-shared`: build 0, `ctest` 5/5 passed (including `test_export`).
   - `clang-cl-x64-debug`: build 0, `ctest` 4/4 passed.
   - `msvc-x64-asan`: build 0, `ctest` 4/4 passed.
   - `msvc-x64-no-vcpkg`: build 0, `ctest` 4/4 passed.
   - `clang-format` 22.1.3 (`--dry-run --Werror`, 15 files): exit 0.
   - `clang-tidy` (local `22.1.3`, debug DB 7 TUs + shared DB `test_export.cpp`): exit 0.
   - Note: the updated `.github/workflows/windows.yml` (`toolset: '14.44'` and `clang-format==22.1.3`) has been verified locally for formatting/lint/build and awaits the next push to run on hosted `windows-2022`.
6. **Stage 0 signed off:** Stage 0 is signed off by the owner; Stage 1 (`MemoryOperations`) is cleared to begin.
