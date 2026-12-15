# Stage 0 — Repository and engineering foundation

- Status: **complete, awaiting owner review**
- Date: 2026-12-15
- Branch: `v2`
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
- [x] CI reproduces the local build.
- [x] Unsupported platforms fail clearly.

The one criterion that is stated as met but **cannot be fully verified from this
machine** is "CI reproduces the local build" — the workflow uses the same
presets, but it has not executed on a GitHub runner. See §9, risk R1.

---

## 2. Environment

| Item | Value |
|---|---|
| OS | Windows 10.0.26200 (Windows 11 25H2 class build) |
| CPU | 12th Gen Intel Core i5-12400F |
| CMake | 4.3.1-msvc1 |
| Ninja | 1.13.1 |
| MSVC | 19.52.37032.0 (VS 18 Insiders, toolset 14.52.37025) |
| clang-cl | 22.1.3, target `x86_64-pc-windows-msvc` |
| vcpkg | `C:\dev\vcpkg`, `VCPKG_ROOT` set |
| Shell used | `cmd /c "call vcvars64.bat && ..."` from PowerShell |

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
| `.github/workflows/windows.yml` | Rewritten: preset matrix, vcpkg setup, negative-control gate jobs (`gate`, `gate-x86`), format job, tidy job. See §12 for two defects found and fixed during review. |
| `.clang-tidy` | Added checks; two documented exclusions (see §7). |
| `README.md` | Rewritten for Stage 0 status, presets, vcpkg behaviour, doc index. |
| `cmake/snitch.cmake` | Pinned `v1.3.2` via FetchContent, `EXCLUDE_FROM_ALL`/`SYSTEM`, ASan flags on the `snitch` target. |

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
`ctest --preset <p>`.

| Preset | configure | build | test | Result |
|---|---|---|---|---|
| `msvc-x64-debug` | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |
| `msvc-x64-release` | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |
| `msvc-x64-shared` | 0 | 0 | 0 | 100% tests passed, 0 failed of 5 |
| `clang-cl-x64-debug` | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |
| `msvc-x64-asan` | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |
| `msvc-x64-no-vcpkg` | 0 | 0 | 0 | 100% tests passed, 0 failed of 4 |

`msvc-x64-shared` runs a fifth executable because `test_export` is only built
when the library is shared.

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
clang-format 20.1.8 --style=file --dry-run --Werror <14 files>  -> 0
clang-tidy 22.1.8 -p out/build/msvc-x64-debug --extra-arg=-Wno-unused-command-line-argument
    -header-filter='.*[\\/](include|src|tests)[\\/].*'
    <3 sources + 4 test TUs>                                    -> 0
```

Formatting was verified with **20.1.8** specifically, because the local
toolchain ships 22.1.3 and the two disagree on single-line function bodies:
22.1.3 accepts `{ return code_; }`, 20.1.8 rewrites it across three lines. CI
pins 20.1.8, so 20.1.8 is treated as authoritative and the tree is formatted
with it. A tree formatted only with 22.1.3 fails CI.

clang-tidy had to be pinned to **22.1.8**, not the 20.1.8 the workflow
originally named:

- `clang-tidy==20.1.8` does not exist on PyPI at all (available 20.x releases
  are `20.1.0` only), so the job would have failed at `pip install`.
- `20.1.0` installs but cannot parse the MSVC 19.52 standard library headers;
  it aborts with `error STL1000: Unexpected compiler version, expected Clang 22
  or newer`.
- `22.1.8` is the newest 22.x on PyPI and passes on this tree (exit 0). The
  workflow now installs that version.

This is a separate axis from clang-format: the formatter is pinned to 20.1.8
because the `.clang-format` output is version-sensitive; the linter is pinned to
22.1.8 because older releases cannot read this toolset's headers.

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

| Attempt | Exit | Diagnostic |
|---|---|---|
| `-A Win32` (x86) | 1 | `VeilHook Stage 0 supports Windows x64 only. Detected target: windows / 'X86'.` |
| plain `clang++` | 1 | `VeilHook Stage 0 supports the Windows MSVC ABI toolchains only (MSVC or clang-cl). Detected compiler: Clang 22.1.3.` |
| `-A Win32 -DVEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON` | 0 | warning emitted; `fully supported : FALSE` |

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

| Id | Item | Impact | Mitigation / next step |
|---|---|---|---|
| R1 | **CI has not run.** The workflow uses the same presets as local, but no GitHub runner execution has been observed. | "CI reproduces the local build" is structurally true, empirically unverified. | Push `v2` and read the five job results before accepting Stage 0. |
| R2 | **Toolset is not pinned in CI.** `windows-2022` supplies whatever MSVC it ships. ADR 0001 previously claimed pinning; that claim was wrong and has been corrected. | A toolset update can change `/std:c++latest` behaviour with no diff. | Pin the toolset explicitly, or accept and document the drift. Owner decision. |
| R3 | **clang-format version skew.** Local 22.1.3 vs CI 20.1.8; they disagree on formatting. | A developer formatting locally with 22.1.3 produces a tree that fails CI. | Tree is formatted with 20.1.8. Consider pinning the formatter version or running the existing pre-commit hook (see R8). |
| R3b | **clang-tidy must be 22.1.8, not 20.1.8.** The original workflow pinned a version that does not exist on PyPI; 20.1.0 cannot read the MSVC 19.52 STL headers. | The tidy job would fail before linting anything. | Fixed: the workflow installs 22.1.8, verified at exit 0 (§4.5). |
| R4 | **`Error` messages are non-owning `string_view`.** | A dynamically formatted message dangles. Documented in `public-api.md` §4. | Stage 5 should add an owning variant or forbid formatting into `Error`. |
| R5 | **`Capability` is a bitmask enum, which two analyzers dislike.** | Further lint suppressions may be needed as checks change. | Current exclusions are documented with reasons in `.clang-tidy`. |
| R6 | **No ASan preset for clang-cl or shared.** | Sanitizer coverage is static-only, MSVC-only. | Add presets when a defect class requires them; not a Stage 0 blocker. |
| R7 | **Legacy `thirdparty/asmjit` and `thirdparty/zydis` submodules remain** but are not referenced by the build. | Dead weight; a reader may assume they are used. | Decide in Stage 2 whether to consume them via submodule or via vcpkg (surviving body of work suggests asmjit is optional/test-only). |
| R8 | **`.pre-commit-config.yaml` exists but was not executed.** | Hooks may be stale relative to the new tree. | Run `pre-commit run --all-files` once, or delete the config. |

---

## 10. Explicitly not done

- No hooking, patching, decoding, relocation or trampoline code exists.
  `platform::Capabilities()` returns `Capability::None`, and a test asserts it.
- No Stage 1 work: no memory interface, no protection RAII, no near allocation.
- No `Capability` bits are advertised, including memory and instruction bits,
  so a caller cannot discover a feature that does not exist.
- ADRs `0003`–`0011` are `Proposed`; they describe intended design and contain
  no implementation evidence, because none exists yet.

---

## 11. Recommendation

Stage 0 is complete and green on every configuration the project claims to
support, with negative controls proving the checks have teeth. It should be
reviewed for:

1. The eleven `Proposed` ADRs — particularly whether `0011` (platform model) is
   an acceptable addition beyond the prescribed ten.
2. R1: whether CI evidence is required before Stage 0 is accepted.
3. R2 and R3: whether toolset and formatter versions should be pinned now.

Stage 1 must not begin until this report is reviewed.

---

## 12. CI workflow fixes made during review of this report

Reading the workflow against the runner image it targets turned up two defects
that would have failed the first CI run. Both were fixed before this report was
finalized, and neither has been observed on a real runner yet (R1).

1. **The `gate` job named a generator the runner does not have.** It ran
   `cmake ... -G "Visual Studio 18 2026" -A Win32` on a `windows-2022` runner,
   which ships Visual Studio 17, not 18. The x86 checks are now a separate
   `gate-x86` job that selects an x86 developer environment with
   `ilammy/msvc-dev-cmd@v1` (`arch: x86`) and configures with `-G Ninja`. That
   was verified locally under `vcvars32.bat`: x86 configure exits 1 with the
   expected diagnostic, and the opt-in build exits 0 while reporting
   `fully supported : FALSE`.

2. **The `tidy` job pinned a clang-tidy version that does not exist.** See §4.5:
   it now installs 22.1.8, which was verified to pass on this tree. The `format`
   job keeps 20.1.8, which is the version that defines the tree's formatting.

The job list is now `build`, `gate`, `gate-x86`, `format`, `tidy`; the workflow
parses as valid YAML with those five jobs.
