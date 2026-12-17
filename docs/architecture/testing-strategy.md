# VeilHook — Testing Strategy

Status: **Proposed** (Stage 2)
Owner approval: pending

What is tested, at which layer, and what counts as evidence. PRD §13 is the
source; this document records how it is applied in this repository.

## 1. Test layers

| Layer | Purpose | Where | Stage introduced |
|---|---|---|---|
| Compile-time | Types, signatures, constness, target detection | `static_assert` in `tests/test_compile_time.cpp` | 0 |
| Header self-containment | Each public header compiles as the first include | `cmake/header-checks.cmake` | 0 |
| Export/import | Shared build exposes every public symbol | `tests/test_export.cpp` | 0 |
| Unit | Errors, platform model, memory math, decoder, relocation | one executable per file | 0, extended per stage |
| Integration | Real functions, trampolines, activation, original calls | per-stage | 5+ |
| Stress | Multithreaded dispatch, concurrent lifecycle, install/remove loops | per-stage | 4+ |
| Fuzz | Decoder input, relocation planning, foreign patch classification | per-stage | 2+ |
| Failure injection | Allocator/protection/coordination failures, rollback | per-stage | 1+ |

## 2. One executable per translation unit

Each test file builds its own executable:

```
tests/test_error.cpp  ->  bin/veilhook_test_error.exe
```

Reasons:

- A crash or hang in one file cannot take down the rest of the suite.
- Later stages add stress tests that need their own process and their own
  timeout.
- `ctest` reports per-file results, so a regression names its file immediately.

Snitch supplies `main()` through its own static library, so there is exactly one
implementation in the build and tests never define `SNITCH_IMPLEMENTATION`
themselves.

## 3. Tests must be able to fail

A green test that cannot fail is worse than no test. Every non-trivial guarantee
needs a control that demonstrates the check has teeth, either as a test or as a
documented manual verification recorded in the stage report.

Stage 0 verifications of this kind (recorded in the Stage 0 report):

- Header checks: removing an `#include` from a public header breaks the
  corresponding check target.
- Export/import: removing `VEILHOOK_API` from one public function breaks the
  shared-build link with `LNK2019`.
- ASan: an out-of-bounds write in a separate probe is detected by the same
  configuration the tests use.
- Platform gate: x86 and plain-Clang configure attempts are rejected with a
  specific message.

## 4. Naming and tagging

- File: `test_<area>.cpp`.
- Snitch test case tags match the area: `[error]`, `[platform]`, `[version]`,
  `[export]`, `[compile-time]`, `[decoder]` (with `[corpus]`, `[encoding]`,
  `[branch]`, `[rip-relative]`, `[boundaries]`, `[unsupported]`, `[fuzz]`,
  `[truncated]`, `[invalid]` sub-tags).
- Tags allow focused runs: `veilhook_test_error.exe "[platform]"`.

## 5. What is not covered

Stage 2 adds decoder unit/fuzz tests (see `stage-2.md` for the run counts) but
there is still no hooking code, so there are no integration or hook-lifecycle
stress tests yet. Their absence is expected and must not be cited as evidence
for any hook feature. Each later stage adds its layer and records the result in
its stage report.

## 6. CI as evidence

CI runs the same CMake presets as a developer, so a green pipeline is a statement
about the documented build rather than about a separate YAML build. The preset
set is:

- `msvc-x64-debug`, `msvc-x64-release` — the default toolchain.
- `msvc-x64-shared` — exercises the export/import path.
- `clang-cl-x64-debug` — MSVC ABI, LLVM frontend.
- `msvc-x64-asan` — address sanitizer.

The presets resolve Zydis 4.1.1 and Zycore 1.5.1 from a validated local source
when `thirdparty/zydis` is initialized, otherwise from pinned SHA-256 verified
FetchContent archives. Hosted CI checks out without submodules, so it exercises
the FetchContent path; both libraries are asserted to be `STATIC_LIBRARY`
targets with their static-build definitions. Invalid local sources fail
configure instead of falling back to a remote revision.

Plus non-build jobs: `clang-format`, `clang-tidy`, and two gate jobs
(`gate`, `gate-x86`) that assert unsupported configurations are *rejected* and
that the opt-in escape hatch does not claim support. Hosted CI is verified on
`windows-2022` (see Stage 0 report §14.3).
