# ADR 0001 — C++ standard and toolchain baseline

- Status: **Proposed**
- Date: 2026-12-15
- Stage: 0
- Owner approval: pending

## Context

The PRD requires C++23 (`§1`, `§10.4`) and names Windows x64 as the first target
with MSVC tested first and clang-cl possibly added to CI (`§4.3`). The previous
repository contained three conflicting designs built on a partially configured
toolchain, which is why it never reached a building state.

## Decision

1. **C++23 as the only baseline.** `CMAKE_CXX_STANDARD 23` with
   `CMAKE_CXX_STANDARD_REQUIRED ON` and `CMAKE_CXX_EXTENSIONS OFF`.
2. **MSVC ABI toolchains only for Stage 0**: MSVC, and clang-cl when CI proves
   it. Configure fails for any other compiler with an explicit message.
3. **Explicit conformance flags** on the interface target
   `VeilHook::cxx_flags`: `/std:c++latest`, `/Zc:__cplusplus`, `/permissive-`,
   `/utf-8`, `/EHsc`, `/Zc:preprocessor`, `/Zc:inline`.
   - `/std:c++latest` is required because MSVC 19.5x does not expose
     `std::expected` under `/std:c++23`.
   - `/Zc:__cplusplus` is required so `__cplusplus` reports `202400`, which the
     compile-time tests assert.
4. **`/EHsc` even though the public API does not throw.** The standard library
   and third-party code still require a consistent exception model. Callback
   exception policy remains an open decision (PRD §16.5).
5. **Warnings as errors for first-party code only.** Third-party dependencies
   are not linked against the warning policy.

## Consequences

- A GCC or vanilla-Clang build is a hard configure error, not a build that
  produces a library nobody tested.
- Adding a real port (for example Linux x64) requires changing the gate, the
  CI matrix, and the capability table together. It cannot happen by accident.
- `/std:c++latest` means a compiler update can change language behaviour. CI
  currently uses the `windows-2022` runner image's default toolset rather than a
  pinned one, so a toolset change arrives without a diff. Pinning is a known
  gap, recorded in the Stage 0 report rather than described as solved here.
