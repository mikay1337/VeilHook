<div align="center">

# VeilHook

[![Windows x64](https://github.com/mikay1337/VeilHook/actions/workflows/windows.yml/badge.svg)](https://github.com/mikay1337/VeilHook/actions/workflows/windows.yml)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit)](https://github.com/pre-commit/pre-commit)

</div>

***

Modern C++23, in-process function and execution-flow hooking library.

**Status: Stage 2 — x64 instruction decoding and analysis.** VeilHook does not
hook anything yet, on purpose. Stage 1 added the internal memory layer behind
platform interfaces (query, read/write validation, protection change and RAII
restoration, executable allocation, near-allocation, instruction-cache
maintenance). Stage 2 adds the internal instruction layer behind an
architecture-independent decoder interface: the Zydis-backed Windows x64 decoder
(pinned to Zydis 4.1.1 / Zycore 1.5.1 and built statically), instruction length
and operand metadata, branch classification, RIP-relative operand detection,
instruction-boundary analysis, and explicit unsupported-instruction
classification. No relocation, trampoline, patching or hooking code exists. On
the supported Windows x64 configuration
`VeilHook::platform::Capabilities()` advertises the five implemented memory
capabilities and `InstructionDecoding`; no relocation or hooking capability is
advertised.

## Supported configuration

| | |
|---|---|
| OS | Windows x64 user-mode, in-process |
| Language | C++23 |
| Toolchains | MSVC and clang-cl (both verified locally and in hosted Windows x64 CI) |
| Shared / static | Both; the shared build adds the export/import test |

Any other platform, architecture or compiler is a **hard configure error**, not
a build that quietly produces a library nobody tested. See
[`docs/architecture/overview.md`](docs/architecture/overview.md).

## Building

```powershell
cmake --preset msvc-x64-debug
cmake --build --preset msvc-x64-debug
ctest --preset msvc-x64-debug
```

Presets: `msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`,
`clang-cl-x64-debug`, `msvc-x64-asan`. Each must be run from a developer
environment (`vcvars64.bat`) because they use Ninja with the MSVC toolset.

No dependency manager or toolchain file is required. CMake resolves the decoder
dependencies itself in [`cmake/zydis.cmake`](cmake/zydis.cmake): a valid local
source at `thirdparty/zydis` (with its bundled `dependencies/zycore`) is
preferred; otherwise the pinned Zydis 4.1.1 and Zycore 1.5.1 upstream archives
are fetched with `FetchContent` from their immutable revisions and verified by
SHA-256. Both libraries are built as static targets and Zydis is linked PRIVATE,
so no Zydis type appears in public headers. A present but incomplete or
incompatible local source fails configure with an explicit diagnostic instead of
silently fetching another revision. `VEILHOOK_ZYDIS_SOURCE_DIR` and
`VEILHOOK_ZYCORE_SOURCE_DIR` are available as explicit local-source overrides.

## Documentation

- [`docs/PRD.md`](docs/PRD.md) — product requirements, the source of truth.
- [`docs/architecture/overview.md`](docs/architecture/overview.md) — layering and boundaries.
- [`docs/architecture/public-api.md`](docs/architecture/public-api.md) — what the public surface guarantees.
- [`docs/adr/`](docs/adr/) — decision records with explicit status (`Accepted`
  only after owner review; everything unapproved is `Proposed`).
- [`docs/implementation/roadmap.md`](docs/implementation/roadmap.md) — staged plan and acceptance criteria.
- [`docs/implementation/stage-reports/`](docs/implementation/stage-reports/) — per-stage evidence.

When this README and the PRD disagree, the PRD wins.
