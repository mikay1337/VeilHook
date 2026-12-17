<div align="center">

# VeilHook

[![Windows x64](https://github.com/mikay1337/VeilHook/actions/workflows/windows.yml/badge.svg)](https://github.com/mikay1337/VeilHook/actions/workflows/windows.yml)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit)](https://github.com/pre-commit/pre-commit)

</div>

***

Modern C++23, in-process function and execution-flow hooking library.

**Status: Stage 1 — memory primitives only.** VeilHook does not hook anything
yet, on purpose. Stage 1 adds the internal memory layer behind platform
interfaces: query, read/write validation, protection change and RAII restoration,
executable allocation, near-allocation, and instruction-cache maintenance for
Windows x64. No instruction decoding, relocation, patching or hooking code
exists. On the supported Windows x64 configuration
`VeilHook::platform::Capabilities()` advertises only the five implemented memory
capabilities; no hooking capability is advertised.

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
`clang-cl-x64-debug`, `msvc-x64-asan`, `msvc-x64-no-vcpkg`. Each must be run
from a developer environment (`vcvars64.bat`) because they use Ninja with the
MSVC toolset.

The configure presets set `CMAKE_TOOLCHAIN_FILE` from `VCPKG_ROOT` and therefore
run in vcpkg manifest mode, reading [`vcpkg.json`](vcpkg.json). The manifest
currently declares no dependencies — Stage 0 has no third-party *runtime*
dependency — so this validates the plumbing and pins the baseline that Stage 2
will resolve Zydis against. `msvc-x64-no-vcpkg` is the same build with the
toolchain left unset, for machines without vcpkg.

## Documentation

- [`docs/PRD.md`](docs/PRD.md) — product requirements, the source of truth.
- [`docs/architecture/overview.md`](docs/architecture/overview.md) — layering and boundaries.
- [`docs/architecture/public-api.md`](docs/architecture/public-api.md) — what the public surface guarantees.
- [`docs/adr/`](docs/adr/) — decision records with explicit status (`Accepted`
  only after owner review; everything unapproved is `Proposed`).
- [`docs/implementation/roadmap.md`](docs/implementation/roadmap.md) — staged plan and acceptance criteria.
- [`docs/implementation/stage-reports/`](docs/implementation/stage-reports/) — per-stage evidence.

When this README and the PRD disagree, the PRD wins.
