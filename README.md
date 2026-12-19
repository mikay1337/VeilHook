<div align="center">

# VeilHook

[![Windows x64](https://github.com/mikay1337/VeilHook/actions/workflows/windows.yml/badge.svg)](https://github.com/mikay1337/VeilHook/actions/workflows/windows.yml)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit)](https://github.com/pre-commit/pre-commit)

</div>

***

Modern C++23, in-process function and execution-flow hooking library.

**Status: v1.0.0 released (2026-12-19).** Windows x64, MSVC ABI, C++23,
static and shared. Stages 0–11 are implemented and tested; all are signed off
except Stage 3, whose implementation and criteria are green but whose roadmap
owner sign-off remains pending. Stage 12 (foreign-hook interoperability) was
withdrawn by owner decision and is not part of the library. Stage 13 added
stress/fuzz hardening, static analysis and ASan coverage, reproducible local
benchmarks, runnable examples, installed-consumer smoke tests, license
notices, and CPack packages. The owner approved the release on 2026-12-19; the
annotated tag `v1.0.0` points at the reviewed commit `207b401` and the GitHub
Release is published with the static/shared ZIPs and checksums. See the
[release notes](docs/releases/v1.0.0.md), the
[release-readiness report](docs/implementation/release-readiness-v1.0.md), and
the [approval record](docs/releases/v1.0.0-approval.md).

Implemented on Windows x64:

- Memory query/protection/executable allocation, Zydis x64 instruction decoding,
  x64 relocation and trampoline construction, patch transactions and thread
  coordination.
- Safe coldpatch inline function hooks with `HookBuilder`, `HookId` lifecycle,
  deterministic batch enable/disable, direct/capturing/`HookContext` callbacks,
  and `GetOriginal<Fn>` trampolines.
- AsmJit-backed `CodeBuilder` generated-code hooks (Safe by default; explicit
  `.unsafe()` opt-in with structural validation still enforced).
- Entry-boundary register-context hooks (`CreateRegisterHook`) over the saved
  x64 GPR, flags, and xmm0–xmm5 context.
- Software breakpoints (`0xCC` + process VEH) and per-thread hardware
  breakpoints (`CurrentThread` only, x64 debug registers).

`platform::Capabilities()` advertises the implemented backend: memory,
decoding, relocation, coldpatch, thread coordination, function hooks,
generated code, register context, software breakpoints, and hardware
breakpoints. `Capability::MidHook`, `Capability::PageTrapPatching`, and
`Capability::InlineHotPatch` are **not** advertised. See
[`docs/architecture/public-api.md`](docs/architecture/public-api.md) and the
[release-readiness report](docs/implementation/release-readiness-v1.0.md) for
the full capability matrix, unsupported cases, and known limitations.

## Supported configuration

| | |
|---|---|
| OS | Windows x64 user-mode, in-process |
| Language | C++23 |
| Toolchains | MSVC and clang-cl (both verified locally and in hosted Windows x64 CI) |
| Shared / static | Both; the shared build adds the export/import test |
| Sanitizer | MSVC/clang-cl AddressSanitizer (`msvc-x64-asan`) |

Any other platform, architecture or compiler is a **hard configure error**, not
a build that quietly produces a library nobody tested. See
[`docs/architecture/overview.md`](docs/architecture/overview.md).

## Building and testing

Run from a developer environment (`vcvars64.bat`), because the presets use
Ninja with the MSVC toolset:

```powershell
cmake --preset msvc-x64-debug
cmake --build --preset msvc-x64-debug
ctest --preset msvc-x64-debug
```

Presets: `msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`,
`clang-cl-x64-debug`, `msvc-x64-asan`. The top-level build also compiles and
runs the examples and benchmark tool by default; disable them with
`-DVEILHOOK_BUILD_EXAMPLES=OFF` / `-DVEILHOOK_BUILD_BENCHMARKS=OFF`.

No dependency manager or toolchain file is required. CMake resolves the
dependencies itself: a valid local source at `thirdparty/zydis` (with its
bundled `dependencies/zycore`) is preferred, otherwise pinned Zydis 4.1.1 and
Zycore 1.5.1 upstream archives are fetched with `FetchContent` and verified by
SHA-256; AsmJit 1.18.1 is resolved the same way. Zydis is linked PRIVATE;
AsmJit is a PUBLIC installed dependency because the public `CodeBuilder`
derives from `asmjit::x86::Assembler`. Test-only Snitch v1.3.2 is fetched only
for the test suite and is not installed. See
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Installing and packaging

```powershell
cmake --install out/build/msvc-x64-release --prefix out/install/msvc-x64-release
cpack --config out/build/msvc-x64-release/CPackConfig.cmake
```

CPack produces `VeilHook-1.0.0-windows-x64-<static|shared>-<buildtype>.zip`
containing the library, public headers (including generated `Config.hpp`),
CMake package files, installed dependency artifacts, Markdown documentation,
`LICENSE`, and `THIRD_PARTY_NOTICES.md`. An out-of-tree consumer can use
`find_package(VeilHook CONFIG REQUIRED)` and link `VeilHook::VeilHook`; CTest's
`installed_consumer` covers both static and shared installs.

## Examples and benchmarks

The eight examples under [`examples/`](examples/) are built and run by CTest in
CI: basic replacement, capturing lambda, `HookContext` with `call_original()`,
`GetOriginal` bypass, safe failure handling, explicit Unsafe generated code,
register-context inspection/modification, and lifecycle/batch operations.

```powershell
out/build/msvc-x64-release/bin/veilhook_benchmarks.exe --json out/benchmark.json --text out/benchmark.txt
```

The benchmark is report-only. Every report records CPU, OS/build, compiler,
build settings, hook configuration, measurement method, iterations, baseline
and summary statistics. See the [Stage 13 report](docs/implementation/stage-reports/stage-13.md)
for the recorded local Release run.

## Documentation

- [`docs/PRD.md`](docs/PRD.md) — product requirements, the source of truth.
- [`docs/architecture/overview.md`](docs/architecture/overview.md) — layering and boundaries.
- [`docs/architecture/public-api.md`](docs/architecture/public-api.md) — public surface, capability matrix, and API/ABI notes.
- [`docs/architecture/safety-model.md`](docs/architecture/safety-model.md) — Safe/Unsafe boundaries and concurrency rules.
- [`docs/architecture/testing-strategy.md`](docs/architecture/testing-strategy.md) — test layers, stress/fuzz determinism, and CI evidence.
- [`docs/adr/`](docs/adr/) — decision records with explicit status (`Accepted`
  only after owner review; everything unapproved is `Proposed`).
- [`docs/implementation/roadmap.md`](docs/implementation/roadmap.md) — staged plan and acceptance criteria.
- [`docs/implementation/stage-reports/`](docs/implementation/stage-reports/) — per-stage evidence.
- [`docs/implementation/release-readiness-v1.0.md`](docs/implementation/release-readiness-v1.0.md) — release gate, limitations, and owner review.
- [`docs/implementation/v1.0-api-abi-review.md`](docs/implementation/v1.0-api-abi-review.md) — v1.0 API/ABI review.
- [`docs/releases/v1.0.0.md`](docs/releases/v1.0.0.md) — v1.0.0 release notes, publication status, and artifacts.
- [`docs/releases/v1.0.0-approval.md`](docs/releases/v1.0.0-approval.md) — owner approval and release authorization record.

## License

VeilHook is distributed under the MIT License; see [`LICENSE`](LICENSE) and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

When this README and the PRD disagree, the PRD wins.
