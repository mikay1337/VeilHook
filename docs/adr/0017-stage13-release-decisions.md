# ADR-0017 — Stage 13 release decisions (license, v1.0.0 packaging, report-only benchmarks)

- Status: **Accepted**
- Date: 2026-12-19
- Last revised: 2026-12-19
- Stage: 13 (Hardening and Windows x64 first release)
- Owner approval: approved (2026-12-19) for license, version/package, and
  benchmark CI policy. The `v1.0.0` tagging gate (§2.2) was satisfied on
  2026-12-19 when the owner reviewed and accepted the release-readiness report
  and authorized the tag at commit `207b401`
  (see [`../releases/v1.0.0-approval.md`](../releases/v1.0.0-approval.md)).

## 1. Context

PRD §12 Stage 13 and §17 require hardening, static analysis, sanitizers,
benchmarks with documented metadata, documentation and examples, an ABI/API
review, versioning, and release packaging before the Windows x64 v1.0.0 tag.
PRD §16 lists decisions that must not be silently resolved. Before Stage 13
implementation the owner made three explicit decisions needed to finish the
release work; this ADR records them without resolving the remaining §16 items.

## 2. Decisions

### 2.1 License

- **Project license: MIT.** VeilHook ships a top-level `LICENSE` (MIT) and a
  `THIRD_PARTY_NOTICES.md` covering every distributed dependency.
- **Shipped dependencies:** Zydis 4.1.1 (MIT), Zycore 1.5.1 (MIT), and AsmJit
  1.18.1 (Zlib, public because `CodeBuilder` derives from the public AsmJit
  assembler class per ADR-0015).
- **Test-only dependency:** Snitch v1.3.2 (Boost Software License 1.0) is
  fetched only for the test suite, is excluded from the install tree, and is
  listed in the notices for completeness.
- The license and notices are installed with the library, included in CPack
  archives, and referenced from the README.

### 2.2 Version and release packaging

- **Project version: `1.0.0`.** The CMake project version, generated
  `Config.hpp`, `RuntimeVersion()`, CMake package version file, and package
  names are aligned on `1.0.0`.
- **CPack ZIP packaging.** CPack produces ZIP archives of the installed
  Windows x64 install tree (library, public headers, generated `Config.hpp`,
  CMake config/version/targets, AsmJit/Zydis dependency artifacts as installed,
  docs, `LICENSE`, `THIRD_PARTY_NOTICES.md`). Package names record version,
  platform, architecture, library kind (static/shared), and build type.
- **Installed-consumer smoke test.** CI and CTest exercise an out-of-tree
  consumer project that uses `find_package(VeilHook CONFIG)`, links
  `VeilHook::VeilHook`, compiles a hook using the installed headers, and runs
  it, for both static and shared builds.
- **Tagging gate.** `v1.0.0` is tagged only after the owner reviews and accepts
  `docs/implementation/release-readiness-v1.0.md` and the Stage 13 report.

### 2.3 Benchmarks

- **Report-only bounded benchmark smoke in CI.** The Release CI leg runs the
  benchmark executable with a bounded smoke profile and uploads text and JSON
  reports. CI does not enforce performance thresholds; a benchmark failure is
  a functional failure, not a performance regression gate.
- **Metadata.** Every report records CPU model/architecture, OS/build version,
  compiler and version, build mode and optimization settings, hook
  configuration, measurement method and iteration count, baseline, and
  variance/summary statistics (PRD §13.4).
- **Local full report.** A longer local benchmark run is recorded in the
  Stage 13 report with the machine's hardware and toolchain metadata.

## 3. Consequences

- MIT applies to the project code; third-party notices retain upstream
  copyright and license text.
- Installed archives are self-contained for the supported Windows x64
  MSVC-ABI toolchains; `AsmJit` is installed as a public dependency and
  `Zydis` is installed for static consumers, matching ADR-0015 and the
  existing package config.
- The benchmark executable is a report-only tool; it does not change library
  behavior or add a performance promise to the public API.

## 4. PRD §16 items left open

This ADR does **not** resolve the other PRD §16 open decisions (thread
coordination under concurrent thread creation, hotpatch semantics, runtime
copy hook-table scope, callback exception policy, move-only callable policy,
CodeBuilder safety boundary beyond ADR-0015, register coverage beyond
ADR-0016, breakpoint handler ownership, ARM32 backend, or Stage 5 HookId edge
semantics beyond ADR-0012). Those remain documented in the PRD and stage
reports; known limitations are listed in the release-readiness report.
