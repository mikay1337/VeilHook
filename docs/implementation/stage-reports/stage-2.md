# Stage 2 - x64 instruction decoding and analysis

- Status: **complete and signed off by owner (2026-12-17)**
- Date: 2026-12-17
- Branch: `v2` (Stage 2 implementation `43de046`, dependency policy `432af84`)
- Hosted CI: not yet run (Stage 2 not pushed to `origin/v2`)
- Scope: PRD §12 Stage 2 only. No relocation, trampoline construction, code
  emission, patching or hooking work was started.

This report records what was built, the commands that were run with their real
exit statuses, and what is still unresolved. Every number below came from a run
on the machine described in §2.

---

## 1. What Stage 2 required

From PRD §12

- A Zydis-backed decoder adapter behind an architecture-independent decoder
  interface.
- Instruction length, operand metadata and branch classification.
- RIP-relative memory operand detection.
- Instruction-boundary analysis.
- Explicit unsupported-instruction classification (never silently copied).
- Pinned static Zydis 4.1.1 / Zycore 1.5.1 dependency resolution (validated
  repository-local source or SHA-256 verified FetchContent archives; no package
  manager).
- Tests: curated instruction corpus; prefix/REX/VEX/EVEX coverage as
  applicable; relative branch/call cases; RIP-relative memory operands;
  truncated/invalid byte streams; fuzz tests for decoder input handling.
- Acceptance: the decoder never reads beyond supplied buffer bounds;
  unsupported instructions are explicit, never silently copied; curated corpus
  and fuzz tests pass.

From ADR-0004 (`Accepted` 2026-12-17; contract implemented in this stage):

- `InstructionSet` identifies the ISA/execution mode; `InstructionDecoder` is
  the project-owned decoding abstraction; `DecoderBackend` a concrete
  implementation; `ZydisDecoder` the Zydis-backed x64 backend.
- Zydis is an implementation detail: upper layers never include `Zydis/Zydis.h`
  or depend on Zydis types.
- Explicit per-architecture/instruction-set selection: an architecture without
  a backend fails with `UnsupportedArchitecture` (201) / `UnsupportedCapability`
  (202), never routes to the x64 decoder.
- Decoding operates on an explicitly bounded byte range, never reads beyond the
  supplied buffer, never silently fetches process memory, and does not own
  memory-query or protection policy.
- Decode receives instruction-address context (buffer-start address) for
  relative and RIP-relative interpretation.
- Truncated input is `DecodeTruncated` (401); invalid input is `DecodeFailed`
  (400); unsupported patterns are explicit (`UnsupportedInstruction` 204 or
  `RelocationUnsupportedPattern` 404 as appropriate).
- ADR-0004 adds no public API and no new error codes.

From ADR-0011 (`Accepted`):

- Capability bits `InstructionDecoding` (8) and `InstructionRelocation` (9);
  advertise a capability only when implemented and tested. Stage 2 advertises
  `InstructionDecoding` only on the supported Windows x64 configuration;
  `InstructionRelocation` remains absent.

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
| clang-format | 22.1.3 (pinned in `.pre-commit-config.yaml` and CI) |
| clang-tidy | 22.1.3 local; CI pins 22.1.8 |
| Dependency source | post-1.0.0: installed `find_package` package preferred, else pinned FetchContent archives; ADR-0018 (Stage 2 shipped the repository-local `thirdparty/zydis` preference) |
| Zydis | 4.1.1 (`17da1d9896bd846cebd8cfa7eddbbdf8b48cb37e`; archive SHA-256 `7ed46154cb3e2d33f94424036903d6e00a9db187ec2d80b3f8f32731fdc15e50`), static target `Zydis` |
| Zycore | 1.5.1 (`53f6d2730d29b7d6399154501bc65c1c89f0b0fd`; archive SHA-256 `20037edf4beb001eb825b99e959afb1949b7a94a1648180bc2995329275496f5`), static target `Zycore` |
| Hosted CI | not yet run for Stage 2 (not pushed to `origin/v2`) |

---

## 3. Files changed

### 3.1 New files

| File | Purpose |
|---|---|
| `src/instruction/decoder/InstructionDecoder.hpp` | Internal architecture-independent decoder interface plus project-owned vocabulary: `InstructionSet`, `InstructionEncoding`, `OperandKind`, `OperandAccess`, `MemoryOperand`, `Operand`, `BranchKind`, `BranchRange`, `BranchInfo`, `UnsupportedReason`, `DecodedInstruction`, `InstructionBoundary`, `BoundaryAnalysis`, `InstructionDecoder`, `CreateInstructionDecoder`, `CreatePlatformInstructionDecoder`. No Zydis types or headers. |
| `src/instruction/decoder/UnsupportedInstructionDecoder.hpp` | Explicit fallback backend for configurations without a compiled decoder: every operation fails with `UnsupportedCapability`. |
| `src/instruction/decoder/PlatformDecoder.cpp` | Explicit per-instruction-set selection (`CreateInstructionDecoder`) and platform factory (`CreatePlatformInstructionDecoder`). Unknown/unsupported instruction sets return `UnsupportedArchitecture` (201) or `UnsupportedCapability` (202), never the x64 decoder. |
| `src/platform/windows/x64/ZydisDecoder.hpp` | Zydis-backed x64 backend declaration (no Zydis headers). |
| `src/platform/windows/x64/ZydisDecoder.cpp` | The only translation unit including Zydis headers. Bounded copy into a 15-byte local buffer, `ZydisDecoderDecodeFull` with the exact copy size, status mapping, translation to project vocabulary, branch/RIP-relative resolution, explicit unsupported classification, boundary loop. |
| `tests/test_decoder.cpp` | Curated corpus, operand metadata, prefix/REX/VEX/EVEX encodings, relative branches/calls, RIP-relative operands, truncated/invalid input, bounds behavior (10 cases, 250 assertions). |
| `tests/test_decoder_boundaries.cpp` | Instruction-boundary analysis: contiguous stream split, branch/RIP flags, trailing partial instruction, invalid interior bytes, explicit unsupported entries (5 cases, 55 assertions). |
| `tests/test_decoder_unsupported.cpp` | Explicit unsupported classification for traps, loop branches, system transfers, I/O, far transfers, privileged and transactional forms; fallback backend capability failure (3 cases, 61 assertions). |
| `tests/test_decoder_fuzz.cpp` | Deterministic seeded fuzz harness: 20,000 random bounded buffers, every truncated prefix of the curated corpus, 20,000 mutated corpus entries with guard/canary bytes, deterministic replay check; bounded iterations and replayable seed (4 cases, 471,545 assertions). |
| `cmake/zydis.cmake` | Dependency resolver: validates/chooses local Zydis source or explicit override, resolves bundled/repository-local/fetched Zycore once, forces static library options, supplies `ZYAN_ZYCORE_PATH`, checks actual target types and static-build definitions, marks third-party includes `SYSTEM`, sets up reproducible static Zycore installation. |
| `cmake/zycore-config.cmake.in`, `cmake/zycore-targets.cmake.in` | Installed Zycore package config/imported static target template so Zydis' installed config resolves Zycore from the same install prefix. |
| `docs/implementation/stage-reports/stage-2.md` | This report. |

### 3.2 Modified files

| File | Change |
|---|---|
| `vcpkg.json` | Deleted; dependency resolution no longer uses a package manifest or baseline. |
| `CMakeLists.txt` | Includes `cmake/zydis.cmake` on the supported configuration instead of `find_package(zydis)`; links `Zydis::Zydis` PRIVATE through the build interface with a link-only install-interface dependency for static builds; adds `PlatformDecoder.cpp` and conditionally `ZydisDecoder.cpp`. |
| `cmake/VeilHookConfig.cmake.in` | Static installs resolve `Zydis::Zydis` from the package prefix via `find_dependency(zydis CONFIG)`; shared installs need no dependency lookup. |
| `CMakePresets.json` | Removed the package-manager toolchain path and negative-control preset; five presets remain. |
| `.github/workflows/windows.yml` | Removed package-manager setup steps and manifest from the format file set; CI checks out without submodules so the dependency resolver exercises the pinned FetchContent path. |
| `src/platform.cpp` | Advertises `Capability::InstructionDecoding` on the supported configuration; `InstructionRelocation` remains absent. |
| `tests/test_platform.cpp` | Stage 2 capability test: six supported bits (five memory + decoding) on the supported configuration, none otherwise; relocation and hooking bits absent. |
| `tests/CMakeLists.txt` | Registers the four new decoder test executables. |
| `docs/architecture/platform-abstraction.md` | Stage 2 status, capability advertisement, decoder interface/fallback documented. |
| `docs/architecture/overview.md` | Stage 2 scope/capability status. |
| `docs/architecture/testing-strategy.md` | Preset/dependency-resolution notes and decoder test tags. |
| `README.md` | Stage 2 status line and repository-local/FetchContent dependency policy. |
| `docs/implementation/roadmap.md` | Stage 0/1/2 checkboxes and dependency policy update; evidence link. |
| `docs/PRD.md` | Dependency manager entry and Stage 0 scope updated to pinned CMake FetchContent/local sources. |
| `docs/adr/0004-decoder-and-relocator.md` | Appended "Stage 2 implementation notes"; owner approved the ADR (`Accepted`, 2026-12-17). |

---

## 4. Design decisions

1. **Interface placement.** `InstructionDecoder` and the project-owned vocabulary
   live under `src/instruction/decoder/` and are not installed; the public
   surface did not change. The Zydis backend lives under
   `src/platform/windows/x64/`, matching the PRD §10.2 layout and the Stage 1
   Win32 backend placement.
2. **Zydis isolation.** Only `ZydisDecoder.cpp` includes `<Zydis/Zydis.h>`.
   Headers carry project-owned types; register and mnemonic names are exposed as
   `std::string_view` over Zydis's static string tables, and no Zydis enum or
   struct is reachable from any header. A grep of `include/`, `src/` (headers),
   and `tests/` for `Zydis|Zycore` in non-`.cpp` files returns nothing.
3. **Bounded decoding.** The backend copies at most
   `ZYDIS_MAX_INSTRUCTION_LENGTH` (15) bytes from the caller's span into a local
   array and passes the exact copy size to `ZydisDecoderDecodeFull`. It never
   passes a padded buffer or a pointer to process memory, so Zydis cannot read
   past the supplied span. A defensive invariant rejects any reported length
   that is zero, greater than the copied size, or greater than 15, failing with
   `InternalInvariantViolated` rather than returning inconsistent metadata.
4. **Status mapping.** `ZYDIS_STATUS_NO_MORE_DATA` maps to `DecodeTruncated`
   (401); `ZYDIS_STATUS_INSTRUCTION_TOO_LONG` and every decoding error map to
   `DecodeFailed` (400). Empty input maps to `DecodeTruncated`.
5. **Instruction-set selection.** `CreateInstructionDecoder(InstructionSet)`
   returns `UnsupportedArchitecture` (201) for `Unknown` and for any instruction
   set with no backend (`X86`, `Arm64`, `Arm32`); it never falls back to the
   x64 backend. `InstructionSet` stays internal in Stage 2; ADR-0004 §G leaves
   the final set of values open. On non-Windows-x64 opt-in builds the factory
   returns `UnsupportedInstructionDecoder`, whose operations fail with
   `UnsupportedCapability` (202), and `platform::Capabilities()` advertises no
   instruction capability.
6. **Decoded metadata.** `DecodedInstruction` owns the raw bytes
   (`std::array<std::byte, 15>`), length, address, mnemonic, encoding class
   (`Legacy`/`Rex`/`Vex`/`Evex`/`Xop`/`Mvex`/`ThreeDNow`), visible operands up
   to `kMaxInstructionOperands` (5) with kind, size, access flags,
   register name, memory segment/base/index/scale/displacement, RIP-relative
   flag and resolved absolute address, immediate value/relative/signed flags,
   branch classification (kind, short/near/far range, relative, indirect,
   resolved target), and the unsupported classification.
7. **Relative and RIP-relative resolution.** The caller supplies the address of
   `bytes[0]`; the backend uses `ZydisCalcAbsoluteAddress` for relative
   immediates and RIP/EIP-relative memory operands, which wraps on the 64-bit
   address space rather than overflowing. Non-relative branches with
   register/memory operands are marked `indirect`.
8. **Unsupported classification.** Decoding still succeeds structurally for
   instructions outside the relocation-safe subset, but they carry
   `supported == false` and a specific `UnsupportedReason`: `Trap` (UD0/UD1/UD2),
   `LoopBranch` (LOOP/LOOPE/LOOPNE/JRCXZ/JECXZ/JCXZ), `Transactional`
   (XBEGIN/XEND/XABORT), `SystemTransfer` (interrupt/IRET/SYSCALL/SYSRET
   categories), `Io` (IN/OUT and string forms), `FarTransfer` (far branch range,
   far returns, pointer operands), `Privileged` (`ZYDIS_ATTRIB_IS_PRIVILEGED`),
   `UnsupportedEncoding` (3DNow!/XOP/MVEX), and `UnknownInstruction`. Stage 3
   may additionally classify relocation-specific patterns; Stage 3 owns the
   exact relocation rule set.
9. **Boundary analysis.** `AnalyzeBoundaries` repeatedly decodes at the current
   offset within the supplied span and records each boundary's address, offset,
   length, branch kind, RIP-relative flag and unsupported classification. A
   trailing partial instruction fails with `DecodeTruncated` and an invalid
   encoding with `DecodeFailed`; no boundary is invented, and unsupported
   instructions remain explicit entries rather than being omitted.
10. **Fallback and capability advertisement.** `UnsupportedInstructionDecoder`
    is the compile-time fallback for opt-in unsupported configurations, not a
    runtime placeholder. `Capability::InstructionDecoding` is advertised only
    where the Zydis backend is compiled and tested.
11. **Dependency resolution.** `cmake/zydis.cmake` resolves Zydis 4.1.1 and
    Zycore 1.5.1 without a package manager. An explicit
    `VEILHOOK_ZYDIS_SOURCE_DIR`/`VEILHOOK_ZYCORE_SOURCE_DIR` or a present
    local checkout (preferring the repository-local `thirdparty/zydis` with its
    bundled `dependencies/zycore`) is inspected before any network use. A local
    tree must have `CMakeLists.txt` whose `project()` version matches the pin;
    an incomplete or incompatible tree is a configure `FATAL_ERROR`, never a
    silent remote substitution. When no local source exists, FetchContent
    downloads immutable upstream commit archives (`17da1d9` for Zydis 4.1.1,
    `53f6d27` for Zycore 1.5.1), verifying SHA-256 before use. Zycore is added
    exactly once by Zydis through `ZYAN_ZYCORE_PATH`, with
    `ZYAN_SYSTEM_ZYCORE=OFF`; no system package or unpinned submodule fetch can
    occur. Only dependency options are forced (`ZYDIS_BUILD_SHARED_LIB=OFF`,
    `ZYCORE_BUILD_SHARED_LIB=OFF`, examples/tools/docs/tests off, decoder on);
    `BUILD_SHARED_LIBS` and the MSVC runtime stay untouched. After
    `add_subdirectory`, the resolver checks that actual targets `Zycore` and
    `Zydis` exist, have type `STATIC_LIBRARY`, and carry the upstream
    `ZYCORE_STATIC_BUILD` / `ZYDIS_STATIC_BUILD` definitions, failing with a
    diagnostic otherwise. Third-party include directories are marked `SYSTEM`
    so warning and clang-tidy policies remain scoped to project code. Zydis is
    linked PRIVATE; static installed consumers resolve `Zydis::Zydis` from the
    same prefix, where Zycore's static archive/config and headers are also
    installed because Zydis' `EXCLUDE_FROM_ALL` subdirectory suppresses
    Zycore's own install rules.

---

## 5. Verification matrix

### 5.1 Build and test presets

For each preset: `cmake --preset <p>`, `cmake --build --preset <p>`,
`ctest --preset <p>`.

| Preset | Configure | Build | Test | Result |
|---|---|---|---|---|
| `msvc-x64-debug` | 0 | 0 | 0 | 100% tests passed, 0 failed of 10 |
| `msvc-x64-release` | 0 | 0 | 0 | 100% tests passed, 0 failed of 10 |
| `msvc-x64-shared` | 0 | 0 | 0 | 100% tests passed, 0 failed of 11 |
| `clang-cl-x64-debug` | 0 | 0 | 0 | 100% tests passed, 0 failed of 10 |
| `msvc-x64-asan` | 0 | 0 | 0 | 100% tests passed, 0 failed of 10 |

Each preset run configured from a fresh cache (`--fresh`), so no previous
package-manager cache was reused. Every configure reported `zydis 4.1.1.0` and
`zycore 1.5.1.0` and passed the static target/definition assertions.

`msvc-x64-shared` runs an eleventh executable because `test_export` is built
only there. The shared build also verified that
`CreateInstructionDecoder`/`CreatePlatformInstructionDecoder` are exported
(`VEILHOOK_API`), which the static build alone would not catch.

### 5.2 Decoder test details (debug preset)

| Executable | Cases | Assertions | Result |
|---|---|---|---|
| `veilhook_test_decoder` | 10 | 250 | pass |
| `veilhook_test_decoder_boundaries` | 5 | 55 | pass |
| `veilhook_test_decoder_unsupported` | 3 | 61 | pass |
| `veilhook_test_decoder_fuzz` | 4 | 471,545 | pass |
| `veilhook_test_platform` | 8 | 52 | pass |

Corpus coverage: plain ALU/stack/NOP/`endbr64`/`imul`/SIB addressing; legacy
prefixes (`66`/`67`/segment/`F2`/`F3`); REX.W/R/X/B; VEX (`vaddps`, `vzeroupper`);
EVEX (`vaddps zmm0, zmm1, zmm2` with mask register operand); relative short and
near jumps, conditional jumps and calls (positive and negative displacements,
resolved targets); indirect calls; RIP-relative loads and stores with positive
and negative displacements and resolved absolute addresses; truncated empty,
prefix-only, partial displacement, partial immediate, partial VEX and partial
EVEX; invalid 3DNow!/VEX/EVEX sequences and >15-byte prefix runs; bounds test
showing a complete trailing byte is not used when only a truncated span is
supplied.

### 5.3 Fuzz harness

The fuzz harness is deterministic, bounded and replayable (PRD §13.3): fixed
seeds (`0x9E3779B97F4A7C15` and derived), 20,000 random buffers of length 0–32,
20,000 mutated corpus buffers with 0–2 byte mutations, every truncated prefix
of 22 curated encodings, and a 2,000-iteration replay-determinism check. Every
buffer is placed between 8-byte canary regions (`0xA5`) that are checked after
each decode; each successful decode is checked for length within the span and
the 15-byte maximum, matching raw bytes, and bounded operand count; each
failure must be `DecodeFailed` or `DecodeTruncated`; boundary analysis must
either cover the exact span or fail with a decode error. The harness also ran
under the ASan preset with no sanitizer findings.

### 5.4 Dependency policy, negative controls and install

- **Repository-local path:** a default configure reports
  `zydis : 4.1.1.0 (repository-local: .../thirdparty/zydis)` and
  `zycore : 1.5.1.0 (bundled with local Zydis: .../dependencies/zycore)`.
  The observed submodule revisions are Zydis `17da1d9` and bundled Zycore
  `53f6d27`.
- **FetchContent fallback:** with `thirdparty/zydis` temporarily absent, a
  fresh configure fetched both pinned archives with SHA-256 verification,
  configured and built all targets, passed the static target/definition checks,
  and `ctest` passed 10/10. The submodule directory was restored immediately
  afterward.
- **Invalid local source (explicit override):** pointing
  `VEILHOOK_ZYDIS_SOURCE_DIR` at a `CMakeLists.txt` without a `project()`
  version failed configure with exit 1 and the diagnostic
  `VeilHook dependency Zydis: cannot read the project version...`; a tree
  declaring `project(Zydis VERSION 5.0.0)` failed with `local source ... is
  version 5.0.0, but VeilHook pins version 4.1.1` and refused substitution.
- **Invalid local source (default path):** temporarily removing
  `thirdparty/zydis/CMakeLists.txt` failed configure with exit 1 and
  `local dependency '.../thirdparty/zydis' exists but has no CMakeLists.txt;
  it is an incomplete checkout`; no remote tree was substituted. The file was
  restored immediately afterward.
- **Installed static package:** `cmake --install out/build/msvc-x64-debug
  --prefix out/install/msvc-x64-debug` exited 0 and installed `VeilHook.lib`
  plus `Zydis.lib`, `Zycore.lib`, headers, and `VeilHook`, `zydis`, `zycore`
  CMake configs into the same prefix. An external consumer project (outside the
  repository) using `find_package(VeilHook CONFIG REQUIRED)` and
  `/WHOLEARCHIVE:VeilHook.lib` configured, built and ran both with
  `-DCMAKE_PREFIX_PATH=<prefix>` and with only
  `-DVeilHook_DIR=<prefix>/lib/cmake/VeilHook`; output was
  `VeilHook consumer: version=0.1.0 code=DecodeFailed supported=1`. Forcing the
  whole archive pulled the private Zydis backend object into the link and
  proved the installed transitive `Zydis::Zydis`/`Zycore::Zycore` archives
  resolved from the install prefix, not the source/build tree.
- **Installed shared package:** the shared preset was installed to a separate
  prefix and an external consumer using `find_package(VeilHook CONFIG REQUIRED)`
  configured, linked and ran, with Zydis statically embedded in
  `VeilHook.dll`.

### 5.5 Format and static analysis

- `clang-format 22.1.3 --style=file --dry-run --Werror` over the repository
  format set (`*.cpp`, `*.hpp`, `*.json` under `include`, `src`, `tests`,
  `cmake`, plus `CMakePresets.json`): exit 0.
- `clang-tidy 22.1.3 -p out/build/msvc-x64-debug` over all `src`/`tests` `.cpp`
  files except `test_export.cpp`, with the CI
  `-header-filter=.*[\\/](include|src|tests)[\\/].*`: exit 0; shared database
  for `test_export.cpp`: exit 0. Third-party target include directories are
  `SYSTEM` so the filter reports only project code. Issues previously found and
  fixed during Stage 2: `modernize-use-nodiscard` on `Mode()` overrides and
  `modernize-use-designated-initializers` on the test case tables.
- Not run in the Stage 2 local verification: clang-tidy 22.1.8 (CI pin),
  toolset 14.44 validation, and hosted CI. Hosted CI remains pending push;
  the owner signed off on the local evidence (§9).

---

## 6. Risks and open items

| Id | Item | Status | Impact | Mitigation / next step |
|---|---|---|---|---|
| S1 | ADR-0004 was `Proposed` / owner approval pending. | **Resolved** (2026-12-17) | Stage 2 implementation predated formal ADR acceptance. | Owner approved ADR-0004 (`Accepted`, owner approval 2026-12-17); see §9. |
| S2 | Hosted CI has not run for Stage 2. | Open (post-sign-off) | Hosted `windows-2022` has not yet exercised the pinned SHA-256 FetchContent path. | Push Stage 2 and run the workflow; local checks cover presets, fallback fetch and install/consumer paths. |
| S3 | Installed static package distribution surface. | Resolved locally (CI pending) | Zydis and Zycore are static targets; the installed package includes their archives/configs in the same prefix, so no runtime DLL is needed. | External static and shared consumers build and run from the install prefix; hosted CI still to confirm. |
| S4 | Unsupported-instruction subset is a Stage 2 baseline, not the final relocation rule set. | Open (Stage 3) | Stage 3 may reclassify some forms as relocatable or reject additional patterns. | Stage 3 owns the exact relocation rule set (ADR-0004 §G). |
| S5 | `InstructionSet` values are internal and not yet allocated publicly (ADR-0004 §G, ADR-0011 §1). | Open | Public enumeration may change when a second backend appears. | Keep internal until another instruction set or public API requires it. |
| S6 | `UnsupportedInstructionDecoder` is not exercised by the normal Windows x64 builds (both factories construct the Zydis backend). | Open (coverage) | The fallback path is compiled and unit-tested directly in `test_decoder_unsupported.cpp` but is not the platform factory result on the supported configuration. | The unit test instantiates it directly and checks both operations fail with `UnsupportedCapability`; gate jobs exercise opt-in configure paths. |
| S7 | Fuzz harness is in-repo seeded PRNG, not libFuzzer. | Accepted (owner decision) | Coverage is deterministic and bounded rather than coverage-guided. | Runs in CTest on MSVC, clang-cl and ASan; a libFuzzer target can be added later without changing the decoder contract. |

---

## 7. Explicitly not done

- No relocation, trampoline construction, branch rewriting, code emission,
  validation-before-publication, allocation of trampolines, patching, thread
  coordination, registry, callback, breakpoint, foreign adapter or hook API.
- `Capability::InstructionRelocation` (bit 9) is not advertised.
- No public header changes and no installed decoder header; all decoder types
  remain internal under `src/`.
- No `Zydis/Zydis.h` include outside `src/platform/windows/x64/ZydisDecoder.cpp`.
- No ARM64/x86/ARM32 decoder is claimed; requesting those instruction sets fails
  explicitly.
- Stage 2 has not been pushed to `origin/v2`; hosted CI has not run.

---

## 8. Recommendation

Stage 2 satisfies the PRD section 12 checklist and acceptance criteria locally
across all five presets (debug, release, shared, clang-cl, ASan) with format
and tidy clean, dependency policy checks passing (local source, FetchContent
fallback, invalid-source diagnostics), static and shared install plus external
consumers green, and the fuzz harness passing under ASan. ADR-0004 is approved
and the stage is signed off (§9); Stage 3 may begin. Toolset-14.44 validation,
clang-tidy 22.1.8 and hosted CI remain to be run (hosted CI requires pushing
Stage 2).

---

## 9. Owner review and Stage 2 sign-off (2026-12-17)

Owner review completed on 2026-12-17:

1. **ADR approval:** `docs/adr/0004-decoder-and-relocator.md` is **`Accepted`**
   with `Owner approval: approved (2026-12-17)`. The "Stage 2 implementation
   notes" section records how the decoder contract was implemented in code and
   tests.
2. **Local verification:** the owner reviewed the Stage 2 report and accepted
   the local evidence: all five presets configure/build/test green, format and
   clang-tidy clean, dependency resolution checks (local source, FetchContent
   fallback, invalid local source diagnostics), and static and shared install
   plus external consumer runs.
3. **Hosted CI:** not yet run for Stage 2; the Stage 2 commits have not been
   pushed to `origin/v2`. Hosted CI remains a post-sign-off verification item
   (§6 S2).
4. **Branch state:** local `v2` contains the Stage 2 implementation
   (`43de046`), dependency policy (`432af84`), and this owner sign-off
   documentation commit; local and remote differ until pushed.
5. **Stage 2 signed off:** the owner signed off Stage 2 on 2026-12-17. Stage 3
   (x64 relocation and trampoline construction) is cleared to begin; it has not
   been started.
