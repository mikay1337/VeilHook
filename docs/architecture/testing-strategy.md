# VeilHook — Testing Strategy

Status: **Current for v1.0.0 release readiness** (Stages 0–13 implemented;
Stage 13 release-readiness review pending)
Owner approval of this revision: pending with the Stage 13 release review

What is tested, at which layer, and what counts as evidence. PRD §13 is the
source; this document records how it is applied in this repository.

## 1. Test layers

| Layer | Purpose | Where | Stage introduced |
|---|---|---|---|
| Compile-time | Types, signatures, constness, builder constraints, target detection | `static_assert` in `tests/test_compile_time.cpp` and builder headers | 0, extended per stage |
| Header self-containment | Each public header compiles as the first include | `cmake/header-checks.cmake` | 0 |
| Export/import | Shared build exposes every public symbol | `tests/test_export.cpp` | 0 |
| Unit | Errors, platform model, memory math, decoder, relocation | one executable per file | 0, extended per stage |
| Integration | Real functions, trampolines, activation, original calls, code/register hooks, breakpoints | per-stage `test_*.cpp` | 5+ |
| Stress | Multithreaded dispatch, concurrent lifecycle, install/remove loops, exhaustion, rollback injection | `tests/test_stage13_stress.cpp` and per-stage stress cases | 4+ |
| Fuzz | Decoder input, relocation planning, generated-code validation | `tests/test_decoder_fuzz.cpp`, `test_relocation_fuzz.cpp`, `test_codebuilder_fuzz.cpp` | 2+ |
| Failure injection | Allocator/protection/coordination failures, rollback | `tests/test_patch_transaction.cpp`, `test_memory_fake.cpp`, Stage 13 stress | 1+ |
| Installed consumer | Out-of-tree `find_package(VeilHook CONFIG)`, compile, link, run | `tests/consumer/` via CTest `installed_consumer` | 13 |
| Examples | Documentation examples compile and run | `examples/*.cpp` registered as CTest `example_*` | 13 |
| Benchmarks | Report-only baseline vs hook modes with metadata | `benchmarks/benchmark_main.cpp` | 13 |
| Static analysis / sanitizer | Formatting, clang-tidy, AddressSanitizer | CI jobs + `msvc-x64-asan` preset | 0+, expanded 13 |

At Stage 13, the CTest inventory is 33 entries on static/non-shared presets and
34 on `msvc-x64-shared` (24 test translation units + optional `test_export` +
8 examples + `installed_consumer`). Prior-stage test suites remain in place and
are not weakened by Stage 13.

## 2. One executable per translation unit

Each test file builds its own executable:

```
tests/test_error.cpp  ->  bin/veilhook_test_error.exe
```

Reasons:

- A crash or hang in one file cannot take down the rest of the suite.
- Stress tests get their own process and timeout.
- `ctest` reports per-file results, so a regression names its file immediately.

Snitch supplies `main()` through its own static library, so there is exactly one
implementation in the build and tests never define `SNITCH_IMPLEMENTATION`
themselves. Test targets have a CTest timeout of 300 seconds (examples 120s).

## 3. Determinism and failure hygiene

Stage 13 stress and fuzz tests follow PRD §13.3:

- **Bounded workloads and waits.** Stress loops use fixed iteration counts and
  bounded synchronization waits (10-second wait deadline with 1 ms slices);
  there is no unbounded spin or timeout loop.
- **Reproducible seeds.** Stress cases use SplitMix64 with default seed
  `0x5665696C486F6F6B` ("VeilHook"); set `VEILHOOK_STRESS_SEED` to a decimal or
  `0x`-prefixed value to replay. The Stage 13 codebuilder fuzz case defaults to
  `0x13C0DEB0F1E5` and honors `VEILHOOK_FUZZ_SEED`. Effective seeds are
  captured in failure diagnostics.
- **No flaky-pass retries.** A refused coordination attempt is a documented
  legal outcome and is asserted/handled as such; failures are never converted
  to passes by retrying until success. Scenario 9 records the observed
  coordination outcomes and then performs a deterministic post-churn
  build/enable/remove/restore check in addition to cleanup.
- **Cleanup on failure.** Test fixtures remove hooks/breakpoints and release
  executable pages before assertions can leave state behind. Assertion failure
  still runs destructors/cleanup helpers.
- **Diagnostics.** Failures capture seeds, counts, and structured error codes.

## 4. Stage 13 stress, fuzz, and failure-injection coverage

`tests/test_stage13_stress.cpp` (11 cases / 740 assertions on the default seed)
maps to PRD §13.2 scenarios: concurrent callers during enable/disable (1),
concurrent callers while hooks are added/removed (2), active callback with
deferred removal (3), recursion through the hook (4), repeated
build/enable/disable/remove cycles (6), trampoline near-allocation exhaustion
(7), external target-byte change between build/enable (8), thread exit during
coordination (9), closure lifetime while calls drain (10), pre-existing
unexpected target `0xCC` rejection at build (11), and rollback failure
injection/quarantine (12). (The PRD numbering has no scenario 5.)

`tests/test_codebuilder_fuzz.cpp` (1 case / 46,166 assertions on the default
seed) drives bounded pseudo-random byte streams and mutated valid/almost-valid
corpora through generated-code validation in Safe and Unsafe modes, asserting
no crash/hang and a structured result for each iteration.

## 5. Tests must be able to fail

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

Later stages add negative controls for invalid builder states, unsupported
instruction patterns, failure injection at transaction phases, unsafe-mode
rejections, hardware scope rejections, and deferred-removal retries; those are
listed in their stage reports.

## 6. Naming and tagging

- File: `test_<area>.cpp`.
- Snitch test case tags match the area: `[error]`, `[platform]`, `[version]`,
  `[export]`, `[compile-time]`, `[decoder]` (with `[corpus]`, `[encoding]`,
  `[branch]`, `[rip-relative]`, `[boundaries]`, `[unsupported]`, `[fuzz]`,
  `[truncated]`, `[invalid]` sub-tags), `[stress]`, `[stage13]`, `[failure]`,
  and feature tags for hooks/codegen/register/breakpoints.
- Tags allow focused runs: `veilhook_test_error.exe "[platform]"`.

## 7. CI as evidence

CI runs the same CMake presets as a developer, so a green pipeline is a statement
about the documented build rather than about a separate YAML build. The preset
set is:

- `msvc-x64-debug`, `msvc-x64-release` — the default toolchain.
- `msvc-x64-shared` — exercises the export/import path and shared packaging.
- `clang-cl-x64-debug` — MSVC ABI, LLVM frontend.
- `msvc-x64-asan` — AddressSanitizer for MSVC/clang-cl toolchains.

The presets build every dependency from source: Zydis 5.0.0 and Zycore 1.5.2
from pinned, SHA-256 verified FetchContent archives, and AsmJit 1.25.0 likewise
(ADR-0018), with a repository-owned patch that keeps `x86::Assembler`
inheritable. There is no `find_package` step, so the linked version cannot be
replaced by an installed copy. Hosted CI has no preinstalled packages and
checks out without submodules, so it exercises the same FetchContent path.

Every build leg runs CTest with `--output-junit`, then uploads:

- `ci-evidence-<preset>`: JUnit XML plus `out/metadata/ci-<preset>.json`
  (`schema: veilhook-ci-v1`) identifying workflow/run/commit, OS product/build/
  architecture, compiler path/version/banner, preset, build type/generator/
  library kind/ASan, and total/failure/error/skipped test counts.
- On `msvc-x64-release`: benchmark text/JSON artifacts from the bounded smoke
  profile (`--iterations 50000 --warmup 5000 --samples 5`) and the static ZIP.
- On `msvc-x64-shared`: the shared ZIP.

CPack ZIPs are renamed by version/platform/architecture/library-kind/build-type
and include docs, `LICENSE`, and `THIRD_PARTY_NOTICES.md`. The `installed_consumer`
CTest also verifies install + `find_package` + link + run on every preset.

Plus non-build jobs: `clang-format` (including `examples` and `benchmarks`),
`clang-tidy` (library, tests, examples, benchmarks using debug/shared compile
databases), and two gate jobs (`gate`, `gate-x86`) that assert unsupported
configurations are rejected and that the opt-in escape hatch does not claim
support. Hosted CI runs on `windows-2022`.

## 8. What is not covered

- Other platforms/architectures/non-MSVC ABIs (future port stages).
- Sanitizer coverage beyond MSVC/clang-cl AddressSanitizer: no ThreadSanitizer,
  MemorySanitizer, or UBSan run is claimed on this Windows toolchain; race and
  lifetime behavior is covered by stress/failure-injection tests and static
  analysis as documented in the Stage 13 report.
- Exhaustive instruction-set relocation coverage; unsupported patterns are
  rejected and listed by error code, not claimed supported.
- The PRD §16 open decisions listed in the release-readiness report; absence of
  a test for an open policy is not evidence that the policy is resolved.
