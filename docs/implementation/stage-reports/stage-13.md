# Stage 13 — Hardening and Windows x64 first release

- Status: **complete — accepted by the Project Owner on 2026-12-19; release
  `v1.0.0` authorized** (ADR-0017).
- Date: 2026-12-19
- Branch/commit: `v2` @ `207b401` (Stage 13; based on the Stage 11 baseline
  `e106d73`). Hosted CI run `50420267532` is green — see §8.
- Scope: PRD §12 Stage 13, §13 (testing, determinism, benchmarks), §14
  (examples), §15/§17 (release), and ADR-0017 (owner-approved license,
  version/packaging, and benchmark CI policy). No new backend capability was
  added. Stage 12 stays withdrawn / ADR-0009 rejected. `Capability::MidHook`,
  `Capability::PageTrapPatching`, and `Capability::InlineHotPatch` remain
  absent. Remaining PRD §16 decisions stay open as listed in §7 and in
  [`../release-readiness-v1.0.md`](../release-readiness-v1.0.md).

---

## 1. What Stage 13 required

PRD §12 Stage 13 / §13 / §14 / §17:

- Full test-suite stabilization, stress/fuzz coverage for the §13.2 scenarios
  with invalid/random decoder, relocation, and generated-code inputs, and
  deterministic bounded execution with reproducible seeds (§13.3).
- Static analysis (`clang-format`, `clang-tidy`) and the supported sanitizer
  (MSVC/clang-cl AddressSanitizer).
- Benchmarks with CPU/OS/compiler/build/hook-config/method/iteration/baseline/
  variance metadata and summary statistics (§13.4), report-only in CI.
- Eight runnable examples covering PRD §14 items 1–8, compiled and run in CI.
- API/ABI review, versioning `1.0.0`, license/third-party notices, install and
  package artifacts including docs/license/notices, and an installed-consumer
  smoke test.
- Documentation refresh and a release-readiness report reviewed by the owner
  before tagging `v1.0.0`.

## 2. Decisions applied (ADR-0017, Accepted 2026-12-19)

- **License:** MIT (`LICENSE`) with `THIRD_PARTY_NOTICES.md` covering shipped
  Zydis 4.1.1 (MIT), Zycore 1.5.1 (MIT), AsmJit 1.18.1 (Zlib, public ABI
  dependency because `CodeBuilder` derives from `asmjit::x86::Assembler`), and
  test-only Snitch v1.3.2 (BSL 1.0, not installed).
- **Version and packaging:** project/package version `1.0.0`; CPack ZIP of the
  install tree named
  `VeilHook-1.0.0-windows-x64-<static|shared>-<buildtype>.zip`; docs, README,
  `LICENSE`, `THIRD_PARTY_NOTICES.md` installed into `share/doc/VeilHook`;
  installed-consumer test on every preset; tag only after owner review.
- **Benchmarks:** report-only bounded smoke on the `msvc-x64-release` CI leg
  (`--iterations 50000 --warmup 5000 --samples 5`) with text/JSON artifacts and
  no performance threshold; full local run recorded below.

## 3. What was added

| Area | Files / change |
|---|---|
| License | `LICENSE` (MIT), `THIRD_PARTY_NOTICES.md`, install/CPack wiring, README license section |
| Stress | `tests/test_stage13_stress.cpp` — 11 cases / 740 assertions covering PRD §13.2 scenarios 1–4 and 6–12 (the PRD numbering has no scenario 5); SplitMix64 default seed `0x5665696C486F6F6B`, override `VEILHOOK_STRESS_SEED`; bounded waits/synchronization and deterministic cleanup on failure; optional platform memory failure injection for near-allocation exhaustion and rollback failure |
| Fuzz | `tests/test_codebuilder_fuzz.cpp` — 1 case / 46,166 assertions (default seed `0x13C0DEB0F1E5`, override `VEILHOOK_FUZZ_SEED`); 6,000 bounded pseudo-random/mutated corpora (length 0–32) through Safe and Unsafe generated-code validation; every iteration must complete with a structured result and no crash/hang |
| Examples | Eight examples in `examples/` built with `VEILHOOK_BUILD_EXAMPLES` (default ON) and registered as CTest `example_*`: `function_replacement` (item 1 basic replacement), basic capturing lambda / `HookContext` cases in `basic_hook` and `hook_context` (items 2–3), `call_original_bypass` (item 4), `safe_failure_handling` (item 5), `unsafe_code_hook` (item 6 explicit Unsafe generated code), `register_context` (item 7), `lifecycle_batch` (item 8). `example_support.hpp` sets up a self-contained executable target page. Existing `basic_hook.cpp`/`hook_context.cpp` were refreshed to the current public API |
| Benchmarks | `benchmarks/CMakeLists.txt`, `benchmarks/BenchmarkBuildConfig.hpp.in`, `benchmarks/benchmark_main.cpp` — report-only target vs baseline over seven measurements; schema `veilhook-benchmark-v1` JSON + text report; metadata includes CPU model/architecture/logical processors, OS name/version/build, compiler name/version/banner, build mode/config C++ flags, library kind, generator, ASan flag, hook configuration, target description, measurement method, warmup/iterations/samples, per-sample and summary statistics |
| Installed consumer | `tests/consumer/` project and `run_consumer_test.cmake`; CTest `installed_consumer` installs the current build into `consumer-prefix`, configures with `find_package(VeilHook CONFIG REQUIRED)`, builds, links `VeilHook::VeilHook`, and runs the executable; passes for static and shared presets including ASan (runtime DLL added to PATH only for the run) |
| Build/package | `CMakeLists.txt` version `1.0.0`, options `VEILHOOK_BUILD_EXAMPLES`/`VEILHOOK_BUILD_BENCHMARKS`, generated `Config.hpp` version alignment, install rules and CPack ZIP settings |
| CI | `.github/workflows/windows.yml` — JUnit per preset, `veilhook-ci-v1` metadata JSON per leg, benchmark smoke upload on Release, CPack ZIP upload on Release/shared, format/tidy paths extended to `examples` and `benchmarks` |
| Docs | Refreshed `README.md`, `docs/architecture/overview.md`, `public-api.md`, `safety-model.md`, `testing-strategy.md`, `platform-abstraction.md`, `patch-transaction.md`, `instruction-relocation.md`; new `docs/implementation/v1.0-api-abi-review.md`, this report, and `docs/implementation/release-readiness-v1.0.md`; roadmap Stage 13 updated |

### Stress scenario map

| PRD §13.2 scenario | Test case in `test_stage13_stress.cpp` |
|---|---|
| 1 many threads call while enable/disable | `Stage 13 stress: callers race enable/disable of one hook` |
| 2 many threads call while hooks added/removed on other threads | `Stage 13 stress: callers race add/remove of hooks` |
| 3 callback active while another thread disables/removes (deferred removal) | `Stage 13 stress: active callback defers removal after disable` |
| 4 recursive calls through hook | `Stage 13 stress: recursive calls through the hook` |
| 6 repeated build/enable/disable/remove cycles | `Stage 13 stress: repeated build/enable/disable/remove cycles` |
| 7 trampoline allocation exhaustion | `Stage 13 stress: trampoline near-allocation exhaustion fails safe` |
| 8 target bytes externally changed between build/enable | `Stage 13 stress: external target change between build and enable` |
| 9 thread exit during coordination | `Stage 13 stress: thread exits during coordination` |
| 10 closure destruction while calls in flight | `Stage 13 stress: closure lives until in-flight calls drain` |
| 11 pre-existing unexpected target patch rejected during build | `Stage 13 stress: pre-existing target patch rejected at build` |
| 12 rollback failure injection | `Stage 13 stress: failed rollback quarantines an owned hook` |

## 4. Defects found and fixed during Stage 13 bring-up

1. **Release-only example crash (`unsafe_code_hook.cpp`).** The generated
   Unsafe example body used `rbx` without preserving it, which only surfaced
   under the optimised Release build's register allocation. Fixed by spilling
   `rbx` in the example body; the example remains an explicit Unsafe opt-in
   demonstration while being ABI-correct.
2. **ASan stress scenario 9 churn refusal.** Under ASan timing, the thread
   churn/coordination loop could observe the documented coordination refusal
   and fail instead of handling it as a legal outcome. Fixed by explicitly
   recording/handling documented refusals and adding a deterministic
   post-churn build/enable/remove/restore check.
3. **ASan installed-consumer build path.** The nested consumer configure could
   not find the make program and saw the ASan runtime directory on PATH too
   early. Fixed by forwarding `CMAKE_MAKE_PROGRAM` to the driver and prepending
   the ASan runtime directory only when running the consumer executable.
4. **CI JUnit path resolution.** CTest resolves `--output-junit` relative to
   the preset binary directory, so the original workflow path would have
   produced nested `out/build/<preset>/out/build/<preset>/Testing/...` and the
   metadata step/upload would have missed it. Fixed to
   `--output-junit Testing/junit-<name>.xml`, which lands at
   `out/build/<preset>/Testing/junit-<name>.xml`.
5. **Hosted clang-cl `-Wcast-function-type-mismatch`.** The benchmark read
   `RtlGetVersion` through `GetProcAddress` and cast `FARPROC` to a typed
   function pointer. Local clang-cl 22 accepted it; the hosted clang-cl
   (VS 2022 17.14) rejected it with `-Werror`. Fixed by declaring
   `RtlGetVersion` (`extern "C" __declspec(dllimport)`) and linking `ntdll`
   directly, which removes the cast entirely.
6. **clang-tidy `bugprone-casting-through-void`.** An intermediate fix routed
   the same cast through `void*`, which clang-tidy 22.1.8 rejected with
   `-warnings-as-errors`. The final `RtlGetVersion` declaration/link above
   satisfies both clang-cl and clang-tidy. The workflow also now captures each
   leg's build log, emits compiler errors as check-run annotations, and
   resolves `CMAKE_CXX_COMPILER:UNINITIALIZED=clang-cl` in the metadata step
   (the earlier metadata failure was a workflow bug, not a product bug).

## 5. Verification environment and commands

Local environment (Windows 10 Pro 25H2 build 26200, x64, 12 logical
processors, 12th Gen Intel Core i5-12400F; Visual Studio Insiders MSVC
19.52.37032.0; LLVM/clang-cl from the same installation; Ninja; CMake 3.28+).

Pattern run for each preset under `vcvars64.bat`:

```powershell
cmake --preset <preset>
cmake --build --preset <preset>
ctest --preset <preset> --output-junit Testing/junit-stage13-final.xml
```

Final local results (logs `out/final_cfg_*.log`, `out/final_bld_*.log`,
`out/final_test_*.log`; JUnit `out/build/<preset>/Testing/junit-stage13-final.xml`):

| Preset | Build | CTest | Notes |
|---|---|---|---|
| `msvc-x64-debug` | pass | **33/33** | 24 test TUs + 8 examples + `installed_consumer` |
| `msvc-x64-release` | pass | **33/33** | same inventory; benchmarks built |
| `msvc-x64-shared` | pass | **34/34** | adds `test_export` (DLL import/export) |
| `clang-cl-x64-debug` | pass | **33/33** | MSVC ABI, LLVM frontend |
| `msvc-x64-asan` | pass | **33/33** | AddressSanitizer on library, tests, examples, consumer |

Static analysis:

- **clang-format 22.1.3** (local VS/LLVM, same version pinned in CI):
  `--style=file --dry-run --Werror` over `include,src,tests,examples,benchmarks,cmake`
  (`*.cpp,*.hpp,*.json`) plus `CMakePresets.json`: exit 0, no violations.
- **clang-tidy 22.1.3** (local; CI pins 22.1.8) with CI flags
  (`--extra-arg=-Wno-unused-command-line-argument`,
  `-header-filter=.*[\\/](include|src|tests|examples|benchmarks)[\\/].*`):
  debug compile database over `src,tests,examples,benchmarks` excluding
  `test_export.cpp` (58/58 files processed, exit 0, 0 user-code findings) and
  shared database over `tests/test_export.cpp` (exit 0, 0 findings); logs
  `out/tidy13_final_debug.log`, `out/tidy13_final_shared.log`.

## 6. Local full benchmark report

Command (Release preset):

```powershell
out/build/msvc-x64-release/bin/veilhook_benchmarks.exe `
  --iterations 200000 --warmup 20000 --samples 7 `
  --json out/benchmark-local/veilhook-benchmark-local.json `
  --text out/benchmark-local/veilhook-benchmark-local.txt
```

Metadata recorded in the JSON (`schema: veilhook-benchmark-v1`):

- CPU: 12th Gen Intel(R) Core(TM) i5-12400F, x64, 12 logical processors
- OS: Windows 10 Pro 25H2 (build 26200), version 10.0.26200 / build 26200
- Compiler: MSVC 19.52.37032.0 (`_MSC_FULL_VER=195237032`)
- Build: Release, C++ flags `/O2 /Ob2 /DNDEBUG` (base `/DWIN32 /D_WINDOWS /EHsc`),
  static library, Ninja, ASan disabled
- Target: controlled executable page, Win64 `add(int,int)`
- Hook configuration: Safe coldpatch inline jump for all hook cases
- Method: `steady_clock` wall time per call over a tight loop; warmup then
  per-sample elapsed/iterations; sample standard deviation (n−1)
- Iterations: 200,000/sample, warmup 20,000, 7 samples

Results (ns/call; full per-sample values, variance and calls/s in the JSON/text
files):

| Measurement | Mean | Median | Min | Max | Stddev | Ratio vs baseline |
|---|---:|---:|---:|---:|---:|---:|
| baseline | 1.011 | 1.003 | 1.002 | 1.054 | 0.019 | 1.00 |
| function_hook_direct | 1.887 | 1.803 | 1.754 | 2.318 | 0.205 | 1.87 |
| function_hook_capturing | 13.398 | 13.271 | 13.159 | 13.836 | 0.271 | 13.26 |
| function_hook_context | 12.836 | 12.435 | 11.972 | 15.367 | 1.187 | 12.70 |
| generated_code | 1.502 | 1.571 | 1.200 | 1.604 | 0.149 | 1.49 |
| register_hook | 30.760 | 30.666 | 28.782 | 32.836 | 1.555 | 30.44 |
| trampoline_original | 1.032 | 1.022 | 0.955 | 1.158 | 0.085 | 1.02 |

These are single-machine report-only numbers, not performance promises; CI
runs only the bounded smoke profile with no threshold.

## 7. Packaging, ABI/API, and open items

- `cpack --config out/build/msvc-x64-release/CPackConfig.cmake` and the shared
  config were run after the final builds and docs refresh. Both produce
  `VeilHook-1.0.0-windows-x64-static-release.zip` and
  `VeilHook-1.0.0-windows-x64-shared-release.zip` under
  `out/build/<preset>/package/`. Archive inspection confirmed the library
  artifact (`VeilHook.lib` / `VeilHook.dll`), public headers including generated
  `VeilHook/Config.hpp`, CMake `VeilHookConfig.cmake` / `ConfigVersion` /
  `Targets`, installed AsmJit/Zydis dependency artifacts, and
  `share/doc/VeilHook/{README.md,LICENSE,THIRD_PARTY_NOTICES.md}` plus the
  Markdown docs (including ADR-0017, ADR-0009 rejected, all stage reports,
  `v1.0-api-abi-review.md`, this report, and the release-readiness report):
  211 entries in the static ZIP and 213 in the shared ZIP (final docs refresh).
- Installed-consumer CTest passed on all five presets, covering static and
  shared `find_package` and run paths.
- API/ABI review: [`../v1.0-api-abi-review.md`](../v1.0-api-abi-review.md) —
  nine curated public headers + generated `Config.hpp`; all public exports
  present among 158 shared-DLL exports; documented known limitation that internal
  implementation symbols are also exported for in-tree tests; AsmJit is a
  public installed dependency; version `1.0.0` aligned; no missing public export
  or API/ABI blocker found.
- Stage 13 release-readiness report: [`../release-readiness-v1.0.md`](../release-readiness-v1.0.md)
  — supported/unsupported matrix, documented limitations, PRD §16 open items,
  risk assessment, and the owner review/sign-off gate for tagging `v1.0.0`.

Remaining open items are intentionally not silently resolved: PRD §16 items
other than the ADR-0017 decisions remain documented in the release-readiness
report, and Stage 3 remains `[~]` pending owner sign-off in the roadmap.

## 8. Hosted CI

Hosted run **`50420267532`** on commit `207b401` (`v2`) is **green**: all nine
jobs succeeded (`gate`, `gate-x86` / "x86 is rejected, opt-in does not claim
support", `unsupported configurations are rejected`, `clang-format`,
`msvc-x64-debug`, `msvc-x64-release`, `msvc-x64-shared`, `clang-cl-x64-debug`,
`clang-tidy`), total duration 15m 14s. Eight artifacts were uploaded:

- `ci-evidence-{msvc-x64-debug,msvc-x64-release,msvc-x64-shared,msvc-x64-asan,clang-cl-x64-debug}`
  (`veilhook-ci-v1` metadata JSON with compiler, OS, architecture, build type
  and test results, plus the JUnit XML and build log for each leg),
- `benchmark-msvc-x64-release` (report-only JSON/text smoke),
- `package-msvc-x64-release` and `package-msvc-x64-shared`
  (`VeilHook-1.0.0-windows-x64-<kind>-release.zip`).

Two hosted-only build defects were found and fixed on the way to this run (see
§4 items 5–6); the earlier runs on `eee4a92` and `28b9718` failed only those
clang-cl/clang-tidy diagnostics.

### 8.1 CI evidence for the acceptance criteria

- Compiler/OS/architecture/build type/test results are in each
  `ci-evidence-<preset>` artifact (`veilhook-ci-v1` schema) and in the JUnit
  XML next to it.
- Examples run in CI on every build preset (`example_*` CTest cases).
- Benchmark artifact carries the PRD §13.4 metadata and the smoke results; no
  threshold is enforced.
- CPack ZIPs are produced and uploaded by CI itself, not only locally.

## 9. Owner review gate

**Granted.** The Project Owner reviewed and approved this report and
[`../release-readiness-v1.0.md`](../release-readiness-v1.0.md) on 2026-12-19,
accepted the documented limitations and PRD §16 open status, and authorized
the annotated tag `v1.0.0` at commit `207b401`. See
[`../../releases/v1.0.0-approval.md`](../../releases/v1.0.0-approval.md) and
[`../../releases/v1.0.0.md`](../../releases/v1.0.0.md).
