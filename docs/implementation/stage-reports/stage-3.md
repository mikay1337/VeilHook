# Stage 3 - x64 relocation and trampoline construction

- Status: **implementation complete; hosted CI passed (run 50114425495, 2026-12-17); owner review pending**
- Date: 2026-12-17
- Branch: `v2` (based on Stage 2 sign-off `1aa4ce9`)
- Hosted CI: [run 50114425495](https://github.com/mikay1337/VeilHook/actions/runs/50114425495)
  on `1838e35` — all 9 jobs passed (five preset build/test/install jobs,
  clang-format, clang-tidy, x86-rejection, unsupported-configuration checks)
- Scope: PRD §12 Stage 3 only. No patch transaction, thread coordination,
  patch activation, or hooking work was started.

This report records what was built, the commands that were run with their real
exit statuses, and what is still unresolved.

---

## 1. What Stage 3 required

From PRD §12 Stage 3 and ADR-0004 (contract in §C–§E):

- Relocate supported displaced instructions.
- Rewrite relative branches/calls where required.
- Rewrite RIP-relative memory references where supported, or reject them.
- Handle internal branches within the displaced block.
- Append a correct continuation transfer.
- Allocate trampoline/relay memory under reachability constraints.
- Validate generated code before publication.
- Tests: byte-exact relocated encodings; near/far targets; internal/external
  branches; RIP-relative load/store; relocation failures; executing
  trampolines on controlled functions; differential checks where practical;
  bounded-input relocation fuzzing.
- Acceptance: relocation either emits a validated trampoline or a precise
  failure; unknown/unsupported instructions are never silently copied;
  trampoline allocation/lifetime are tested independently of patch activation.

Architecture boundaries preserved from the PRD and ADR-0004:

- The decoder/relocator does not own platform memory protection; code
  generation does not write target memory; Win32 calls stay under
  `src/platform/windows/`; Zydis headers/types stay confined to
  `src/platform/windows/x64/ZydisDecoder.cpp` and out of upper layers and
  public APIs.
- No new public API and no new error codes; existing codes only
  (`RelocationOutOfRange` 403, `RelocationUnsupportedPattern` 404,
  `TrampolineTooSmall` 405, `CodeValidationFailed` 800,
  `CodeMissingContinuation` 801, `CodeInvalidTerminalFlow` 802).
- `Capability::InstructionRelocation` (bit 9) is advertised only now that
  relocation and trampoline construction are implemented and tested.

---

## 2. Verification environment

- Windows x64, MSVC (VS 2022) and clang-cl, via `vcvars64.bat`.
- Five CMake presets: `msvc-x64-debug`, `msvc-x64-release`,
  `msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`.
- `clang-format 22.1.3` and `clang-tidy 22.1.3` (same versions as CI pins).

---

## 3. What was built

| Area | Files |
| --- | --- |
| Relocation planning | `src/instruction/relocation/Relocation.hpp`, `X64Relocation.hpp`/`.cpp`, `PlatformRelocation.cpp` |
| Generated-code validation | `src/instruction/relocation/CodeValidation.hpp`/`.cpp` |
| Trampoline handle + construction | `src/trampoline/Trampoline.hpp`/`.cpp` |
| Decoder displacement metadata | `src/instruction/decoder/InstructionDecoder.hpp`, `src/platform/windows/x64/ZydisDecoder.cpp` |
| Capability | `src/platform.cpp` (advertises `InstructionRelocation` on supported builds) |
| Build wiring | `CMakeLists.txt` (sources; `X64Relocation.cpp` only on supported configuration) |

### Relocation semantics

- Position-independent instructions copy unchanged.
- `E8`/`E9` and `0F 8x` rel32 branches/calls are rewritten with recomputed
  displacements; unrepresentable displacements fail with
  `RelocationOutOfRange` (403).
- Short `EB`/`7x` branches are preserved when the relocated displacement
  still fits rel8, otherwise promoted to `E9` / `0F 8x` rel32 preserving the
  condition code. Promotion is monotonic and the layout is recomputed from
  scratch on each promotion, so internal target offsets are recalculated
  against the final layout. Size budget: `displaced_size * 3 + 5`.
- Loop/JRCXZ and decoder-unsupported patterns fail with
  `RelocationUnsupportedPattern` (404); EIP-relative operands are rejected.
- Internal targets map to relocated boundaries or the trailing continuation;
  mid-instruction targets are rejected explicitly.
- RIP-relative `disp32` operands are rewritten against the trampoline
  instruction end; out-of-range fails rather than truncating.
- The continuation transfer is a mandatory `E9 rel32` to
  `source + displaced_size`. Validation failures use `CodeValidationFailed`
  (800), `CodeMissingContinuation` (801), and `CodeInvalidTerminalFlow` (802).

### Trampoline construction

`CreatePlatformTrampoline` reads the displaced source block through
`MemoryOperations::Read` (extending past the minimum only on decoder-reported
truncation), derives rel32 reachability bounds for both the patch jump (from
`target + 5`) and the continuation transfer, allocates near the target with
`AllocateNear`, plans and validates the relocation, revalidates the complete
generated stream, writes it under a `ChangeProtection` guard, restores
executable protection, and flushes the instruction cache. The target bytes
are only read, never modified — there is no patch activation in this stage.

`Trampoline` is a move-only owning handle with `Release()`, `valid()`,
`address()`, `size()`, `target_address()`, `displaced_size()`,
`continuation_offset()`, and `continuation_address()`.

---

## 4. Tests and evidence

| Test executable | Coverage |
| --- | --- |
| `test_relocation` | Byte-exact relocated encodings; near/far targets; internal/external branches; short-branch promotion and layout recomputation; RIP-relative load/store and out-of-range; decoder displacement metadata; precise failure codes; validation failures (missing continuation, invalid terminal flow, layout mismatch, non-boundary internal target). |
| `test_relocation_fuzz` | Deterministic seeded bounded-input fuzzing (random and mutated-corpus, canary-guarded): success implies a consistent validated plan (sizes, continuation offset, 3x bound, contiguous relocated layout) and replicates identically on replay; failure is always an explicit decode/relocation code. |
| `test_trampoline` | Real backend: executes generated trampolines on controlled functions (copied `mov` + continuation, RIP-relative rewritten load, internal branch, relative call) and compares against calling the original bytes; move-only/`Release()` lifetime; target bytes unchanged. Fake backend: read/allocate/protect/write/flush failure injection, out-of-range allocation rejection, undersized-allocation `TrampolineTooSmall`, and exact free-count accounting on every path. |
| `test_platform` | Capability expectations updated: `InstructionRelocation` advertised on the supported configuration; patch/hook bits still absent. |
| Existing 10 suites | Unchanged, still passing (decoder, boundaries, decoder fuzz, unsupported, memory, memory-fake, error, version, compile-time). |

Differential checks are practical in this stage as execution comparisons:
each execution test calls the original controlled-function bytes and the
generated trampoline and requires identical results, in addition to the
byte-exact encoding assertions.

---

## 5. Commands run and results

All commands were run locally under `vcvars64.bat`:

- `cmake --preset <preset> && cmake --build --preset <preset> && ctest --preset <preset>`
  - `msvc-x64-debug`: 13/13 passed
  - `msvc-x64-release`: 13/13 passed
  - `msvc-x64-shared`: 14/14 passed (includes `test_export`)
  - `clang-cl-x64-debug`: 13/13 passed
  - `msvc-x64-asan`: 13/13 passed
- `clang-format --style=file --dry-run --Werror` over the CI format set
  (`include,src,tests,cmake` `*.cpp,*.hpp,*.json` plus `CMakePresets.json`):
  clean (exit 0).
- `clang-tidy -p out/build/msvc-x64-debug` (CI arguments) over `src,tests`
  except `test_export.cpp`: clean (exit 0).
- `clang-tidy -p out/build/msvc-x64-shared` on `tests/test_export.cpp`:
  clean (exit 0).
- `cmake --install out/build/<preset> --prefix out/install/<preset>` for all
  five presets: succeeded.

Hosted CI run
[50114425495](https://github.com/mikay1337/VeilHook/actions/runs/50114425495)
on commit `1838e35` completed successfully: all 9 jobs passed — the five
preset build/test/install jobs (`msvc-x64-debug`, `msvc-x64-release`,
`msvc-x64-shared`, `clang-cl-x64-debug`, `msvc-x64-asan`), `clang-format`,
`clang-tidy`, the x86-rejection job, and the unsupported-configuration job.

---

## 6. Unresolved items

- Owner review and sign-off of Stage 3 (hosted CI already passed:
  [run 50114425495](https://github.com/mikay1337/VeilHook/actions/runs/50114425495)).
- Stage 4 (patch transaction and thread coordination) has not been started;
  trampolines produced here are never installed into a target patch.
