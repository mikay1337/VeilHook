# ADR 0011 — Platform, architecture and capability model

- Status: **Proposed**
- Date: 2026-12-15
- Last revised: 2026-12-17
- Stage: 0
- Owner approval: pending

## Context

The PRD requires `Platform`, `Architecture`, `Abi`, `InstructionSet`,
`MemoryOperations`, `ThreadCoordinator`, `ExceptionBackend`, `CodeEmitter`, and
`RegisterContext` to be separate concepts (`§4.2`). It also requires that
platform and architecture are never inferred from each other, and that a
missing backend produces a capability error instead of placeholder code that
appears implemented (`§10.3`). The Windows x64 configuration is the only
initial supported target (`§4.1`, `§4.3`); other platforms, architectures,
and toolchains must fail clearly rather than pretending to be supported.

The previous repository had exactly the failure mode the PRD forbids: the
inline hook header referenced `Trampoline::RelocatedAddress()` and
`EmitNearJumpRel32()`, methods that did not exist, so the header compiled only
because nothing included it.

This revision makes the model precise enough to guide backend implementations:
it separates the four dimensions (platform, architecture, instruction set,
ABI), distinguishes process ABI from per-function calling convention, defines
the capability bitmask rules, clarifies `IsSupportedTarget()`, and records the
authoritative configure gate.

## Decision

### 1. Separate Platform, Architecture, InstructionSet, and Abi

These are four independent concepts. They must remain separate, must not be
inferred from one another, and must be validated independently.

| Concept | Meaning | Stage 0 representation | Owner of detection / validation |
|---|---|---|---|
| `Platform` | Operating system or execution environment: Windows, Linux, Android, macOS. | `enum class Platform : std::uint8_t` in `include/VeilHook/Platform.hpp` (`Unknown`, `Windows`, `Linux`, `Android`, `MacOS`). | Compile time: `detail::DetectPlatform()` from compiler/platform predefined macros, exposed by `CurrentPlatform()` / `platform::Current()`. Configure time: the gate in `cmake/toolchain.cmake` accepts Windows only and records `kConfiguredPlatform` in the generated `VeilHook/Config.hpp`. |
| `Architecture` | CPU architecture family: x86, x64, ARM32, ARM64. | `enum class Architecture : std::uint8_t` in `Platform.hpp` (`Unknown`, `X86`, `X64`, `Arm32`, `Arm64`). | Compile time: `detail::DetectArchitecture()` from architecture predefined macros, exposed by `CurrentArchitecture()` / `platform::CurrentArchitecture()`. Configure time: the gate accepts x64 only and records `kConfiguredArchitecture` in `Config.hpp`. |
| `InstructionSet` | Instruction set or execution mode relevant to decoding, relocation, and code emission, for example x86-64, AArch64, ARM, and Thumb-2. Selection/execution mode may be target-specific rather than process-wide. | No public enum or source declaration exists in Stage 0. `docs/architecture/platform-abstraction.md` and ADR 0004 plan an internal `InstructionSet` decoder interface for Stage 2. | To be owned by the decoder/codegen layer at its boundary (Stage 2+). The decoder/code-generation layer must validate the applicable execution mode for the target instructions before decoding or relocating them. This ADR allocates no `InstructionSet` enum values and fixes no exhaustive ISA list. |
| `Abi` | Binary interface contract of the current process/build configuration (the process/build ABI). | `enum class Abi : std::uint8_t` in `Platform.hpp` (`Unknown`, `Win64`, `SysVAmd64`, `Aapcs64`). | Compile time: `detail::DetectAbi()` resolves an explicit (platform, architecture) mapping, exposed by `CurrentAbi()` / `platform::CurrentAbi()`. Configure time: the gate accepts only the supported configuration; `Config.hpp` records `kSupportedConfiguration`. |

Rules that follow from the separation:

- Do not infer `Platform` from `Architecture`, or `Architecture` from `Platform`.
  For example, ARM64 Windows and ARM64 Linux share an instruction set but do
  not share operating-system behaviour (`§4.2`).
- `Architecture` identifies a family, not every instruction-set detail. ARM32
  and Thumb-2 are distinct instruction sets/modes and must not be treated as
  interchangeable; x86 and x86-64 (64-bit mode) are distinct modes as well.
- Instruction-set selection and execution mode may be target-specific rather
  than process-wide. In the ARM32 ARM/Thumb mixed-mode case, code in one
  process or even one function range may contain both ARM and Thumb-2
  instruction streams, switching mode per target (for example via the low bit
  of a branch target address). A single process-wide "ARM32 instruction set"
  assumption is therefore wrong; the execution mode is a property of the
  specific target instructions.
- `InstructionSet` is selected and validated by the decoder and codegen layer.
  An architecture does not by itself determine every instruction-set detail; a
  mapping from architecture to instruction set must be explicit and validated.
  The decoder/code-generation layer must validate the applicable execution mode
  of the target instructions before decoding or relocating them, and must
  report an unsupported mode/instruction explicitly rather than guessing.
- This ADR does not introduce an exhaustive list of ISA variants. Additional
  values are a separate design decision when the decoder/codegen layer is
  implemented, following the PRD (`§4.2`, `§10.4`) and ADR 0004.
- A configure/build must not silently claim support for a platform,
  architecture, instruction set, or ABI that has no implemented validation and
  backend (`§10.3`).

### 2. Process ABI is separate from function calling convention

1. **Process/build ABI.** `Abi` describes the binary interface contract of the
   compiled VeilHook build and its target environment. `detail::DetectAbi()`
   detects only this process/build ABI. It is a compile-time resolution of the
   compile-time detected `Platform` and `Architecture` using explicit, known
   mappings. Unsupported or ambiguous combinations must produce
   `Abi::Unknown`. No guessed fallback is permitted. The generated
   `Config.hpp` and `IsSupportedTarget()` report configuration support; they do
   not substitute for ABI validation.
2. **Function calling convention.** The calling convention required by an
   individual function being intercepted is a per-target property and is
   separate from the process/build ABI. `DetectAbi()` does not and must not
   imply that VeilHook can automatically discover the calling convention of an
   arbitrary target function. When individual target functions can use a
   calling convention different from the process default, that convention must
   be represented or supplied separately by the relevant hook
   configuration/API (Stage 5+), validated by the hook builder, and reported
   with the existing `ErrorCode::UnsupportedCallingConvention` (203) when
   unsupported (PRD `§4.3`; `include/VeilHook/Error.hpp`). This ADR introduces
   no new public API or enum for that mechanism; the precise hook-facing
   representation is an unresolved design item for the hook-builder stage.

**`if constexpr` mechanism.** `detail::DetectAbi()` is implemented with
`if constexpr` over the constexpr results of `detail::DetectPlatform()` and
`detail::DetectArchitecture()` (`include/VeilHook/Platform.hpp`). This is
appropriate for a small, fixed compile-time mapping: non-taken branches are
discarded and an unrecognised or ambiguous `(Platform, Architecture)` pair
resolves to `Abi::Unknown`. That resolution does **not** by itself cause a
compilation failure: `if constexpr` here only selects which ABI value is
returned, so an unsupported pairing may still compile and report
`Abi::Unknown`. Whether a build configuration is supported is decided
independently by the configure gate in `cmake/toolchain.cmake` (§5), which
rejects unsupported configurations by default. `if constexpr` must not be
described or relied on as the mechanism that rejects unsupported
configurations. Its limitations are:

- It relies entirely on compiler predefined macros and the two inputs
  (`Platform`, `Architecture`); it cannot observe runtime state, OS version,
  compiler ABI flags, or a target function's signature/calling convention.
- The macro detection can be incomplete for unfamiliar targets; an unrecognised
  macro yields `Unknown`.
- The current Stage 0 mapping returns `Abi::Aapcs64` for any `Arm64`
  architecture regardless of `Platform`; that broad branch is an implementation
  gap relative to the explicit-mapping rule and must be narrowed/validated per
  platform before any ARM64 port is considered supported. The only supported
  Stage 0 configuration (Windows x64) resolves to `Abi::Win64`.
- The compile-time result is cross-checked against the configure gate by tests
  (for example `tests/test_platform.cpp` checks `Config.hpp` against
  `CurrentPlatform()`, `CurrentArchitecture()`, and `CurrentAbi()`), but tests
  do not make runtime target discovery a substitute for explicit mappings.

### 3. Capability bitmask semantics

`Capability` is a `std::uint64_t` bitmask with one bit per feature. The
existing grouping and allocated bit positions in
`include/VeilHook/Platform.hpp` are preserved and verified against source:

| Bit range | Group | Allocated bits in Stage 0 |
|---|---|---|
| 0–7 | Memory | 0 `QueryMemory`, 1 `ChangeProtection`, 2 `ExecutableAllocation`, 3 `NearAllocation`, 4 `FlushInstructionCache` (5–7 unallocated) |
| 8–15 | Instructions | 8 `InstructionDecoding`, 9 `InstructionRelocation` (10–15 unallocated) |
| 16–23 | Patching | 16 `InlineColdPatch`, 17 `InlineHotPatch`, 18 `ThreadCoordination` (19–23 unallocated) |
| 24–31 | Interception kinds | 24 `FunctionHook`, 25 `MidHook`, 26 `RegisterContext`, 27 `SoftwareBreakpoint`, 28 `HardwareBreakpoint`, 29 `GeneratedCode` (30–31 unallocated) |
| 32–39 | Reserved | none allocated |
| 40–41 | Interoperability | 40 `ForeignHookDetection`, 41 `ForeignHookChaining` |
| 42–63 | Reserved | none allocated |

Rules:

- `Capability::None` (`0`) means no advertised backend capabilities. Stage 0
  returns `Capability::None`.
- Each assigned capability bit must correspond to a concrete implemented
  feature. A capability bit must not be advertised before its implementation
  exists, and advertising an unimplemented capability is a defect (PRD `§10.3`).
- `platform::Capabilities()` describes what the compiled backend actually
  implements (implementation availability). It is not a guarantee that every
  runtime operation will succeed. Runtime conditions such as memory protection,
  access rights, page state, CPU availability, or synchronization failures must
  be reported as runtime operation failures, not misreported as missing backend
  implementation.
- A feature that is not implemented must produce an explicit
  capability/unsupported-feature error rather than placeholder behavior.
  Stage 0 already defines capability error codes
  (`ErrorCode::UnsupportedPlatform` 200, `UnsupportedArchitecture` 201,
  `UnsupportedCapability` 202, `UnsupportedInstruction` 204, and related
  codes); future stages must use these explicitly.
- Bit operations must use a 64-bit value before shifting. Prefer
  `std::uint64_t{1} << bit_position`; `1 << bit_position` is forbidden because
  it may perform the shift in a narrower integer type. The current Stage 0
  enumerators use `1ULL << n`, which is 64-bit and semantically equivalent;
  new or edited declarations must use the preferred form or an equivalent
  guaranteed-64-bit expression.
- Capability allocation policy: bit positions already assigned are preserved;
  they are not renumbered or reused without an explicit ADR update and
  documented reason. New capabilities are allocated inside their group's
  unassigned range through an ADR update. Reserved ranges (32–39 and 42–63)
  and unallocated bits within groups must not be used without an explicit ADR
  update; using an unassigned bit is an architectural review failure, not a
  silent new feature.
- `HasCapability(value)` tests `(platform::Capabilities() & value) == value`;
  operators `|`, `&`, `~`, `&=`, `^=`, `|=` preserve 64-bit semantics.
- **Complement semantics.** `operator~` is a raw 64-bit bitwise NOT (implemented
  as `~static_cast<std::uint64_t>(value)` in `Platform.hpp`). A complemented
  `Capability` mask therefore also sets every reserved and unallocated bit
  (for example, `~Capability::None` sets all reserved ranges and unallocated
  positions), not just the currently assigned feature bits. A complemented
  value is a masking primitive (for example, `bits &= ~Capability::X` clears
  one bit); it must **not** be treated as an advertised capability set or
  compared against `platform::Capabilities()` without first masking to the
  assigned capability bits / validating it. This ADR documents the current raw
  mask semantics and does not change it in Stage 0 source; all existing
  capability bit assignments are preserved.

### 4. `IsSupportedTarget()` — intended semantics and naming

`IsSupportedTarget()` (declared in `include/VeilHook/Platform.hpp`, defined in
`src/platform.cpp`) reports whether this build's configuration is a fully
supported configuration as resolved by the configure gate. It does not report
whether the code happens to compile, and it is not a promise that hooking
capabilities are implemented: on Windows x64 during Stage 0 it returns `true`
while `platform::Capabilities()` returns `Capability::None`.

Compilation success does not imply a supported configuration or implemented
hooking capabilities. Unsupported configurations that compile under the
development escape hatch (§5) must report `false` and advertise no capabilities.

**Naming discrepancy and recommendation.** The preferred descriptive name is
`IsSupportedBuildConfiguration()`, but Stage 0 source already exposes
`IsSupportedTarget()` in the public header `Platform.hpp`, its definition in
`src/platform.cpp`, and tests (`tests/test_platform.cpp`,
`tests/test_compile_time.cpp`, `tests/test_export.cpp`); documentation also
refers to it. This documentation-only ADR does not rename or modify source
code. A follow-up API/naming decision should rename it to
`IsSupportedBuildConfiguration()` (updating source, tests, and docs together)
or explicitly retain the existing name; until then the existing name's intended
semantics are those stated here.

### 5. The configure gate is authoritative

- The configure gate in `cmake/toolchain.cmake` (included from `CMakeLists.txt`)
  is authoritative for whether a build configuration is supported. Windows x64
  is the only supported configuration at this stage (PRD `§4.1`, `§4.3`). The
  gate also restricts toolchains to the MSVC ABI toolchains (MSVC or
  clang-cl) per ADR 0001.
- By default (`VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=OFF`), any unsupported
  platform, architecture, or compiler is rejected with a fatal configure
  error. It does not generate a build that appears supported.
- `VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON` is a development escape hatch for
  working on platform-agnostic layers only; it emits a warning and is not an
  assertion of platform support. Enabling it must not cause unsupported
  backends to advertise capabilities they do not implement. In Stage 0
  `platform::Capabilities()` unconditionally returns `Capability::None`, and
  `kSupportedConfiguration` / `IsSupportedTarget()` are `false` on such
  configurations. A successful configure/build under this option must not be
  interpreted as platform support.
- The configure gate uses the compiler target architecture
  (`CMAKE_CXX_COMPILER_ARCHITECTURE_ID`), not `CMAKE_SYSTEM_PROCESSOR`, because
  the latter can be unreliable on Windows.
- Compile-time detection in `Platform.hpp` does not override the gate: both
  exist deliberately (configure time protects users; compile-time detection
  keeps the code honest), and tests assert that detected values agree with the
  generated configuration.

## Consequences

- A port is complete only when a coherent set of changes exists together:
  the backend implementation; correct `Platform`, `Architecture`,
  `InstructionSet`, and `Abi` handling and validation (including no guessed
  fallbacks); accurate capability declarations matching what is implemented;
  updated configure/compile gates; CI configuration for the target; and tests
  plus acceptance evidence recorded in a stage report. Any one of these alone
  is visible as incomplete.
- Stage 0 regression guard is preserved: tests must verify that the Stage 0
  backend advertises `Capability::None` and does not claim hooking (or memory
  or instruction) capabilities that have not been implemented (currently
  `tests/test_platform.cpp` asserts this, including the absence of all hooking
  bits and selected memory/instruction bits).
- Compile-time implementation availability and runtime operation success stay
  distinct: capability bits and `IsSupportedTarget()` answer what the compiled
  configuration/backend implements; runtime failures (protection, access,
  page state, CPU availability, synchronization) are returned as operation
  errors and never reported as missing capability or silent success.
- `Capability` has unallocated bits and reserved ranges (32–39, 42–63). Using a
  bit from an unassigned range is a review failure requiring an explicit ADR
  update, not a silent new feature.
- Naming follow-up: `IsSupportedTarget()` is retained for Stage 0; renaming it
  to `IsSupportedBuildConfiguration()` is recommended for owner/API decision
  rather than silently changed here.
- Open implementation gap to track: the current `detail::DetectAbi()` Arm64
  branch does not distinguish platforms; it must be tightened to explicit
  platform-specific mappings (or `Abi::Unknown` where unverified) before an
  ARM64 port is claimed. This ADR does not modify source code.

## Implementation status (Stage 0)

Verified against source and documentation on 2026-12-17:

- `Platform`, `Architecture`, and `Abi` enums and `detail::DetectPlatform()`,
  `detail::DetectArchitecture()`, `detail::DetectAbi()` exist in
  `include/VeilHook/Platform.hpp`.
- `Capability` bits 0–4, 8–9, 16–18, 24–29, 40–41 exist with the positions in
  the table above; no reserved bit is assigned.
- `platform::Capabilities()` returns `Capability::None`; `IsSupportedTarget()`
  returns `kSupportedConfiguration` from the generated `Config.hpp`.
- `InstructionSet` has no source representation in Stage 0; it is a planned
  decoder/codegen interface concept (`docs/architecture/platform-abstraction.md`,
  ADR 0004).
- The configure gate behavior described in §5 is implemented in
  `cmake/toolchain.cmake` and `CMakeLists.txt`.
