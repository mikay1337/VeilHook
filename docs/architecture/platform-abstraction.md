# VeilHook — Platform Abstraction

Status: **Current for v1.0.0 release readiness** (Stages 0–13 implemented;
Stage 13 release-readiness review pending)
Owner approval of this revision: pending with the Stage 13 release review

How VeilHook separates "what the OS and CPU can do" from "what the library does
with it". This is the contract every backend implements and every upper layer
consumes.

## 1. Two concepts, never derived from each other

`Platform` and `Architecture` are independent enums (PRD §4.2):

```cpp
enum class Platform     : std::uint8_t { Unknown, Windows, Linux, Android, MacOS };
enum class Architecture : std::uint8_t { Unknown, X86, X64, Arm32, Arm64 };
enum class Abi          : std::uint8_t { Unknown, Win64, SysVAmd64, Aapcs64 };
```

ARM64 Windows and ARM64 Linux share an instruction set but not OS behaviour, so
neither value may be computed from the other. `Abi` is a *combination* of the
two, resolved by `detail::DetectAbi()`; a pairing with no defined ABI is
`Abi::Unknown` rather than a guess.

## 2. Backend interfaces

These internal interfaces live under `src/` and are not installed public
headers. Implemented interfaces on the supported Windows x64 configuration:

| Interface | Stage | Responsibility | Must not |
|---|---|---|---|
| `MemoryOperations` | 1 (implemented) | query, read/write, protect/restore, allocate, near-allocate, flush, release | know about hooks or decoders |
| `InstructionDecoder` | 2 (implemented) | decode, classify, report operand metadata | change page protection; expose Zydis types |
| relocation/trampoline emission | 3 (implemented) | relocate displaced instructions, emit validated trampolines/continuations | write to target memory |
| `ThreadCoordinator` | 4 (implemented) | enumerate, suspend/resume, quiesce or refuse | decide patch strategy |
| `CodeBuilder` / generated-code validation | 8 (implemented) | AsmJit-backed emission and two-pass validation | write to target memory |
| `RegisterContext` saved-context hooks | 9 (implemented) | save/restore CPU state and invoke typed callback views | alias live registers silently |
| `ExceptionBackend` (process VEH) | 10–11 (implemented) | claim owned software/hardware trap events | swallow unrelated exceptions |

`InstructionSet` (ADR-0011 §1) identifies the ISA/execution mode; it is not the
decoder interface (`InstructionDecoder`, ADR-0004 §A). `MemoryOperations` owns
the `ProtectionGuard` and `Allocation` RAII handles.

Dependencies point downward only; see `overview.md` §2.

## 3. Capability declaration

A backend reports what it actually implements:

```cpp
auto Capabilities() noexcept -> Capability;   // bitmask
```

Supported Windows x64 configuration advertises exactly:

- Memory: `QueryMemory`, `ChangeProtection`, `ExecutableAllocation`,
  `NearAllocation`, `FlushInstructionCache`.
- Instructions: `InstructionDecoding`, `InstructionRelocation`.
- Patching: `InlineColdPatch`, `ThreadCoordination`.
- Interception: `FunctionHook`, `GeneratedCode`, `RegisterContext`,
  `SoftwareBreakpoint`, `HardwareBreakpoint`.

Not advertised on any configuration today:

- `PageTrapPatching` — ADR-0013's internal PAGE_READWRITE + VEH machinery is
  gated; the capability bit remains absent until its residual gaps are closed.
  `patch_with_page_trap()` and the deprecated `patch_with_hotpatch()` alias
  fail explicitly and never fall back to coldpatch.
- `InlineHotPatch` — deprecated alias with value `0`; the old patch-above
  layout is not supported.
- `MidHook` — true mid-function instruction-site hooks; entry-boundary
  register hooks are covered by `RegisterContext` (ADR-0016).

On opt-in unsupported configurations (`VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON`)
the mask is `Capability::None` and explicit unsupported backends fail with
`UnsupportedCapability`/`UnsupportedArchitecture`.

Capability bits are grouped (memory 0–7, instructions 8–15, patching 16–23,
interception 24–31, 32–63 reserved) so a new feature lands inside its group
without renumbering. A caller must be able to trust the answer: advertising a
capability that is not implemented is a defect, not a shortcut.
`IsSupportedBuildConfiguration()` reports whether *this build* is a fully
supported configuration; it is not a promise that every capability is present.

## 4. Failure, not placeholder

The rule that shapes the whole layer (PRD §10.3): unsupported functionality
returns a capability/configuration error. It never compiles into a stub that
appears to work.

Concretely:

- No `MemoryOperations` implementation on a platform means the memory bits are
  absent and memory calls fail with `UnsupportedCapability`; opt-in unsupported
  configurations use `UnsupportedMemoryOperations`.
- No decoder backend on a configuration means `InstructionDecoding` is absent
  and the decoder factory returns `UnsupportedInstructionDecoder`.
- No ARM64 backend means ARM64 code cannot reach an x64 decoder; requesting an
  instruction set with no backend fails with `UnsupportedArchitecture` (201) or
  `UnsupportedCapability` (202) rather than routing to the x64 decoder.
- Unsupported platform builds use explicit stubs for relocation, thread
  coordination, software breakpoints, and hardware breakpoints; the stub
  factories/registration paths return structured errors and no capability bit
  is advertised.

## 5. Compile-time versus configure-time gating

VeilHook gates in two places, deliberately:

1. **Configure time** (`cmake/toolchain.cmake`): refuses to generate a build for
   anything other than Windows x64 unless `VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON`
   is set. This catches the common mistake early and loudly.
2. **Compile time** (`detail::DetectPlatform()` etc.): the detected target is a
   `constexpr` value, so platform-specific code is selected by `if constexpr`
   and an impossible combination fails to compile instead of failing at
   runtime.

Both are needed: configure-time gating protects users, compile-time detection
protects the code from a mis-set configure option.

## 6. Adding a port

A new target is complete only when all of the following exist together:

- A backend implementing the interfaces above.
- Capability bits for what it actually implements.
- Configure/compile gates updated to accept it.
- CI configuration building and testing it.
- Stage report with integration and stress evidence.

API compatibility alone is not support. That is why the gate is a hard error
rather than a warning.

## 7. Implementation status (v1.0.0)

- **Stage 0:** enums, `Abi` resolution, capability bitmask, compile-time
  detection, configure gate, error/version foundation.
- **Stage 1:** Win32 x64 memory backend and `UnsupportedMemoryOperations`.
- **Stage 2:** Zydis-backed x64 decoder, project-owned metadata, bounded decode,
  branch/RIP-relative classification, explicit unsupported classification.
  Zydis / Zycore are resolved by explicit source or pinned SHA-256
  FetchContent archives, built statically, and linked privately. The version is
  the upstream `master` commit pinned in `cmake/zydis.cmake` (current pin:
  Zydis 5.0.0 / Zycore 1.5.2).
- **Stage 3–4:** relocation/trampoline construction, patch transactions and
  Windows x64 thread coordination.
- **Stage 5–8:** coldpatch function hooks, capturing/`HookContext` dispatch,
  gated page-trap strategy, AsmJit `CodeBuilder` generated-code hooks and
  validation.
- **Stage 9–11:** entry-boundary register-context hooks, software breakpoints
  through a process VEH, and per-thread hardware breakpoints (`CurrentThread`
  only).
- **Stage 12:** withdrawn; no foreign-hook adapter surfaces.
- **Stage 13:** hardening/docs/packaging; no new backend capability was added.
