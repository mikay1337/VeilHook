# VeilHook — Platform Abstraction

Status: **Proposed** (Stage 2)
Owner approval: pending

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

Each of these becomes an internal interface in the stage shown. Stage 1 ships
`MemoryOperations` internally under `src/memory/` and Stage 2 ships
`InstructionDecoder` internally under `src/instruction/decoder/` (neither is an
installed public header); the remaining interfaces are still planned.

| Interface | Stage | Responsibility | Must not |
|---|---|---|---|
| `MemoryOperations` | 1 (implemented) | query, read/write, protect/restore, allocate, near-allocate, flush, release | know about hooks or decoders |
| `InstructionDecoder` | 2 (implemented) | decode, classify, report operand metadata | change page protection; expose Zydis types |
| `CodeEmitter` | 3, 8 | emit instructions for a target | write to target memory |
| `ThreadCoordinator` | 4 | enumerate, suspend/resume, quiesce | decide patch strategy |
| `ExceptionBackend` | 10 | trap handling for breakpoints | swallow unrelated exceptions |
| `RegisterContext` | 9 | saved CPU state | alias live registers silently |

`InstructionSet` (ADR-0011 §1) identifies the ISA/execution mode; it is not the
decoder interface (`InstructionDecoder`, ADR-0004 §A). `MemoryOperations` owns
the `ProtectionGuard` and `Allocation` RAII handles.

Dependencies point downward only; see `overview.md` §2.

## 3. Capability declaration

A backend reports what it actually implements:

```cpp
auto Capabilities() noexcept -> Capability;   // bitmask
```

- Stage 0 returned `Capability::None`. Stage 1 returned the five implemented
  memory capabilities (`QueryMemory`, `ChangeProtection`,
  `ExecutableAllocation`, `NearAllocation`, `FlushInstructionCache`) on the
  supported Windows x64 configuration. Stage 2 adds `InstructionDecoding` on
  the same supported configuration (`InstructionRelocation` is still absent),
  and returns `Capability::None` on opt-in unsupported configurations.
- Capability bits are grouped (memory 0–7, instructions 8–15, patching 16–23,
  interception 24–31, 32–39 reserved, interoperability 40–41, 42–63 reserved) so
  a new feature lands inside its group without renumbering.
- A caller must be able to trust the answer. Advertising a capability that is not
  implemented is a defect, not a shortcut.
- `IsSupportedBuildConfiguration()` reports whether *this build* is a fully
  supported configuration. It is not a promise that every capability is present.

## 4. Failure, not placeholder

The rule that shapes the whole layer (PRD §10.3): unsupported functionality
returns a capability error. It never compiles into a stub that appears to work.

Concretely:

- No `MemoryOperations` implementation on a platform means `QueryMemory` is
  absent from the capability mask and memory calls fail with
  `UnsupportedCapability`. Stage 1 provides the explicit
  `UnsupportedMemoryOperations` backend for opt-in unsupported configurations.
- No decoder backend on a configuration means `InstructionDecoding` is absent
  and the decoder factory returns the explicit `UnsupportedInstructionDecoder`
  whose operations fail with `UnsupportedCapability`.
- No ARM64 backend means ARM64 code cannot reach an x64 decoder; the decoder
  interface is selected per instruction set, and requesting an instruction set
  with no backend (`X86`, `Arm64`, `Arm32`, `Unknown`) fails with
  `UnsupportedArchitecture` (201) or `UnsupportedCapability` (202) rather than
  routing to the x64 decoder.

## 5. Compile-time versus configure-time gating

VeilHook gates in two places, deliberately:

1. **Configure time** (`cmake/toolchain.cmake`): refuses to generate a build for
   anything other than Windows x64 unless `VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON`
   is set. This catches the common mistake early and loudly.
2. **Compile time** (`detail::DetectPlatform()` etc.): the detected target is a
   `constexpr` value, so platform-specific code is selected by `if constexpr` and
   an impossible combination fails to compile instead of failing at runtime.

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

## 7. Stage 1 status

Implemented: the Stage 0 enums, `Abi` resolution, capability bitmask,
compile-time detection and configure gate; plus the internal Stage 1 memory
layer (`MemoryOperations`, `ProtectionGuard`, `Allocation`, the Win32 x64
backend, and the explicit `UnsupportedMemoryOperations` fallback). Capability
reporting advertises the five memory bits only on the supported configuration.

## 8. Stage 2 status

Implemented: the internal Stage 2 instruction layer under
`src/instruction/decoder/`: the architecture-independent `InstructionDecoder`
interface and project-owned metadata vocabulary, the Zydis-backed x64 backend
(`src/platform/windows/x64/ZydisDecoder.cpp`, the only file including Zydis
headers), bounded decoding, branch and RIP-relative classification, instruction
boundary analysis, explicit unsupported-instruction classification, and the
explicit `UnsupportedInstructionDecoder` fallback. `platform::Capabilities()`
advertises the five memory bits and `InstructionDecoding` only on the supported
configuration. Zydis 4.1.1 and Zycore 1.5.1 are resolved by CMake from a
validated local source or pinned SHA-256 verified FetchContent archives, built
as static targets, and linked privately.

Not implemented: the remaining interfaces in §2 (`CodeEmitter`,
`ThreadCoordinator`, `ExceptionBackend`, `RegisterContext`), relocation and
trampolines, and any hooking/patching layer.
