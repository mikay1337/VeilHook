# VeilHook — Platform Abstraction

Status: **Proposed** (Stage 0)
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

## 2. Backend interfaces (planned)

Each of these becomes an internal interface in the stage shown. None exists in
Stage 0.

| Interface | Stage | Responsibility | Must not |
|---|---|---|---|
| `MemoryOperations` | 1 | query, protect, allocate, flush, release | know about hooks or decoders |
| `InstructionSet` | 2 | decode, classify, report operand metadata | change page protection |
| `CodeEmitter` | 3, 8 | emit instructions for a target | write to target memory |
| `ThreadCoordinator` | 4 | enumerate, suspend/resume, quiesce | decide patch strategy |
| `ExceptionBackend` | 10 | trap handling for breakpoints | swallow unrelated exceptions |
| `RegisterContext` | 9 | saved CPU state | alias live registers silently |

Dependencies point downward only; see `overview.md` §2.

## 3. Capability declaration

A backend reports what it actually implements:

```cpp
auto Capabilities() noexcept -> Capability;   // bitmask
```

- Stage 0 returns `Capability::None`.
- Capability bits are grouped (memory 0–7, instructions 8–15, patching 16–23,
  interception 24–31, interoperability 40–41) so a new feature lands inside its
  group without renumbering.
- A caller must be able to trust the answer. Advertising a capability that is not
  implemented is a defect, not a shortcut.
- `IsSupportedTarget()` reports whether *this build* is a fully supported
  configuration. It is not a promise that every capability is present.

## 4. Failure, not placeholder

The rule that shapes the whole layer (PRD §10.3): unsupported functionality
returns a capability error. It never compiles into a stub that appears to work.

Concretely:

- No `MemoryOperations` implementation on a platform means `QueryMemory` is
  absent from the capability mask and memory calls fail with
  `UnsupportedCapability`.
- No ARM64 backend means ARM64 code cannot reach an x64 decoder; the decoder
  interface is selected per architecture, and an unknown pairing fails at build
  or configure time.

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

## 7. Stage 0 status

Implemented: the enums, `Abi` resolution, capability bitmask, compile-time
detection, configure gate, and capability reporting that returns `None`.

Not implemented: every interface in §2.
