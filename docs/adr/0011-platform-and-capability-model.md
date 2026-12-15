# ADR 0011 — Platform, architecture and capability model

- Status: **Proposed**
- Date: 2026-12-15
- Stage: 0
- Owner approval: pending

## Context

The PRD requires `Platform`, `Architecture`, `Abi`, `InstructionSet`,
`MemoryOperations`, `ThreadCoordinator`, `ExceptionBackend`, `CodeEmitter`, and
`RegisterContext` to be separate concepts (`§4.2`). It also requires that
platform and architecture are never inferred from each other, and that a
missing backend produces a capability error instead of placeholder code that
appears implemented (`§10.3`).

The previous repository had exactly the failure mode the PRD forbids: the
inline hook header referenced `Trampoline::RelocatedAddress()` and
`EmitNearJumpRel32()`, methods that did not exist, so the header compiled only
because nothing included it.

## Decision

1. **Separate enums, no derivation.** `Platform`, `Architecture` and `Abi` are
   independent enums. `DetectAbi()` combines them with `if constexpr`, so a
   combination that has no ABI is `Abi::Unknown` rather than a guess.
2. **Capability bitmask.** `Capability` is a `std::uint64_t` bitmask with one
   bit per feature, grouped into memory (0–7), instructions (8–15), patching
   (16–23), interception kinds (24–31) and interoperability (40–41). The gap
   leaves room for growth inside each group.
3. **Backend declares capabilities.** `platform::Capabilities()` returns what
   the compiled backend actually implements. Stage 0 returns `Capability::None`.
4. **`IsSupportedTarget()` is honest.** It reports whether this build is a
   fully supported configuration, not whether it happens to compile.
5. **The configure gate is authoritative.** Windows x64 only, enforced in
   `cmake/toolchain.cmake`. `VEILHOOK_ALLOW_UNSUPPORTED_PLATFORM=ON` exists for
   developing platform-agnostic layers and emits a warning that the
   configuration must not be advertised.

## Consequences

- A port must add a backend, its capability bits, its CI configuration and its
  acceptance evidence together. Any one alone is visible as incomplete.
- Tests can assert that Stage 0 advertises no hooking capability, which is a
  regression guard against a future stage accidentally claiming support.
- `Capability` has empty ranges reserved. Using a bit from an unassigned range
  is a review failure, not a silent new feature.
