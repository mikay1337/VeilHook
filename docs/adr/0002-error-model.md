# ADR 0002 — Error model

- Status: **Accepted**
- Date: 2026-12-15
- Stage: 0
- Owner approval: approved (2026-12-17)

## Context

The PRD requires `std::expected` with a project-owned error type (`§10.5`), a
stable machine-readable code, an optional platform error code, and actionable
diagnostic context. It explicitly forbids replacing diagnostics with `bool`
(`§11.2`) and requires indeterminate target state to be distinguishable
(`§7.4`).

The previous repository used `std::variant<MemoryError, CodeBuilderError,
TrampolineError>` while calling sites referenced `Error::BadAllocation` and
`Error::Rel32OutOfRange`, which never existed. Every consumer therefore had to
invent error handling, and most invented none.

## Decision

1. **Single error type.** `VeilHook::Error` holds an `ErrorCode`, a
   `std::string_view` message, and an optional `std::uint32_t` platform code.
2. **Single result alias.** `VeilHook::Result<T> = std::expected<T, Error>`.
3. **Grouped numeric codes.** Each lifecycle stage owns a hundred:
   1xx source, 2xx platform, 3xx memory, 4xx instruction, 5xx patch,
   6xx lifecycle, 7xx interop, 8xx code generation, 9xx breakpoints,
   10xx internal. New codes are appended inside a group; values are never
   reused, so `ErrorCode` stays a stable ABI.
4. **Category is derived, never stored.** `CategoryOf(code)` computes the
   category from the numeric group, so the two can never disagree.
5. **Value semantics.** `Error` is trivially copyable and allocation-free on
   the success path, so it can travel through `std::expected` cheaply.
6. **Explicit indeterminate outcome.** `RollbackFailed` and
   `TargetStateIndeterminate` are separate codes with `IsIndeterminate()`, so a
   caller cannot mistake "the patch state is unknown" for "the call failed".
7. **Compile-time completeness.** The code-to-name table is validated by a
   `static_assert` that rejects duplicated or missing entries, so a new code
   cannot be added without a name.

## Consequences

- Messages are non-owning `string_view`s. Dynamically generated messages need an
  owning variant later; that is recorded as a known limitation in
  `docs/architecture/public-api.md`.
- Callers branching on categories must use ranges; branching on exact codes is
  stable and preferred.
- The error surface is broader than Stage 0 uses. That is deliberate: the codes
  are the contract for later stages, and adding them now avoids a renumbering
  break later.
