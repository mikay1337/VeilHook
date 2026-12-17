# VeilHook — Public API Contract (Stage 0)

Status: Proposed
Applies to: `0.1.0`

This document records what the Stage 0 public surface guarantees, and in
particular what it does **not** guarantee yet. Later stages add to it; they do
not silently change what is written here.

## 1. Header set

Stage 0 ships five curated public headers:

| Header | Contents |
|---|---|
| `VeilHook/VeilHook.hpp` | Umbrella. Includes only the headers below. |
| `VeilHook/Error.hpp` | `Error`, `ErrorCode`, `ErrorCategory`, `Result<T>`. |
| `VeilHook/Export.hpp` | `VEILHOOK_API`, `VEILHOOK_NODISCARD`. |
| `VeilHook/Platform.hpp` | `Platform`, `Architecture`, `Abi`, `Capability`, queries. |
| `VeilHook/Version.hpp` | `Version`, `RuntimeVersion()`, compatibility check. |
Plus one generated header, `VeilHook/Config.hpp`, which reports the
configuration that was actually built. It is installed alongside the others.

Every header above is compiled standalone by the build (see
`cmake/header-checks.cmake`), so a header that stops being self-contained
breaks the default build.

## 2. Guarantees

1. **Self-contained headers.** Each public header can be the first include of a
   translation unit.
2. **No exceptions from the public surface.** Every operation is `noexcept` or
   returns `Result<T>`. Stage 0 has no throwing public function.
3. **Stable codes.** `ErrorCode` numeric values are part of the contract. New
   codes are appended inside their group; existing values are never reused.
4. **Explicit capability reporting.** `platform::Capabilities()` describes what
   the compiled backend can do. A caller that checks a capability before using
   a feature will never be surprised by a stub.
5. **Revision 2026-12-18 (owner-approved, pre-1.0).** The former
   interoperability capability bits 40–41 and error codes 700–703 were removed
   with their feature. Those numeric positions (and error category 7) remain
   reserved and must not be reused.
5. **Honest platform gate.** Configuring for anything other than Windows x64
   fails with a message, rather than producing a build that looks supported.

## 3. Thread safety

Stage 0 has no shared mutable state:

- `Name()`, `CategoryOf()`, `RuntimeVersion()`, `platform::*` are pure functions.
- `Error`, `Version`, `Capability` are value types, safe to copy across threads.
- `Version::ToString()` and `Error::ToString()` return owning `std::string`
  values, so there is no shared formatting buffer and no lifetime coupling
  between calls.

## 4. Known limitations

- `Error` stores its message as a `std::string_view`. It does not own the text,
  so the source string literal must outlive the error. This is intentional: it
  keeps `Error` trivially copyable and allocation-free. A future stage may add an
  owning variant for dynamically generated messages.
- `Version::ToString()` and `Error::ToString()` allocate. They are diagnostic
  helpers, not hot-path API.
- No hooking API exists. Referencing `VeilHook::Hook` etc. is a compile error,
  which is the intended behaviour for Stage 0.

## 5. What Stage 0 is not

Stage 0 is not a hooking library. It is the foundation the hooking library is
built on: build configuration, error model, platform model, capability
reporting, test harness, and CI. No acceptance criterion for a hook feature may
be satisfied by a Stage 0 build.

## 6. Stage 5 hooking surface (implemented, local)

The owner-selected Stage 5 surface (PRD §6.7, 2026-12-18) uses a MinHook-style
raw-address `HookId` (`std::uintptr_t`, target address, `0` invalid) and free
functions: `EnableHook(id)`, `DisableHook(id)`, `RemoveHook(id)`,
`EnableAll()`, `DisableAll()`, and `GetOriginal<Fn>(id)`. There is no hook
handle and no destructor-based cleanup. This section was "planned (not
implemented)" through Stage 4; the implementation landed in Stage 5
(`include/VeilHook/Hook.hpp`, `src/hook/HookRegistry.*`) and is tracked in
[`docs/implementation/roadmap.md`](../implementation/roadmap.md) §Stage 5.

- `build()` returns `Result<HookId>` and reserves target ownership in the
  current runtime instance's hook table without patching the target.
- `EnableAll()` and `DisableAll()` operate only on that runtime-instance hook
  table, in deterministic order, with documented partial-failure behavior. No
  process-wide, cross-module, or independent-static-copy guarantee is claimed.
- `HookId` has no generation tag; stale-ID/ABA behavior is a documented caller
  responsibility.
- `GetOriginal<Fn>(id)` returns a checked `Result<OriginalView<Fn>>` and is
  callable in prepared/disabled/enabled states; the view is non-owning and
  valid only while the hook remains registered and its trampoline is retained.

**Lifecycle error mapping (Stage 5 implementation):** `0` or quarantined →
`HookInvalid` (605); unknown → `HookNotFound` (601); already-enabled single →
`HookAlreadyEnabled` (602); not-enabled single → `HookNotEnabled` (603).
Batch operations skip hooks already in the requested state, keep prior
successes, return the first error, and stop immediately on an indeterminate
outcome; batch remains non-atomic.
