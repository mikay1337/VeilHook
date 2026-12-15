# VeilHook — Interoperability

Status: **Proposed** (Stage 0)
Owner approval: pending

How VeilHook behaves when another library has already modified a function.
Stage 12 implements adapters; Stage 0 records the policy.

## 1. Policy summary

| Situation | Safe mode | Unsafe mode |
|---|---|---|
| Clean target | Hook normally | Hook normally |
| Recognised, supported foreign hook | Chain through adapter if the adapter contract covers it | Same |
| Recognised, unsupported foreign hook | Fail (`ForeignHookUnsupported`) | Caller supplies continuation |
| Unrecognised modified bytes | Fail (`ForeignHookAmbiguous`) | Caller supplies continuation |
| Function too small to patch | Fail (`TrampolineTooSmall`) | Fail |

The asymmetry is deliberate: Safe mode refuses when it cannot prove correctness.

## 2. Detection is not trust

Recognising a foreign patch is a byte-level classification. It answers "this
looks like library X's coldpatch", not "calling through this is safe". Only an
adapter contract that has been tested against a specific version range can answer
the second question.

Therefore:

- `ForeignHookDetected` is a diagnostic outcome, not a green light.
- `ForeignHookChaining` is a separate capability bit.
- An adapter declares its supported versions; outside that range, chaining fails
  with `AdapterVersionUnsupported`.

## 3. Capability levels

Proposed levels, from weakest to strongest:

1. **Detect** — classify the patch, report it.
2. **Continue** — call the foreign trampoline correctly for a documented subset.
3. **Chain** — insert VeilHook handlers into the foreign chain and unwind
   correctly.

A build may claim (1) without claiming (3). That difference must be visible
through `platform::Capabilities()`.

## 4. Named adapters (Stage 12 scope)

- MinHook adapter prototype.
- PolyHook adapter prototype.

Each needs integration tests against the real library, not a mock. An adapter
without tests is a guess with a name.

## 5. Why refuse rather than guess

A foreign hook's trampoline is only valid for the exact code layout that created
it. Reconstructing that layout from bytes is possible in some cases and wrong in
subtly more. A caller who receives a clear failure can fall back to a documented
Unsafe path; a caller who receives a plausible-looking wrong trampoline gets a
crash far from the cause.
