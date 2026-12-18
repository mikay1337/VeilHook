# VeilHook — Product Requirements Document

**Document status:** Draft for implementation planning  
**Version:** 0.1  
**Product:** VeilHook  
**Document type:** Product Requirements Document (PRD) + staged engineering requirements  
**Primary implementation workflow:** OpenCode  
**Initial release target:** Windows x64, in-process  
**Language baseline:** C++23  

Revision note (owner scope decision, 2026-12-18): same-address multihook and
foreign-hook interoperability (adapters, chaining, named-library detection)
were removed from product scope. VeilHook supports a single active hook per
target address per runtime instance. `HookContext` retains only
`call_original()`; there is no `call_next()` and no self-disable API (a patch
transaction must never run on a dispatching thread).

Revision note (owner API decision, 2026-12-18): Stage 5 uses a MinHook-style
raw-address `HookId` (`std::uintptr_t`) and free lifecycle functions rather than
a move-only hook handle: `EnableHook`, `DisableHook`, `RemoveHook`,
`EnableAll`, `DisableAll`, and `GetOriginal<Fn>`. Hooks are recorded in one
documented hook table per loaded VeilHook runtime instance; batch operations
are scoped to that table. There is no process-wide or cross-module guarantee.

---

## 1. Executive summary

VeilHook is a modern C++23, in-process function and execution-flow hooking library designed around explicit safety policies, strongly typed hook targets, and transactional construction/activation.

The library is intended to support multiple operating systems and CPU architectures. Development must begin with **Windows x64 only**. The design must preserve clear platform and architecture boundaries so that additional targets can be implemented incrementally after the Windows x64 implementation has passed its functional, correctness, concurrency, stress, and security-oriented acceptance criteria.

VeilHook will provide these major capabilities over its roadmap:

- Inline function hooks.
- Mid-function / instruction-site hooks.
- Hotpatch and coldpatch installation strategies.
- Software breakpoints.
- Hardware breakpoints.
- Function detours using function pointers or capturing lambdas.
- Custom machine-code generation for advanced hooks.
- Register-context callbacks with read-only and mutable typed register views.
- Explicit `Safe` and `Unsafe` construction policies.

The key product principle is:

> Prefer a documented failure over an operation whose correctness or safety cannot be established.

`Safe` is a policy with specific, testable guarantees and documented assumptions. It is not a promise that arbitrary in-process code, third-party hooks, concurrent thread creation, or hostile code can never cause a crash. `Unsafe` allows explicitly requested best-effort behavior, but it must not disable fundamental checks that prevent VeilHook from corrupting its own state or writing outside validated memory ranges.

---

## 2. Product vision

Build a reusable public C++ hooking library with a coherent API and shared internal engine rather than a collection of unrelated platform-specific patching routines.

The public API should be expressive and compact. A caller should be able to read a builder chain and understand:

1. what address or function is being intercepted;
2. how the target will be patched;
3. how execution will be redirected;
4. what kind of target callback or generated code will run;
5. when the hook is actually activated.

The internal architecture must keep decoding, relocation, code generation, memory management, patching, thread coordination, callback dispatch, register contexts, and breakpoint handling independently testable.

### 2.1 Product principles

1. **Safety policy is explicit.** Safe behavior is the default; unsafe behavior requires explicit opt-in.
2. **Build is not activation.** `.build()` prepares and validates a hook. It does not silently patch executable code or enable the hook.
3. **Strong typing first.** Function targets should be signature-checked at compile time whenever the source type provides enough information.
4. **No false portability.** Architecture-specific behavior must be represented by architecture-specific backends and capabilities.
5. **One address, one VeilHook hook.** A second VeilHook hook on the same address in the same runtime instance is refused at build with `HookAlreadyExists`; ownership is reserved from build through completed removal. There is no multihook chain or dispatcher sharing.
7. **Test each feature before adding the next.** Every stage must pass its acceptance criteria before implementation proceeds to the next stage.
8. **No silent downgrade.** If a requested safe strategy cannot be satisfied, return a structured error rather than silently switching to an unsafe strategy.

---

## 3. Goals and non-goals

### 3.1 Goals

- Provide an idiomatic C++23 public API based on a fluent builder.
- Support Windows x64 as the first complete implementation target.
- Design the architecture for later Windows x86/ARM64, Linux x86/x64/ARM64, Android ARM32/ARM64, and macOS x64/ARM64 ports.
- Support in-process hooking only.
- Support safe and unsafe hook construction policies.
- Support typed function replacement.
- Support generated machine-code targets and register-context targets.
- Define single-hook `call_original` behavior.
- Provide unit, integration, stress, fuzz, sanitizer, and benchmark infrastructure.
- Provide examples that compile and run on every supported platform/architecture combination as the roadmap expands.

### 3.2 Non-goals for the initial implementation

- Remote-process or cross-process hooking.
- Kernel-mode hooking.
- Injectors, loaders, process manipulation, or remote thread creation.
- Anti-cheat bypass, stealth, evasion, or concealment features.
- Arbitrary binary rewriting or a general-purpose JIT compiler.
- Third-party hooking library interoperability (adapters or chaining).
- Supporting every CPU instruction or every ABI in the first release.
- Supporting all target operating systems and architectures simultaneously.

---

## 4. Target platform and architecture roadmap

### 4.1 Implementation order

| Order | Operating system | Architectures | Status |
|---:|---|---|---|
| 1 | Windows | x64 | Initial development and first acceptance target |
| 2 | Windows | x86, ARM64 | Port after Windows x64 is stable |
| 3 | Linux | x86, x64, ARM64 | Port one architecture at a time |
| 4 | Android | ARM32, ARM64 | Port after Linux ARM backends and Android runtime constraints are understood |
| 5 | macOS | x64, ARM64 | Port after platform memory, code-signing, and executable-memory constraints are validated |

The order after Windows x64 is a proposed roadmap, not a requirement that every listed port ship in one release. The project owner may change the order based on test hardware, CI availability, and backend readiness.

### 4.2 Platform and architecture separation

The codebase must distinguish at least these concepts:

- `Platform`: Windows, Linux, Android, macOS.
- `Architecture`: x86, x64, ARM32, ARM64.
- `Abi` / calling convention: platform- and architecture-specific ABI details.
- `InstructionSet` / decoder backend.
- `MemoryOperations`: page query, protection changes, allocation, cache maintenance, and release.
- `ThreadCoordinator`: thread enumeration/cooperation/quiescence primitives.
- `ExceptionBackend`: platform exception or signal handling for breakpoint features.
- `CodeEmitter`: architecture-specific instruction emission.
- `RegisterContext`: architecture-specific CPU state.

Platform and architecture must not be inferred from each other. For example, ARM64 Windows and ARM64 Linux share an ISA but do not share all OS behavior.

### 4.3 Windows x64 initial support definition

The first supported configuration is:

- Windows x64 user-mode process.
- In-process operation.
- C++23 caller and library build.
- Documented Windows x64 calling convention support.
- Executable memory belonging to the current process.
- Tested MSVC toolchain first; clang-cl may be added to the initial CI matrix when stable.

The initial release must clearly list unsupported cases, including unsupported calling conventions, unsupported instruction patterns, unsupported unwind/exception cases, and any thread coordination limitations.

---

## 5. Feature scope and terminology

### 5.1 Hook target kinds

The public target factories should initially include:

| Factory | Purpose | Callback / payload |
|---|---|---|
| `CreateFunctionHook(...)` | Replace a callable function | Function pointer or compatible callable/lambda |
| `CreateCodeHook(...)` | Generate a custom code body | Architecture-aware `CodeBuilder` |
| `CreateRegisterHook(...)` | Observe or modify saved CPU state at an interception point | Read-only or mutable register/context callback |

These factories describe the *target behavior*. They are not themselves patching methods.

### 5.2 Hook mechanisms

The roadmap includes:

- **InlineHook:** intercept a function entry or declared instruction site by modifying executable code and redirecting execution.
- **MidHook:** intercept at a declared instruction boundary inside a function and expose the machine context. The continuation must resume at a well-defined original instruction boundary.
- **SoftwareBreakpoint:** use a software trap instruction and the platform exception/signal mechanism. It is a trigger mechanism, not an inline jump strategy.
- **HardwareBreakpoint:** use architecture/OS debug facilities where available. It is a trigger mechanism, not a patch strategy or jump strategy.

### 5.3 Patch strategies

- **Hotpatch:** use only when the target has a verified hotpatch-compatible layout and all required preconditions are met. It must not be treated as a generic synonym for “patch while other threads are running.”
- **Coldpatch:** conventional entry/site patching, normally requiring instruction decoding, relocation, memory protection changes, and an appropriate thread-coordination protocol.

The initial API may retain the user's preferred spellings `.patch_with_hotpatch()` and `.patch_with_cold()`. The implementation and documentation must define the exact semantics. A later alias `.patch_with_coldpatch()` may be considered, but duplicate naming should not proliferate in v1.

### 5.4 Redirect strategies

`jump_with_inline()` selects inline control-flow redirection. The design may add other redirect strategies later, but it must not conflate redirect strategies with breakpoint triggers.

Invalid combinations must be rejected at compile time where possible, and otherwise during build with a specific error. Example: a hardware-breakpoint target must not accept `.patch_with_hotpatch()` or `.jump_with_inline()` as if it were an inline detour.

---

## 6. Public API requirements

The following is the proposed API direction. It is a design contract for prototypes, not a claim that the exact C++ signatures are already implemented. OpenCode must build compile-time prototypes and tests to validate the API before committing to implementation details.

### 6.1 Builder safety policy

The public API should preserve a concise form:

```cpp
auto result = HookBuilder{}
    .source(some_address)
    .patch_with_hotpatch()
    .jump_with_inline()
    .target(CreateFunctionHook(Fn))
    .build();
```

`HookBuilder{}` must default to **Safe** behavior. Unsafe mode must require explicit opt-in, for example:

```cpp
auto result = HookBuilder{}
    .unsafe()
    .source(unsafe_address)
    .patch_with_cold()
    .jump_with_inline()
    .target(CreateCodeHook([](CodeBuilder& code) {
        // Custom architecture-specific code generation.
    }))
    .build();
```

A named factory pair such as `HookBuilder::CreateSafe()` / `HookBuilder::CreateUnsafe()` may also be offered if it improves readability, but there must be one canonical style. The default constructor must never silently select Unsafe.

### 6.2 Source typing

The API must support:

1. A typed function pointer or function reference, where the function signature can be deduced.
2. A raw address, where the caller supplies the function signature explicitly if a function target is used.
3. A raw instruction address for code/register/mid-hook targets, subject to runtime instruction-boundary validation.

Proposed examples:

```cpp
using Fn = int(*)(int, int);

// Signature can be deduced from a typed function source.
.source(SomeFunction)

// Signature must be specified when source is only a raw address.
.source<Fn>(some_address)
```

The implementation must not cast arbitrary `void*` values to callable function pointers without an explicit ABI/signature contract. Function-pointer and data-pointer conversions must be treated carefully and documented per target platform.

### 6.3 Function hook target

Function hook targets must accept:

- A compatible function pointer.
- A compatible non-capturing lambda.
- A compatible capturing lambda whose closure lifetime is owned by the hook state.
- A callback with a typed `HookContext<Fn>` parameter.

Examples:

```cpp
int SomeFnToHook(int x, int y);

int multiplier = 10;

auto result = HookBuilder{}
    .source(SomeFnToHook)
    .patch_with_hotpatch()
    .jump_with_inline()
    .target(CreateFunctionHook(
        [multiplier](int x, int y) -> int {
            return x * y * multiplier;
        }
    ))
    .build();
```

Incorrect target signatures must fail at compile time wherever the source type makes the signature knowable:

```cpp
// Must fail to compile: source has (int, int), target has (int, int, int).
.target(CreateFunctionHook([](int x, int y, int z) {
    return x * y * z;
}))
```

For raw addresses, `.source<Fn>(address)` provides the expected signature. Runtime validation still cannot prove that the address really implements the declared C++ type; the caller is responsible for supplying a truthful signature and compatible ABI.

### 6.4 HookContext and original call

Function callbacks may optionally receive `const HookContext<Fn>&`.

Proposed example:

```cpp
using Fn = int(*)(int, int);

int SomeFnToHook(int x, int y);

auto result = HookBuilder{}
    .source(SomeFnToHook)
    .patch_with_cold()
    .jump_with_inline()
    .target(CreateFunctionHook(
        [](int x, int y, const HookContext<Fn>& context) -> int {
            return context.call_original(x, y) + 1337;
        }
    ))
    .build();
```

Required semantics:

- `call_original(args...)`: invoke the original function through the trampoline, only when a valid original continuation exists.
- The library must document recursion behavior, exceptions, re-entrancy, thread safety, and whether callbacks may call other hooked functions.

Lifecycle operations (`DisableHook`/`RemoveHook`) never run on a dispatching
thread. A patch transaction requires quiescing other threads and the
coordinator refuses a caller whose return chain passes through the hooked
target (which is always the case inside a callback), so self-disable from
inside a callback is not supported: callers disable or remove from a normal
thread, and `RemoveHook` returns `ReclamationDeferred` while a callback is in
flight, to be retried after calls drain (owner decision, 2026-12-18; ADR-0008,
ADR-0012 §5).

There is no callback chain and no `call_next()`. One active VeilHook hook per target address is supported; a second hook on the same address in the same runtime instance is rejected with `HookAlreadyExists`.

Stage 5 exposes the basic original trampoline call as `GetOriginal<Fn>(id)`, returning a non-owning typed trampoline view. It follows the same trampoline-entry contract; `HookContext<Fn>::call_original()` is the callback-bound form introduced in Stage 6.

### 6.5 Generated code target

Proposed API:

```cpp
auto result = HookBuilder{}
    .unsafe()
    .source<Fn>(some_address)
    .patch_with_cold()
    .jump_with_inline()
    .target(CreateCodeHook([](CodeBuilder& code) {
        code.emit_relocated_code();
        code.mov(x86::eax, 1337);
        code.emit_jmp_to_original();
    }))
    .build();
```

Requirements:

- Prefer mutable `CodeBuilder&`, not `const CodeBuilder&`, because emission changes builder state.
- Code generation must be architecture-aware.
- `x86::` instruction helpers must only be available for compatible x86/x64 builders.
- The API must define whether `emit_relocated_code()` emits the displaced instruction block or a call to a trampoline; it must not be ambiguous.
- `emit_jmp_to_original()` must use a continuation computed from decoded instruction boundaries, not a caller-calculated `source + guessed_stolen_size` expression.
- The builder must validate that generated code has a valid exit/continuation strategy.
- The code generator must declare or infer register clobbers, stack effects, flags effects, calling convention requirements, and any ABI/unwind implications that the backend can validate.
- Invalid code generation must fail build before the target patch is committed.

`ret()` followed by `emit_jmp_to_original()` is invalid/unreachable ordering and must be caught by code-builder validation where possible or documented as a caller error in low-level unsafe code. The builder should encourage explicit terminal operations.

### 6.6 Register-context target

Proposed API forms:

```cpp
// Read-only full context.
.target(CreateRegisterHook([](const Reg& reg) {
    capture_some_value(reg.rax);
}))

// Mutable full context.
.target(CreateRegisterHook([](Reg& reg) {
    reg.rax = 1337;
}))

// Selected typed registers; individual constness controls mutability.
.target(CreateRegisterHook([](
    RegRax& rax,
    const RegRCX& rcx
) {
    rax = 1337;
    capture_some_value(rcx);
}))
```

Requirements:

- Read-only callbacks must not be able to modify the saved context through the public type system.
- Mutable callbacks may modify only registers represented as mutable.
- Typed register objects are views/proxies over a saved CPU context; they are not direct references to live physical registers.
- Changes are applied when the saved context is restored, subject to the backend's documented context semantics.
- Register names must be architecture-specific. `RAX`/`RCX` are not valid abstractions for ARM64.
- The callback signature must be inspected at compile time to derive which register views are requested when feasible.
- Architecture-specific aliases must not leak into generic code paths.
- The API must define the availability of general-purpose registers, flags, instruction pointer, stack pointer, SIMD/vector registers, and floating-point state. Features not implemented on a target must return an explicit unsupported-capability error.

A generic `CpuContextView` / `CpuContext` may be offered in addition to typed `RegRax`-style views. The internal implementation must be based on a canonical architecture-specific context structure, not a collection of unrelated wrapper objects.

### 6.7 Hook identity and lifecycle

`.build()` returns `Result<HookId>` (`std::expected<HookId, Error>`), carrying either a `HookId` or a structured error. A `HookId` is the target address as a plain integer (`std::uintptr_t`); `0` is invalid. It identifies the hook registration in the current runtime instance and carries no generation tag. On Windows x64, converting a function pointer to this address type is a documented platform convention; callers must not assume that conversion is portable beyond the documented ABI contract.

Proposed usage:

```cpp
using AddFn = int (*)(int, int);

int Add(int x, int y) { return x + y; }

auto result = HookBuilder{}
    .source(Add)
    .patch_with_cold()
    .jump_with_inline()
    .target(CreateFunctionHook(
        [](int x, int y) -> int { return x * y; }))
    .build();

if (!result)
    return handle_error(result.error());

const HookId id = *result;

if (auto status = EnableHook(id); !status)
    return handle_error(status.error());

auto original = GetOriginal<AddFn>(id);
const int value = original(10, 20);
```

Required lifecycle and batch API:

```cpp
using HookId = std::uintptr_t;

EnableHook(HookId);       // Result<void>
DisableHook(HookId);      // Result<void>
RemoveHook(HookId);       // Result<void>
EnableAll();              // Result<void>
DisableAll();             // Result<void>
GetOriginal<Fn>(HookId);  // non-owning typed trampoline view
```

Lifecycle semantics:

- `build()`: validate and prepare resources and atomically register a disabled hook entry under `HookId` in the current runtime instance's hook table; do not modify target execution flow. A second build for the same target address in the same runtime instance fails with `HookAlreadyExists`, even while the existing hook is prepared or disabled. Build-time registration is an ownership reservation, not published active dispatch state.
- `EnableHook(id)`: run the patch/activation transaction and publish active dispatch state only after verification. On a verified rollback the pending reservation is released; on an indeterminate outcome ownership is retained/quarantined and must not be silently released. Use structured errors for unknown, removed, invalid, or already-enabled IDs.
- `DisableHook(id)`: stop new dispatches and restore/disable the interception according to the backend contract. It retains target ownership and resources that may be needed for re-enablement, and must not free resources still reachable by in-flight threads.
- `RemoveHook(id)`: request full removal and resource reclamation. Ownership is released only when the reclamation contract in ADR-0008 is satisfied. It may fail or report `ReclamationDeferred`; while reclamation is deferred the ID remains owned and must not be reused. There is no `RemoveAll` in this API.
- `EnableAll()` / `DisableAll()`: operate on registered hooks in the current runtime instance's hook table in deterministic order. Each hook's transaction is independent; operations are not atomic. They attempt all hooks, keep prior successful changes applied, return the first structured error, and stop immediately if an outcome is indeterminate (`RollbackFailed` / `TargetStateIndeterminate`). `DisableAll()` does not release ownership or reclaim resources.
- `GetOriginal<Fn>(id)`: return a non-owning typed view of the trampoline entry for the registered hook, invoking the relocated original instructions and mandatory continuation. It is valid only while the hook remains registered and does not extend lifetime. The caller supplies the signature/ABI contract. Exact invalid-ID error handling and whether the view is callable while prepared or disabled remain open.
- There is no RAII hook handle or hook destructor. Scope exit does not remove a hook; callers must call `RemoveHook(id)` for prepared, enabled, or disabled hooks they created, including before unloading code that contains a hooked target.
- Lifecycle functions never silently release resources that may still be executing. Deferred reclamation is reported through `Result`, not hidden.
- `HookId` has no generation tag. After `RemoveHook(id)` completes and the same address is hooked again, an old ID value refers to the new hook. Callers must not reuse stale IDs; stale-ID/ABA behavior is a documented caller responsibility.
- Concurrent lifecycle calls for the same hook are serialized by the runtime instance's hook table; only one build/enable transaction may own a target address.

### 6.8 Breakpoint builder API

Software and hardware breakpoints must not be modelled as `.jump_with_*()` variants.

Proposed separate builder surface:

```cpp
auto bp = BreakpointBuilder{}
    .source(instruction_address)
    .trigger_with_software_breakpoint()
    .target(CreateRegisterHook([](const CpuContextView& context) {
        inspect(context);
    }))
    .build();
```

```cpp
auto bp = BreakpointBuilder{}
    .source(instruction_address)
    .trigger_with_hardware_breakpoint()
    .breakpoint_type(BreakpointType::Execute)
    .thread_scope(ThreadScope::CurrentThread)
    .target(CreateRegisterHook([](const CpuContextView& context) {
        inspect(context);
    }))
    .build();
```

The public API may later unify `HookBuilder` and `BreakpointBuilder` behind shared internal concepts, but invalid patch/trigger combinations must be unrepresentable or rejected.

Breakpoint requirements:

- Software breakpoint implementation must define trap handling, instruction-pointer semantics, original instruction execution, restoration, and interaction with other exception handlers.
- Hardware breakpoint implementation must define supported breakpoint types, sizes, thread scope, slot/resource limits, and context delivery behavior per architecture/OS.
- Thread-scoped hardware breakpoints must not be presented as process-wide unless the implementation explicitly manages all relevant threads and thread creation.
- Unsupported breakpoint modes must produce structured errors.

---

## 7. Safety model

### 7.1 Meaning of Safe

Safe mode is the default policy. It must perform all checks that VeilHook can reasonably perform and must refuse an operation if a required safety condition cannot be established.

Safe mode is not a security boundary against malicious code executing in the same process. It cannot guarantee that arbitrary third-party code will not modify the same memory, or that the process will never crash for unrelated reasons.

### 7.2 Safe-mode requirements

Before activation, Safe mode must validate, as applicable:

1. Source address is non-null, mapped, and belongs to the current process address space.
2. Required memory is readable/executable and its protection can be changed/restored under the platform policy.
3. Source bytes can be safely read without crossing an invalid or unmapped region.
4. The decoder recognizes all instructions in the displaced region.
5. The patch length ends on a valid instruction boundary.
6. Relative branches, RIP-relative addressing, PC-relative loads, and other relocatable instructions are correctly handled or rejected.
7. The trampoline/relay is allocated within required reachability constraints, or an explicitly supported far-transfer sequence is selected.
8. The selected patch strategy is valid for the target layout.
9. The target callback signature and ABI contract are compatible where statically knowable.
10. Required thread coordination can be completed according to the selected Safe policy.
11. The target does not already contain an unexpected third-party patch. Safe mode rejects such a target during generic build validation (for example, PatchStrategyUnavailable or PatchVerificationFailed); there is no adapter or chaining path.
12. Memory protection and instruction-cache state can be restored/flushed as required by the platform.
13. All resources needed for activation are prepared before the target bytes are modified.
14. Failure paths restore the prior target state and release uncommitted resources.

If a safety requirement cannot be established, return a specific error. Do not silently fall back to Unsafe.

### 7.3 Unsafe-mode requirements

Unsafe mode is an explicit escape hatch for advanced users. It may permit:

- Raw address sources with caller-supplied type/ABI assumptions.
- Custom generated code with reduced semantic validation.
- Selected patching methods that cannot satisfy all Safe guarantees.

Unsafe mode must still enforce fundamental implementation integrity:

- Validate all internal buffer sizes and allocation bounds.
- Never write outside the requested/validated patch range.
- Never treat an invalid internal state as valid.
- Avoid double-free, use-after-free, and internal registry corruption.
- Preserve structured errors for failures the library can detect.
- Clearly document which checks are bypassed by each unsafe option.

A single `.unsafe()` switch must not become an excuse for globally disabling all validation. Where practical, expose narrowly scoped unsafe options rather than one unrestricted “do anything” mode.

### 7.4 Transactional patching

Patch activation must be treated as a transaction:

1. Prepare all resources and generated code.
2. Read and snapshot the bytes/protection state required by the patch.
3. Coordinate relevant threads according to the backend policy.
4. Revalidate the target bytes immediately before commit to detect external modifications.
5. Apply the patch using the platform-specific write strategy.
6. Perform required instruction-cache maintenance.
7. Verify the committed bytes and protections.
8. Publish the single-hook ownership registry state consistently.
9. Resume/release coordinated threads.
10. On failure, restore the original bytes/protections and registry state where possible; report rollback failure distinctly.

A patch operation that can leave partially modified executable code must not report ordinary success. If rollback itself fails, return a fatal/indeterminate-state error and preserve diagnostic information.

### 7.5 Thread-safety and quiescence limits

Inline patching is difficult when other threads may execute the target concurrently. Safe mode must use a documented, platform-specific coordination strategy and must reject cases where that strategy cannot establish its required conditions.

The Windows x64 implementation must investigate and test:

- Enumeration and coordination of relevant process threads.
- Threads executing inside the patch/trampoline ranges.
- Instruction pointer inspection and safe retry/defer behavior.
- Thread creation races and limitations of enumerating a changing thread set.
- Deadlock risks when the caller is itself executing inside the target or holds locks needed by suspended threads.
- Nested/re-entrant hook operations.
- Callback activation/deactivation while other callbacks are running.

Do not claim universal stop-the-world safety without proving how thread creation, thread exit, loader activity, and thread instruction pointers are handled. The PRD requires documented assumptions and negative tests, not an unsupported blanket guarantee.

### 7.6 Memory reclamation

Disabling a hook and reclaiming its trampoline are separate concerns.

The implementation must use a safe lifetime strategy such as reference-counted dispatch state, epochs, hazard-style tracking, quiescent-state tracking, or another justified mechanism. The selected approach must be documented and stress-tested.

No trampoline, relay, callback closure, hook record, or generated code may be freed while any in-flight execution can still reach it.

---

## 8. Single-hook dispatch requirements

### 8.1 One registered hook owner per address

VeilHook supports a single registered hook owner per target address per runtime
instance. The first hook to reserve an address owns it from `build()` through
completed removal; a second build at the same address in the same runtime
instance is refused with `HookAlreadyExists` even if the first hook is only
prepared or disabled. The owner installs the patch on enable; a second hook
must never overwrite the existing patch.

Required cases:

- Multiple threads calling the same hooked function.
- Re-entrant calls into the same hooked function.
- A callback calling `call_original()`.
- One callback that wants to stop receiving dispatches (the caller disables from a normal thread after the callback returns).
- A hook being disabled or removed while other threads are calling it.

There is no callback chain, no `call_next()`, no ordering/priority model, and
no multiple-manager sharing claim.

### 8.2 Runtime-instance hook table and library copies

VeilHook maintains one documented hook table per loaded VeilHook runtime
instance (one per loaded library instance/module). `EnableAll()` and
`DisableAll()` operate only on hooks registered in that table.

Independent static copies of VeilHook in one process are separate runtime
instances and cannot coordinate hook ownership. Separate loaded modules also do
not share a table unless they use the same loaded library instance. Safe mode
must document these limitations and must not claim process-wide or cross-copy
duplicate detection, ownership coordination, or batch coverage it cannot
perform. Byte revalidation can detect some conflicting target modifications,
but it is not a substitute for shared ownership coordination.

### 8.3 Dispatch performance

Dispatch should minimize overhead, but correctness and reclamation safety take
priority. Benchmark at least:

- No hook baseline.
- One disabled/prepared hook.
- One active hook.
- `call_original()` bypass.
- Multi-threaded contention.

No performance target may be advertised until measured on documented hardware/compiler/build settings.

---

## 9. Foreign modifications (out of scope)

Foreign-hook interoperability is out of scope (owner decision, 2026-12-18;
ADR-0009 rejected). VeilHook provides no MinHook/PolyHook adapters, no
named-library detection, no foreign-hook chaining, and no capability bits or
error codes for interoperability.

Safe mode must still refuse a target that already contains an unexpected or
third-party patch during generic build validation (§7.2). A target whose bytes
change between build and enable is rejected by mandatory revalidation
(`PatchTargetModified`). VeilHook must not infer a foreign trampoline from
bytes and treat it as a continuation.

---

## 10. Architecture and internal module requirements

The implementation should use a layered architecture with narrow interfaces. This is a starting proposal; OpenCode must produce ADRs for major choices before implementing cross-cutting infrastructure.

### 10.1 Suggested public include layout

```text
include/VeilHook/
  VeilHook.hpp
  HookBuilder.hpp
  Hook.hpp
  HookContext.hpp
  HookError.hpp
  FunctionHook.hpp
  CodeHook.hpp
  RegisterHook.hpp
  BreakpointBuilder.hpp
  CpuContext.hpp
  Register.hpp
  CodeBuilder.hpp
  Options.hpp
  Version.hpp
```

The final layout may be refined, but public headers must remain intentionally curated. Internal implementation headers must not become accidental API.

### 10.2 Suggested internal module layout

```text
src/
  common/
  core/
    hook_registry/
    lifecycle/
    transaction/
    error/
  memory/
  instruction/
    decoder/
    relocation/
  codegen/
  patch/
  trampoline/
  synchronization/
  context/
  breakpoint/
  platform/
    windows/
      x64/
```

### 10.3 Required internal boundaries

- Core must not directly call Win32 APIs.
- Decoder and relocation must not own platform memory protection policy.
- Code generation must not directly modify target memory.
- Patch engine must not interpret user callback signatures.
- The single-hook ownership registry must not depend on a specific instruction decoder.
- Platform backends must implement explicit interfaces and declare capabilities.
- Unsupported platform/architecture functionality must return capability errors rather than compile placeholder code that appears implemented.

### 10.4 Dependency strategy

Proposed initial stack:

| Component | Proposed choice | Notes |
|---|---|---|
| Language | C++23 | Required baseline |
| Build | CMake | Presets and target-based configuration |
| Dependency manager | CMake FetchContent + validated repository-local sources | Pinned immutable revisions and SHA-256 verified archives; no external package manager |
| x86/x64 decoder | Zydis | x86/x64 decoding only; not an ARM decoder |
| Code generation | AsmJit | Current project documentation lists X86, X86_64, and AArch64 backends; verify exact version and API before adoption |
| Tests | Snitch | Small C++ test framework; evaluate current capabilities during foundation stage |
| CI | GitHub Actions | Windows x64 first; expand by supported matrix |

Important architecture constraint: Zydis must be behind a decoder interface. ARM32/ARM64 require a separate decoder backend or another library that supports those instruction sets. Do not create an abstraction that assumes Zydis handles every architecture.

AsmJit currently documents X86, X86_64, and AArch64 support. ARM32 code generation remains a separate decision and must be researched/prototyped before the Android ARM32 milestone.

### 10.5 Error model

Use `std::expected` where appropriate, with a project-owned error type. Errors should be actionable and stable enough for callers to handle.

Initial error categories should include:

- Invalid source.
- Unsupported platform/architecture.
- Unsupported hook/patch combination.
- Invalid instruction boundary.
- Decode failure.
- Relocation failure.
- Trampoline allocation failure.
- Jump range failure.
- Memory protection failure.
- Thread coordination failure.
- Signature/ABI contract unavailable.
- Callback/code generation validation failure.
- Activation transaction failure.
- Rollback failure / target state indeterminate.
- Hook already enabled/disabled/removed.
- Resource still in use / reclamation deferred.

The error type should include a stable enum/code, optional platform error code, and useful diagnostic context. Avoid using error message strings as the only machine-readable interface.

---

## 11. Development workflow for OpenCode

OpenCode must implement VeilHook incrementally. It must not attempt to implement all hook types in one large change.

### 11.1 Required workflow for every stage

For each stage:

1. Read the PRD and relevant ADRs.
2. Inspect the existing repository and current implementation state.
3. Propose a narrowly scoped implementation plan.
4. Add or update tests before/alongside implementation.
5. Implement only the current stage.
6. Build with the required compiler/configuration.
7. Run unit tests.
8. Run integration tests relevant to the stage.
9. Run stress tests where the stage changes concurrency/lifecycle/patching.
10. Run sanitizers/static analysis available for the target.
11. Review public API compatibility and error behavior.
12. Produce a concise stage report with commands, results, known gaps, and evidence.
13. Do not start the next stage until acceptance criteria pass or the owner explicitly accepts a documented exception.

### 11.2 OpenCode must not

- Generate the entire library in one pass.
- Add a feature merely because its API has been sketched.
- claim a platform is supported because it compiles with stub implementations.
- silently downgrade Safe to Unsafe.
- swallow errors or replace them with `bool` where callers need actionable diagnostics.
- catch and ignore callback exceptions without a documented policy.
- free executable memory while in-flight execution may still reference it.
- use undisclosed process-global state or claim process-wide/cross-module hook ownership or batch coverage beyond the documented runtime-instance hook table (PRD §8.2).
- infer a trampoline from bytes and label it safe without evidence.
- implement architecture-specific instructions in generic core code.
- add large dependencies without documenting why they are required.
- modify unrelated modules while implementing a feature stage.

### 11.3 Required repository documents

OpenCode should maintain:

```text
docs/
  PRD.md
  architecture/
    overview.md
    public-api.md
    safety-model.md
    platform-abstraction.md
    instruction-relocation.md
    testing-strategy.md
  adr/
    0001-cpp-standard-and-toolchain.md
    0002-error-model.md
    0003-memory-abstraction.md
    0004-decoder-and-relocator.md
    0005-patch-transaction.md
    0006-thread-coordination.md
    0007-hook-registry-and-dispatch.md (Rejected)
    0008-callback-lifetime-and-reclamation.md
    0009-foreign-hook-adapters.md (Rejected)
    0010-breakpoint-architecture.md
    0012-single-hook-ownership.md
  implementation/
    roadmap.md
    stage-reports/
```

ADRs must use statuses such as Proposed, Accepted, Rejected, and Superseded. OpenCode must not turn an unapproved proposal into an accepted owner decision.

---

## 12. Staged implementation roadmap

The sequence below is mandatory as a default. The owner may approve reordering after reviewing dependencies and evidence.

### Stage 0 — Repository and engineering foundation

**Scope**
- CMake project, C++23 configuration, pinned dependency resolution.
- Compiler/platform/architecture detection.
- Public export macros and versioning.
- Warning policy, formatting, static analysis, sanitizer options.
- Snitch test setup.
- CI for Windows x64.
- Error/result foundation.
- Platform capability model.

**Tests**
- Compile tests for supported compiler configurations.
- Header self-containment tests.
- Export/import tests if shared-library build is supported.
- Error/result unit tests.
- Platform/architecture detection tests.

**Acceptance criteria**
- Clean configure/build/test on Windows x64.
- No hook patching code yet.
- Public headers compile independently.
- CI reproduces the local build.
- Unsupported platforms fail clearly rather than pretending to be supported.

### Stage 1 — Memory and executable allocation primitives

**Scope**
- Query memory regions.
- Read/write validation.
- Page protection changes and restoration.
- Executable allocation/free abstraction.
- Near-allocation API for x64 branch reachability where needed.
- Instruction-cache maintenance abstraction.
- RAII wrappers for owned allocations/protection changes.

**Tests**
- Region boundary tests.
- Invalid/unmapped address tests.
- Protection restoration tests.
- Allocation alignment and near-range tests.
- Allocation failure injection.
- Repeated allocation/free stress tests.

**Acceptance criteria**
- All memory operations are behind platform interfaces.
- No patching or hook dispatch yet.
- Failure paths restore prior protection where possible.
- Leak and ownership tests pass.

### Stage 2 — x64 instruction decoding and analysis

**Scope**
- Zydis-backed x64 decoder adapter.
- Instruction length and operand metadata.
- Branch/call classification.
- RIP-relative operand detection.
- Instruction boundary analysis.
- Unsupported instruction classification.

**Tests**
- Curated instruction corpus.
- Prefix/REX/VEX/EVEX coverage as applicable to chosen decoder version.
- Relative branch/call cases.
- RIP-relative memory operands.
- Truncated/invalid byte streams.
- Fuzz tests for decoder input handling.

**Acceptance criteria**
- Decoder returns structured results and never reads beyond supplied buffer bounds.
- Decoder is isolated behind an architecture-independent interface.
- Unsupported instructions are explicit, not silently copied.

### Stage 3 — x64 relocation and trampoline construction

**Scope**
- Relocate supported displaced instructions.
- Rewrite relative branches/calls where required.
- Rewrite RIP-relative memory references where supported.
- Handle internal branches within the displaced block.
- Append correct continuation transfer.
- Allocate trampoline/relay memory under reachability constraints.
- Validate generated code before publication.

**Tests**
- Byte-by-byte unit tests for relocated encodings.
- Near/far target cases.
- Internal and external branch cases.
- RIP-relative load/store cases.
- Relocation failure cases.
- Execute trampoline tests on controlled test functions.
- Differential tests against a trusted decoder/disassembler where practical.
- Fuzz relocation input with bounded buffers.

**Acceptance criteria**
- Relocation either emits a validated trampoline or a precise failure.
- No unknown instruction is copied as if relocation were safe.
- Trampoline allocation and lifetime are tested independently from patch activation.

### Stage 4 — Patch transaction and thread coordination prototype

**Scope**
- Patch plan representation.
- Snapshot and revalidation.
- Thread coordination design for Windows x64.
- Safe patch commit and rollback.
- Instruction cache maintenance.
- Target bytes verification.
- Failure injection points for each transaction phase.

**Tests**
- Concurrent calls during enable/disable.
- Threads whose instruction pointers are in or near patch/trampoline ranges.
- Thread creation/exit races.
- Caller executing within target during enable/disable.
- Rollback after each injected failure.
- External byte modification between build and enable.
- Deadlock and timeout tests.

**Acceptance criteria**
- Safety assumptions are written down and reviewed.
- Safe mode rejects conditions that cannot be coordinated.
- Rollback outcomes are distinguishable, including indeterminate state.
- Do not proceed to public inline hook release until this stage has convincing evidence.

### Stage 5 — First Safe Inline Function Hook

**Scope**
- `HookBuilder` minimal implementation.
- Typed function source.
- `CreateFunctionHook` with function pointer and non-capturing callable.
- Coldpatch + inline jump only initially.
- `HookId` (`std::uintptr_t`) and documented runtime-instance hook table.
- Build prepares a disabled hook entry and returns `Result<HookId>` without activation; same-address duplicates fail with `HookAlreadyExists`.
- `EnableHook`/`DisableHook`/`RemoveHook` lifecycle and deterministic `EnableAll`/`DisableAll` batch operations.
- `GetOriginal<Fn>(id)` typed trampoline view and basic original trampoline call.

**Tests**
- Return values and parameter forwarding.
- Multiple signatures supported by prototype.
- Error paths for invalid source and unsupported prologue.
- Repeated enable/disable/remove cycles.
- In-flight call while disabling.
- Concurrent callers.
- Callback re-entrancy.
- Lifetime and reclamation stress tests.
- Duplicate same-address build rejection with `HookAlreadyExists`, including prepared and disabled owners retaining reservation.
- `EnableAll`/`DisableAll` deterministic order, prior successful changes preserved, first-error return, and immediate stop on indeterminate outcome.
- Stale `HookId` and remove/rebuild ABA behavior documented and tested.
- `GetOriginal<Fn>(id)` invokes the trampoline entry (relocated instructions plus continuation).

**Acceptance criteria**
- One Safe inline function hook works on Windows x64 for the explicitly supported ABI/instruction subset.
- No hook activation occurs during build.
- A same-address second build in the same runtime instance is refused with `HookAlreadyExists` and never overwrites the existing owner.
- HookId lifecycle, batch semantics, and removal/reclamation do not release resources still in use.
- Stale-ID/ABA behavior and runtime-instance hook-table scope are documented.
- Unsupported cases fail safely.

### Stage 6 — Capturing lambda, HookContext, and single-hook callback lifetime

**Scope**
- Capturing lambda ownership.
- `HookContext<Fn>` with `call_original()` (no `call_next()`; no chains).
- In-flight callback and trampoline lifetime across the callback-bound paths. There is no self-disable API: lifecycle transactions never run on a dispatching thread (owner decision, 2026-12-18).

**Tests**
- Captured state lifetime after builder scope ends.
- Move-only callable support decision and tests (or explicitly document unsupported callables).
- Single-hook `call_original()` bypass.
- Enable/disable during concurrent calls (from a normal thread).
- `RemoveHook` during a callback returns `ReclamationDeferred`; retried after calls drain, removal completes.
- Recursive calls.
- Duplicate same-address rejection during concurrent callback/lifecycle stress.
- High-contention stress test with randomized enable/disable/call operations.

**Acceptance criteria**
- Duplicate same-address rejection holds under concurrent callback/lifecycle stress and never overwrites the existing patch.
- Original-call semantics are deterministic for the single hook.
- In-flight callbacks retain valid callback and trampoline state.
- All single-hook stress tests pass under available race/sanitizer tooling.

### Stage 7 — Safe hotpatch strategy

**Scope**
- Detect and validate documented hotpatch-compatible layouts for the supported Windows x64 target set.
- Implement hotpatch transaction strategy only for proven layouts.
- Keep coldpatch as an independent path.

**Tests**
- Valid hotpatch layout.
- Invalid or partially matching layout.
- Module boundary and page boundary conditions.
- Concurrent enable/disable.
- Rollback/failure injection.

**Acceptance criteria**
- Hotpatch is never selected for an unverified layout.
- `patch_with_hotpatch()` fails clearly when preconditions are absent.
- No silent fallback to coldpatch unless the user explicitly requested Automatic strategy and the fallback is still within the selected safety policy.

### Stage 8 — CodeHook and CodeBuilder x64

**Scope**
- `CreateCodeHook`.
- Mutable x64 `CodeBuilder` facade.
- AsmJit x64 backend integration.
- Relocated-code emission.
- Continuation emission.
- Basic code validation and terminal-flow model.

**Tests**
- Exact emitted bytes for supported snippets.
- Execution tests for controlled generated code.
- Register/stack/flags preservation tests.
- Invalid terminal-flow tests.
- Relocation and continuation correctness.
- Allocation and cache maintenance failures.

**Acceptance criteria**
- Generated code can be validated and executed for the documented subset.
- User code cannot cause the engine to commit a patch before code generation/validation succeeds.
- Advanced custom code remains explicitly unsafe unless its ABI and clobber contract can be validated.

### Stage 9 — RegisterHook and initial MidHook

**Scope**
- x64 saved-context representation.
- `CreateRegisterHook` read-only and mutable variants.
- Typed register views for selected x64 GPRs.
- Explicit instruction-site / mid-hook mode.
- Resume semantics for the original instruction stream.

**Tests**
- Read-only type constraints.
- Mutable register writeback.
- Individual register proxy access.
- All documented GPRs and flags.
- Register preservation across callback.
- Stack alignment and ABI compliance.
- Fault/exception behavior.
- Multiple threads and nested context callbacks.

**Acceptance criteria**
- Register views map to saved context, not live register references.
- Read-only callbacks cannot mutate via public types.
- Mutable changes are restored correctly.
- MidHook resumes at the correct instruction boundary.
- Unsupported context components are explicit.

### Stage 10 — Software breakpoint

**Scope**
- Windows x64 software breakpoint trigger.
- Exception/VEH integration policy.
- Original instruction handling and resume.
- Safe registration/removal and handler lifetime.

**Tests**
- Single and multiple breakpoint sites.
- Concurrent hits.
- Handler order/coexistence tests where feasible.
- Removal while breakpoint is in flight.
- Original instruction execution correctness.
- Exception recursion and unrelated exception pass-through.

**Acceptance criteria**
- Breakpoint callback runs with documented context.
- Unrelated exceptions are not swallowed.
- Site removal does not free state still referenced by in-flight exception handling.

### Stage 11 — Hardware breakpoint

**Scope**
- Windows x64 supported debug-register breakpoint types.
- Per-thread management and documented scope.
- Resource/slot allocation policy.
- Thread registration policy for process-wide behavior, if implemented.

**Tests**
- Execute/read/write cases supported by backend.
- Slot exhaustion.
- Per-thread behavior.
- Thread creation and exit.
- Multiple breakpoints on one thread.
- Removal while a breakpoint is in flight.

**Acceptance criteria**
- Only hardware modes supported by the target OS/architecture are exposed.
- Thread scope is explicit.
- Resource exhaustion returns a useful error.
- No claim of process-wide coverage unless new threads are correctly handled.

### Stage 12 — Withdrawn (foreign-hook interoperability removed)

Removed by owner decision on 2026-12-18 (ADR-0009 rejected). No foreign-hook
detection framework, MinHook/PolyHook adapters, chaining, capability levels,
version matrix, or Unsafe foreign continuation will be implemented. Generic
rejection of pre-existing/unexpected target patches is part of Stage 5 build
validation and Stage 4 transaction revalidation. Stage numbers after this
stage are unchanged.

### Stage 13 — Hardening and Windows x64 first release

**Scope**
- Full test suite stabilization.
- Stress/fuzz testing.
- Static analysis and supported sanitizers.
- Benchmarks.
- Documentation and examples.
- ABI/API review.
- Versioning and release packaging.

**Acceptance criteria**
- All prior stage acceptance criteria pass.
- No known critical memory safety, race, or lifecycle defect remains open.
- Unsupported cases are documented.
- Examples compile and run in CI.
- CI artifacts identify compiler, OS, architecture, build type, and test results.
- A release-readiness report is reviewed before tagging v1.0.

### Later port stages

After Windows x64 passes release criteria, port one target at a time:

1. Windows x86.
2. Windows ARM64.
3. Linux x64.
4. Linux x86.
5. Linux ARM64.
6. Android ARM64.
7. Android ARM32.
8. macOS x64.
9. macOS ARM64.

The exact order may be revised. Each port must repeat the relevant decoder, relocation, memory, thread, breakpoint, ABI, CI, integration, and stress-test work. Shared API compatibility alone does not count as platform support.

---

## 13. Testing and quality strategy

### 13.1 Test layers

- **Compile-time tests:** signature checks, invalid combinations, constness, architecture/register constraints, builder state constraints.
- **Unit tests:** decoder, relocation, patch planning, register views, errors, memory-region calculations, ordering.
- **Integration tests:** executable test functions, trampolines, hook activation, original calls, breakpoints.
- **Stress tests:** multithreaded calls, concurrent lifecycle operations, repeated install/remove, resource exhaustion.
- **Fuzz tests:** decoder input, relocation planning, code-builder state validation.
- **Failure-injection tests:** allocator failures, protection failures, thread coordination failures, partial write/rollback paths.
- **Sanitizer/static analysis:** use the tools available for the compiler/platform; document platform limitations rather than claiming universal sanitizer coverage.
- **Benchmarks:** baseline versus each hook mode.

### 13.2 Required stress-test scenarios

At minimum:

1. Many threads repeatedly call one hooked function while hooks are enabled/disabled.
2. Several threads repeatedly call a function while hooks are added/removed from other threads.
3. Callback active while another thread disables/removes the hook (removal deferred until calls drain).
4. Recursive function calls through the hook.
6. Repeated build/enable/disable/remove cycles.
7. Resource exhaustion during trampoline allocation.
8. Target bytes changed by an external actor between build and enable.
9. Thread exits during coordination.
10. Callback closure destruction while calls are in flight.
11. Pre-existing unexpected target patch rejected during build.
12. Rollback failure injection.

### 13.3 Test determinism

- Tests must avoid depending on undocumented OS scheduling behavior.
- Stress tests should have bounded runtime, reproducible seeds where randomization is used, and useful failure diagnostics.
- A failing stress seed must be recordable/replayable where practical.
- Do not mark flaky tests as passed by retrying indefinitely.
- Every test must clean up hooks and executable allocations, including on assertion failure.

### 13.4 Benchmark reporting

Every benchmark report must state:

- CPU model and architecture.
- OS/build version.
- Compiler and version.
- Build mode and optimization settings.
- Hook configuration.
- Measurement method and iteration count.
- Baseline and variance/summary statistics.

---

## 14. Documentation and examples

The first Windows x64 milestone must provide at least:

1. Basic function replacement.
2. Capturing lambda replacement.
3. Function hook using `HookContext` and original call.
4. `call_original()` bypass example.
5. Safe build failure handling.
6. Explicit Unsafe custom code example.
7. Register-context inspection and modification example once that feature is implemented.
8. Hook enable/disable/remove lifecycle and batch example.

Examples must not show an unsupported feature as if it were already available. Code examples in documentation must be compiled in CI whenever practical.

---

## 15. Definition of done

A feature is done only when all applicable conditions are met:

- Public API is reviewed and documented.
- Compile-time constraints have tests.
- Runtime behavior has unit/integration tests.
- Error and rollback paths have tests.
- Concurrency/lifetime implications are documented.
- Relevant stress tests pass.
- Supported platform/architecture limitations are explicit.
- No unsupported case is silently treated as supported.
- CMake/CI configuration builds and executes the feature tests.
- OpenCode produces a stage report with commands and actual results.
- The owner accepts the stage or approves a documented exception.

A source file compiling is not sufficient evidence that a hook feature is implemented.

---

## 16. Open decisions requiring prototype evidence

These are intentionally not silently resolved by this PRD:

1. **Thread coordination strategy:** exact Windows x64 protocol and guarantees under concurrent thread creation.
2. **Hotpatch semantics:** exact layouts and target classes supported by the first implementation.
3. **Runtime-instance hook table and independent static copies:** internal representation and synchronization of the per-runtime hook table, and documentation that cross-copy duplicate-hook and batch coordination are not claimed.
5. **Callback exception policy:** whether exceptions are forbidden across detour boundaries, caught and translated, or terminate/propagate under a documented restriction. The initial recommendation is that exceptions must not unwind through generated assembly/foreign ABI boundaries.
6. **Move-only callable support:** decide whether `CreateFunctionHook` supports move-only closures in v1 and test lifetime semantics.
7. **CodeBuilder safety:** define the minimum verifiable contract for Safe generated code; advanced arbitrary code should remain Unsafe until proven.
8. **Register context coverage:** decide GPR, flags, SIMD, floating-point, and debug state coverage for each backend.
9. **Breakpoint handler ownership:** define coexistence rules with application-installed exception handlers and other breakpoint libraries.
10. **ARM32 code generation:** select and test a backend before Android ARM32 is scheduled.
11. **License:** confirm the project license and compatibility of all selected dependencies before public release.
12. **Stage 5 HookId API edge semantics:** exact `ErrorCode` mapping and result shape for invalid, removed, or stale IDs; whether `GetOriginal<Fn>` returns a checked result; treatment of hooks already in the requested state during `EnableAll`/`DisableAll`; how batch callers identify the failing `HookId` in the existing `Error` shape; callable states for a typed trampoline view; and completion/retry reporting for deferred reclamation. `HookId` has no generation tag; stale-ID/ABA behavior is caller responsibility.

Each decision must have an ADR or a recorded owner decision. Prototype evidence should include tests or measured behavior, not only an agent's opinion.

---

## 17. Initial acceptance summary for Windows x64

The first public Windows x64 release should not be declared complete until at least the following are true:

- Safe-by-default builder works.
- One Safe coldpatch inline function hook works for a documented instruction/ABI subset.
- Capturing lambda lifetime is correct.
- Typed signature mismatch is rejected at compile time for typed sources.
- Build prepares without activating.
- Enable/disable/remove lifecycle, deterministic batch operations, and runtime-instance hook-table scope are correct under documented concurrency assumptions.
- `HookId` stale/removed/ABA behavior is documented and tested.
- Original trampoline calls work for tested prologues.
- `call_original()` has tested single-hook semantics.
- Self-disable does not deadlock or reclaim active state prematurely.
- Patch transactions and failure/rollback paths are tested.
- Pre-existing/unexpected target patches are rejected in Safe mode.
- Unsafe mode is explicitly opt-in and still preserves internal integrity checks.
- Stress tests cover concurrent calls, attach/detach, recursion, and reclamation.
- Generated code, register hooks, breakpoints, and hotpatch are only advertised as supported after their own stages pass.
- Documentation contains actual supported capability matrices and known limitations.

---

## 18. Instructions to OpenCode

Use this PRD as the product-level source of truth. Begin with **Stage 0 only**.

Before implementation:

1. Inspect the repository state and report existing files, build configuration, and tests.
2. Create or update `docs/PRD.md` from this document.
3. Create `docs/architecture/overview.md`, `docs/architecture/public-api.md`, and the first proposed ADRs needed for Stage 0.
4. Create a stage roadmap with checkboxes and explicit exit criteria.
5. Identify any contradictions between the current repository and this PRD; do not silently overwrite existing owner decisions.
6. Implement only the minimum Stage 0 foundation.

After Stage 0:

- Report exact files changed.
- Report exact configure/build/test commands and their real exit status.
- Report compiler/toolchain and architecture.
- List tests added and their results.
- List unresolved decisions and risks.
- Stop and wait for owner review before starting Stage 1 unless the owner has explicitly authorized autonomous progression.

**Do not implement all features in one pass. Do not claim that a feature is safe or supported without tests and documented guarantees.**

---

## 19. Technical references to verify during implementation

These references inform dependency and code-generation research. OpenCode must pin and validate actual versions before adopting them.

- Zydis documentation: https://doc.zydis.re/ — x86/x86-64 decoder and code-generation documentation. Zydis is not the decoder for ARM targets.
- AsmJit project: https://asmjit.com/ — current project documentation lists X86, X86_64, and AArch64 backends. Verify the pinned release and the APIs needed by VeilHook.
These references are for dependency/code-generation research only; no
third-party hooking library (for example MinHook or PolyHook) is an
interoperability target for VeilHook.

