# VeilHook examples

Runnable, self-contained examples for the public API. All eight are built and
run by CTest (`example_*`) on every preset, so they are guaranteed to compile
and execute against the current tree.

[(back to the README)](../README.md) ·
[public API contract](../docs/architecture/public-api.md)

## The short version

A Safe function hook is four steps: build, enable, call, remove.

```cpp
#include "VeilHook/VeilHook.hpp"

using namespace VeilHook;

// The function you want to hook. Its real address could also come from a
// loaded DLL; only the signature has to be stated explicitly here.
using AddFn = int (*)(int, int);

auto DetourAdd(int a, int b) -> int { return a * b; }

auto Example(std::uintptr_t target) -> int
{
  auto built = HookBuilder{}
                   .source<AddFn>(target)                    // signature contract
                   .patch_with_cold()                        // Safe coldpatch
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourAdd))   // detour
                   .build();                                 // no patch yet
  if (!built) { return 1; }
  const HookId hook = *built;

  if (auto enabled = EnableHook(hook); !enabled) { return 1; }  // commit
  // ... calls to `target` now go through DetourAdd ...
  if (auto removed = RemoveHook(hook); !removed) { return 1; }  // reclaim
  return 0;
}
```

Key points that trip people up:

- `build()` **does not patch anything**. It validates the site, decodes and
  relocates the entry, creates the trampoline, and reserves the hook. The
  target bytes change only in `EnableHook`.
- `HookId` is the target address as `std::uintptr_t`; `0` is invalid. There is
  no handle type and no destructor-based cleanup — call `RemoveHook` yourself.
- Every operation returns `Result<T>`. Treat a failure as data: check it, or
  print `error().ToString()`. `ThreadCoordinationFailed` is a normal, legal
  refusal and must not be retried indefinitely.
- Callbacks must not throw across the detour boundary (a throwing function or
  register callback calls `std::terminate`), and lifecycle calls must not run
  *inside* a callback.
- `RemoveHook` can return `ReclamationDeferred` while a call is still in
  flight. Ownership is retained; retry after calls drain.

## Run one

```powershell
cmake --preset msvc-x64-release
cmake --build --preset msvc-x64-release
out/build/msvc-x64-release/bin/veilhook_example_function_replacement.exe
```

```text
original add(20, 22)                                 -> 42
hooked add(20, 22) [function pointer]                -> 440
removed add(20, 22)                                  -> 42
```

Or run all of them through CTest:

```powershell
ctest --preset msvc-x64-release -R "^example_"
```

## What each example shows

| Example | Shows | PRD §14 item |
|---|---|---|
| [`function_replacement.cpp`](function_replacement.cpp) | Minimal direct detour over a raw target address | 1 |
| [`basic_hook.cpp`](basic_hook.cpp) | Capturing-lambda detour, owned state, disable/enable round-trip, `GetOriginal` | 2 |
| [`hook_context.cpp`](hook_context.cpp) | `HookContext<Fn>` callback plus `call_original()` | 3 |
| [`call_original_bypass.cpp`](call_original_bypass.cpp) | Calling the relocated original directly via `GetOriginal<Fn>` | 4 |
| [`safe_failure_handling.cpp`](safe_failure_handling.cpp) | Structured failures: bad site, unsupported request, patch rejection | 5 |
| [`unsafe_code_hook.cpp`](unsafe_code_hook.cpp) | AsmJit `CodeBuilder` body with explicit `.unsafe()` opt-in | 6 |
| [`register_context.cpp`](register_context.cpp) | Entry-boundary register-context inspection and modification | 7 |
| [`lifecycle_batch.cpp`](lifecycle_batch.cpp) | `EnableAll`/`DisableAll`, ordering, and per-hook removal | 8 |

## Why every example builds its own target page

A patch transaction must not run against code the calling thread is executing
from: the coordinator refuses a caller whose return chain passes through the
hooked target, and rewriting the current executable's own text is unreliable
and non-deterministic. So the examples place a five-byte function on a private
executable page, using the shared helpers in
[`example_support.hpp`](example_support.hpp):

```text
int __fastcall add(int a, int b)   // Windows x64: a in ecx, b in edx
  mov eax, ecx      89 C8
  add eax, edx      01 D0
  ret               C3
```

`example_support.hpp` reaches into `src/` only to get a memory backend for
allocating that page. It is **not** part of the public API and is not
installed. In real code you hook a function that already exists in a loaded
module and skip this whole step — that is why `function_replacement.cpp`'s hook
code is the same four calls you would write in production.

## Caveats worth knowing before you copy code

- **No formatted I/O inside a callback.** A callback runs inside a synthetic
  detour frame; printing from there has crashed under optimisation. The
  examples print results *outside* the callbacks for that reason.
- **Do not call the hooked address from inside its own callback.** That
  dispatches into the detour again. Use `call_original()` (context form) or
  `GetOriginal<Fn>` (direct form) instead.
- **Unsafe is still validated.** `.unsafe()` in `unsafe_code_hook.cpp` relaxes
  ABI/clobber analysis only; structural checks still run and a bad body still
  fails the build.
- **No automatic cleanup.** If an example fails partway it calls `RemoveHook`
  (or the shared `RemoveQuietly` helper) before returning, so the process does
  not leave a patched page behind.
