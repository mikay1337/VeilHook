//==============================================================================
// VeilHook example: selective bypass with call_original() (PRD §14 item 4).
//
// The hook intercepts every call, but for negative inputs it delegates to the
// original function through `ctx.call_original(...)`, bypassing the custom
// replacement. `GetOriginal<AddSig>(id)` is the checked trampoline view that
// can be called outside the callback while the hook remains registered.
//==============================================================================

#include <print>

#include "VeilHook/Hook.hpp"
#include "VeilHook/VeilHook.hpp"
#include "example_support.hpp"

using namespace VeilHook;
using namespace veilhook_examples;

auto RunExampleBody() -> int
{
  auto memory = CreatePlatformMemoryOperations();
  if (memory == nullptr)
  {
    std::println("failed to create the platform memory backend");
    return 1;
  }

  auto page = MakeTargetPage(*memory);
  if (!page)
  {
    PrintError("failed to create target page", page.error());
    return 1;
  }
  const std::uintptr_t target = page->address;
  PrintStep("original add(-2, 5)", CallAdd(target, -2, 5));

  auto built = HookBuilder{}
                   .source<AddFn>(target)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(
                       [](int x, int y, const HookContext<AddSig>& ctx) -> int
                       {
                         // Delegate negative inputs to the original
                         // implementation; bypass the original for non-negative
                         // inputs.
                         if (x < 0) { return ctx.call_original(x, y); }
                         return 1000 + x + y;
                       }))
                   .build();
  if (!built)
  {
    PrintError("build failed", built.error());
    return 1;
  }
  const HookId id = *built;

  if (auto enabled = EnableHook(id); !enabled)
  {
    PrintError("enable failed", enabled.error());
    RemoveQuietly(id);
    return 1;
  }

  PrintStep("hooked add(-2, 5) [delegated via call_original]",
            CallAdd(target, -2, 5));
  PrintStep("hooked add(2, 5) [detour, original bypassed]",
            CallAdd(target, 2, 5));

  auto original = GetOriginal<AddSig>(id);
  if (!original)
  {
    PrintError("GetOriginal failed", original.error());
    RemoveQuietly(id);
    return 1;
  }
  PrintStep("GetOriginal add(20, 22) while enabled", (*original)(20, 22));

  if (auto removed = RemoveHook(id); !removed)
  {
    PrintError("remove failed", removed.error());
    return 1;
  }
  PrintStep("removed add(2, 5)", CallAdd(target, 2, 5));
  return 0;
}

auto main() -> int { return veilhook_examples::RunExample(&RunExampleBody); }
