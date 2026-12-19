//==============================================================================
// VeilHook example: basic function replacement (PRD §14 item 1).
//
// Replaces a plain function with a non-capturing detour function pointer.
// This is the simplest Safe-mode function hook:
//
//   - `.source<AddFn>(target)` states the signature contract,
//   - `.target(CreateFunctionHook(&DetourAdd))` installs a direct detour,
//   - `build()` prepares the hook without modifying the target,
//   - `EnableHook` commits the patch transaction,
//   - `RemoveHook` stops dispatch and reclaims the hook.
//==============================================================================

#include <print>

#include "VeilHook/Hook.hpp"
#include "VeilHook/VeilHook.hpp"
#include "example_support.hpp"

using namespace VeilHook;
using namespace veilhook_examples;

namespace
{

auto DetourAdd(int a, int b) -> int { return a * b; }

}  // namespace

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

  PrintStep("original add(20, 22)", CallAdd(target, 20, 22));

  auto built = HookBuilder{}
                   .source<AddFn>(target)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourAdd))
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
  PrintStep("hooked add(20, 22) [function pointer]", CallAdd(target, 20, 22));

  if (auto removed = RemoveHook(id); !removed)
  {
    PrintError("remove failed", removed.error());
    return 1;
  }
  PrintStep("removed add(20, 22)", CallAdd(target, 20, 22));
  return 0;
}

auto main() -> int { return veilhook_examples::RunExample(&RunExampleBody); }
