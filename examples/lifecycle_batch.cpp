//==============================================================================
// VeilHook example: hook lifecycle and batch operations (PRD §14 item 8).
//
// Builds two independent hooks, uses EnableAll/DisableAll over the current
// runtime instance's hook table (deterministic ascending HookId order,
// idempotent for hooks already in the requested state, non-atomic), then
// removes each hook explicitly. Removal is always explicit: there is no
// handle and no destructor cleanup.
//==============================================================================

#include <print>

#include "VeilHook/Hook.hpp"
#include "VeilHook/VeilHook.hpp"
#include "example_support.hpp"

using namespace VeilHook;
using namespace veilhook_examples;

namespace
{

auto DetourAdd100(int a, int b) -> int { return a + b + 100; }
auto DetourAdd200(int a, int b) -> int { return a + b + 200; }

}  // namespace

auto RunExampleBody() -> int
{
  auto memory = CreatePlatformMemoryOperations();
  if (memory == nullptr)
  {
    std::println("failed to create the platform memory backend");
    return 1;
  }

  auto first_page = MakeTargetPage(*memory);
  auto second_page = MakeTargetPage(*memory);
  if (!first_page)
  {
    PrintError("failed to create first target page", first_page.error());
    return 1;
  }
  if (!second_page)
  {
    PrintError("failed to create second target page", second_page.error());
    return 1;
  }
  const std::uintptr_t first_target = first_page->address;
  const std::uintptr_t second_target = second_page->address;

  PrintStep("original first add(1, 2)", CallAdd(first_target, 1, 2));
  PrintStep("original second add(1, 2)", CallAdd(second_target, 1, 2));

  auto first = HookBuilder{}
                   .source<AddFn>(first_target)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourAdd100))
                   .build();
  if (!first)
  {
    PrintError("first build failed", first.error());
    return 1;
  }
  const HookId first_id = *first;

  auto second = HookBuilder{}
                    .source<AddFn>(second_target)
                    .patch_with_cold()
                    .jump_with_inline()
                    .target(CreateFunctionHook(&DetourAdd200))
                    .build();
  if (!second)
  {
    PrintError("second build failed", second.error());
    RemoveQuietly(first_id);
    return 1;
  }
  const HookId second_id = *second;

  // Builds are prepared only; targets still run the original code.
  PrintStep("prepared first add(1, 2)", CallAdd(first_target, 1, 2));
  PrintStep("prepared second add(1, 2)", CallAdd(second_target, 1, 2));

  if (auto enabled = EnableAll(); !enabled)
  {
    PrintError("EnableAll failed", enabled.error());
    DisableAllQuietly();
    RemoveQuietly(first_id);
    RemoveQuietly(second_id);
    return 1;
  }
  PrintStep("EnableAll first add(1, 2)", CallAdd(first_target, 1, 2));
  PrintStep("EnableAll second add(1, 2)", CallAdd(second_target, 1, 2));

  // Already-enabled hooks are skipped, so a second EnableAll succeeds.
  if (auto enabled_again = EnableAll(); !enabled_again)
  {
    PrintError("second EnableAll failed", enabled_again.error());
    DisableAllQuietly();
    RemoveQuietly(first_id);
    RemoveQuietly(second_id);
    return 1;
  }

  if (auto disabled = DisableAll(); !disabled)
  {
    PrintError("DisableAll failed", disabled.error());
    RemoveQuietly(first_id);
    RemoveQuietly(second_id);
    return 1;
  }
  PrintStep("DisableAll first add(1, 2)", CallAdd(first_target, 1, 2));
  PrintStep("DisableAll second add(1, 2)", CallAdd(second_target, 1, 2));

  // Individual lifecycle still works after the batch disabled both hooks.
  if (auto reenabled = EnableHook(first_id); !reenabled)
  {
    PrintError("re-enable first failed", reenabled.error());
  }
  else
  {
    PrintStep("EnableHook(first) add(1, 2)", CallAdd(first_target, 1, 2));
    PrintStep("second remains disabled add(1, 2)",
              CallAdd(second_target, 1, 2));
  }

  if (auto removed = RemoveHook(first_id); !removed)
  {
    PrintError("RemoveHook(first) failed", removed.error());
    return 1;
  }
  if (auto removed = RemoveHook(second_id); !removed)
  {
    PrintError("RemoveHook(second) failed", removed.error());
    return 1;
  }
  PrintStep("removed first add(1, 2)", CallAdd(first_target, 1, 2));
  PrintStep("removed second add(1, 2)", CallAdd(second_target, 1, 2));
  return 0;
}

auto main() -> int { return veilhook_examples::RunExample(&RunExampleBody); }
