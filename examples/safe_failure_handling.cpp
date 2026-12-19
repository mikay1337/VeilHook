//==============================================================================
// VeilHook example: safe build failure handling (PRD §14 item 5).
//
// Every build/lifecycle request returns a structured `Result<T>`; unsupported
// or invalid requests fail explicitly with an `ErrorCode` instead of silently
// downgrading or installing a stub. The example demonstrates:
//
//   - a gated patch strategy (`patch_with_page_trap`) is rejected,
//   - `.unsafe()` on a function hook is rejected,
//   - a duplicate hook at the same address reports HookAlreadyExists,
//   - invalid/removed IDs report HookInvalid/HookNotFound,
//   - errors are handled without leaking hooks or executable allocations.
//==============================================================================

#include <optional>
#include <print>

#include "VeilHook/Hook.hpp"
#include "VeilHook/VeilHook.hpp"
#include "example_support.hpp"

using namespace VeilHook;
using namespace veilhook_examples;

namespace
{

auto DetourAdd(int a, int b) -> int { return a + b + 1; }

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

  // 1. Gated strategy: page-trap patching is not advertised/supported.
  auto gated = HookBuilder{}
                   .source<AddFn>(target)
                   .patch_with_page_trap()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourAdd))
                   .build();
  if (gated)
  {
    std::println("unexpected: page-trap strategy built");
    RemoveQuietly(*gated);
    return 1;
  }
  PrintError("page-trap request rejected", gated.error());

  // 2. Explicit Unsafe is not implemented for function hooks.
  auto unsafe = HookBuilder{}
                    .unsafe()
                    .source<AddFn>(target)
                    .patch_with_cold()
                    .jump_with_inline()
                    .target(CreateFunctionHook(&DetourAdd))
                    .build();
  if (unsafe)
  {
    std::println("unexpected: unsafe function hook built");
    RemoveQuietly(*unsafe);
    return 1;
  }
  PrintError("unsafe function hook rejected", unsafe.error());

  // 3. A valid build, then a duplicate at the same address.
  auto first = HookBuilder{}
                   .source<AddFn>(target)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourAdd))
                   .build();
  if (!first)
  {
    PrintError("expected first build to succeed", first.error());
    return 1;
  }
  const HookId id = *first;

  auto duplicate = HookBuilder{}
                       .source<AddFn>(target)
                       .patch_with_cold()
                       .jump_with_inline()
                       .target(CreateFunctionHook(&DetourAdd))
                       .build();
  if (duplicate)
  {
    std::println("unexpected: duplicate hook built");
    return 1;
  }
  PrintError("duplicate hook at same address rejected", duplicate.error());

  // 4. Invalid ID mapping (0 is the invalid HookId sentinel).
  PrintError("EnableHook(kInvalidHookId)", EnableHook(kInvalidHookId).error());

  // 5. Enable, disable, and remove the valid hook; then the stale ID is gone.
  if (auto enabled = EnableHook(id); !enabled)
  {
    PrintError("enable failed", enabled.error());
    RemoveQuietly(id);
    return 1;
  }
  PrintStep("hooked add(20, 22)", CallAdd(target, 20, 22));
  if (auto disabled = DisableHook(id); !disabled)
  {
    PrintError("disable failed", disabled.error());
    RemoveQuietly(id);
    return 1;
  }
  PrintStep("disabled add(20, 22)", CallAdd(target, 20, 22));
  if (auto removed = RemoveHook(id); !removed)
  {
    PrintError("remove failed", removed.error());
    return 1;
  }
  PrintError("EnableHook(removed id)", EnableHook(id).error());
  PrintStep("after cleanup add(20, 22)", CallAdd(target, 20, 22));
  return 0;
}

auto main() -> int { return veilhook_examples::RunExample(&RunExampleBody); }
