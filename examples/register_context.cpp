//==============================================================================
// VeilHook example: register-context inspection and modification (PRD §14 item
// 7, Stage 9 / ADR-0016).
//
// `CreateRegisterHook` receives typed views over the canonical saved x64
// context. A read-only view cannot mutate; a mutable view changes the saved
// registers before the trampoline executes the original prologue. The views
// are borrowed for the callback invocation only.
//==============================================================================

#include <atomic>
#include <cstdint>
#include <print>

#include "VeilHook/Hook.hpp"
#include "VeilHook/RegisterContext.hpp"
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
  PrintStep("original add(20, 22)", CallAdd(target, 20, 22));

  std::atomic<std::uint64_t> observed_rcx{0};
  std::atomic<std::uint64_t> observed_rdx{0};

  auto built = HookBuilder{}
                   .source<AddFn>(target)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateRegisterHook(
                       [&observed_rcx, &observed_rdx](
                           const Reg& reg, RegMutable& mutable_reg) -> void
                       {
                         observed_rcx.store(reg.rcx().value(),
                                            std::memory_order_relaxed);
                         observed_rdx.store(reg.rdx().value(),
                                            std::memory_order_relaxed);
                         // Windows x64 argument registers: rcx = a, rdx = b.
                         // Rewrite the first argument to 7 before the original
                         // runs.
                         mutable_reg.rcx() = 7;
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

  const int result = CallAdd(target, 20, 22);
  std::println("observed rcx/rdx at hook site                     -> {} / {}",
               static_cast<unsigned long long>(
                   observed_rcx.load(std::memory_order_relaxed)),
               static_cast<unsigned long long>(
                   observed_rdx.load(std::memory_order_relaxed)));
  PrintStep("hooked add(20, 22) with rcx rewritten to 7", result);

  if (auto removed = RemoveHook(id); !removed)
  {
    PrintError("remove failed", removed.error());
    return 1;
  }
  PrintStep("removed add(20, 22)", CallAdd(target, 20, 22));
  return 0;
}

auto main() -> int { return veilhook_examples::RunExample(&RunExampleBody); }
