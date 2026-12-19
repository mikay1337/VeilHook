//==============================================================================
// VeilHook example: HookContext and call_original().
//
// `examples/basic_hook.cpp` shows the plain capturing-lambda hook. This
// example shows the Stage 6 context form: when the callback signature ends
// with `const HookContext<Fn>&`, the library passes a borrowed context bound
// to the dispatch, and `ctx.call_original(args...)` runs the relocated
// original instructions plus their continuation through the trampoline.
//
// Rules worth remembering (ADR-0008, ADR-0012 §5):
//
//   - The context is valid only during the callback invocation that
//     received it; do not retain it.
//   - Lifecycle calls (EnableHook/DisableHook/RemoveHook for this hook)
//     must not run inside a callback: a patch transaction refuses a caller
//     whose return chain passes through the hooked target. There is no
//     self-disable API; disable/remove from a normal thread instead.
//   - `RemoveHook` returns `ReclamationDeferred` while a call is in flight;
//     retry after calls drain (a single-threaded example has none).
//
// The target page setup is identical to basic_hook.cpp; see the comment
// there for why the target lives on its own executable page.
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <print>
#include <utility>

#include "VeilHook/Hook.hpp"
#include "VeilHook/VeilHook.hpp"
#include "example_support.hpp"

// Internal header (not public API), used only to obtain a memory backend for
// creating the target page; see basic_hook.cpp.
#include "memory/MemoryOperations.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kPage = std::size_t{0x1000};

using AddFn = int (*)(int, int);
using AddSig = int(int, int);

// int __fastcall add(int, int): mov eax, ecx ; add eax, edx ; ret
constexpr std::array<std::byte, 5> kAddCode = {std::byte{0x89}, std::byte{0xC8},
                                               std::byte{0x01}, std::byte{0xD0},
                                               std::byte{0xC3}};

auto CallAdd(std::uintptr_t address, int a, int b) -> int
{
  auto* fn = reinterpret_cast<AddFn>(address);  // NOLINT
  return fn(a, b);
}

struct TargetPage
{
  Allocation allocation;
  std::uintptr_t address = 0;
};

auto MakeTargetPage(MemoryOperations& memory) -> Result<TargetPage>
{
  auto allocated = memory.AllocateExecutable(kPage, kPage);
  if (!allocated) { return std::unexpected(allocated.error()); }
  TargetPage page{.allocation = std::move(*allocated)};
  page.address = page.allocation.address();
  if (page.address == 0)
  {
    return Fail(ErrorCode::MemoryRangeInvalid, "target allocation is null");
  }
  auto changed = memory.ChangeProtection(
      page.address, kPage, PageProtection::Read | PageProtection::Write);
  if (!changed) { return std::unexpected(changed.error()); }
  if (auto written = memory.Write(page.address, kAddCode); !written)
  {
    return std::unexpected(written.error());
  }
  if (auto restored = changed->restore(); !restored)
  {
    return std::unexpected(restored.error());
  }
  if (auto flushed =
          memory.FlushInstructionCache(page.address, kAddCode.size());
      !flushed)
  {
    return std::unexpected(flushed.error());
  }
  return page;
}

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
    std::println("failed to create target page: {}", page.error().ToString());
    return 1;
  }
  const std::uintptr_t target = page->address;

  std::println("original add(20, 22)                 -> {}",
               CallAdd(target, 20, 22));

  // The callback asks for the context as its last parameter. The library
  // builds the context from the owned bundle's control block and passes the
  // original arguments unchanged; `call_original` replays them through the
  // trampoline, so the callback can observe the original result, adjust it,
  // or just forward, without knowing where the original code lives.
  // (Keep the callback body free of formatted I/O: a callback runs inside a
  // synthetic detour frame, and this example originally crashed printing
  // from there in Release builds.)
  auto built = HookBuilder{}
                   .source<AddFn>(target)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(
                       [](int x, int y, const HookContext<AddSig>& ctx) -> int
                       {
                         const int original = ctx.call_original(x, y);
                         return original + 5;
                       }))
                   .build();
  if (!built)
  {
    std::println("build failed: {}", built.error().ToString());
    return 1;
  }
  const HookId id = *built;

  if (auto enabled = EnableHook(id); !enabled)
  {
    std::println("enable failed: {}", enabled.error().ToString());
    return 1;
  }

  std::println("hooked add(20, 22) (via context)     -> {}",
               CallAdd(target, 20, 22));

  // Recursion note: the callback above calls the trampoline, not the hooked
  // entry, so it does not re-enter itself. Calling the target address from
  // inside a callback would dispatch again (see the recursive test in
  // tests/test_hook_stage6.cpp).

  if (auto removed = RemoveHook(id); !removed)
  {
    std::println("remove failed: {}", removed.error().ToString());
    return 1;
  }

  std::println("removed add(20, 22)                  -> {}",
               CallAdd(target, 20, 22));
  return 0;
}

auto main() -> int { return veilhook_examples::RunExample(&RunExampleBody); }
