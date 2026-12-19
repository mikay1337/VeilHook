//==============================================================================
// VeilHook example: explicit Unsafe generated-code hook (PRD §14 item 6).
//
// Generated code hooks are Safe by default: the validator rejects instructions
// whose register/stack effects cannot be analyzed. Raw CPUID is one such
// instruction (it clobbers rbx implicitly). This example shows:
//
//   1. Safe build rejects the body with CodeValidationFailed (no patch): the
//      validator tracks `push`/`pop` save discipline, not an explicit stack
//      spill of rbx, so it conservatively sees CPUID writing an unsaved
//      callee-saved register.
//   2. `.unsafe()` explicitly opts into the reduced ABI validation; structural
//      checks (terminal flow, stack balance) still run and still apply. The
//      body below preserves rbx itself, so the Unsafe hook is ABI-correct.
//   3. The generated detour returns a chosen value; cleanup restores the
//      target.
//==============================================================================

#include <array>
#include <cstddef>
#include <print>

#include "VeilHook/Hook.hpp"
#include "VeilHook/VeilHook.hpp"
#include "example_support.hpp"

using namespace VeilHook;
using namespace veilhook_examples;

namespace
{

// sub rsp, 8 ; mov [rsp], rbx ; xor eax, eax ; cpuid ;
// mov rbx, [rsp] ; mov eax, 77 ; add rsp, 8 ; ret
constexpr std::array<std::byte, 26> kUnsafeBody = {
    std::byte{0x48}, std::byte{0x83}, std::byte{0xEC}, std::byte{0x08},
    std::byte{0x48}, std::byte{0x89}, std::byte{0x1C}, std::byte{0x24},
    std::byte{0x31}, std::byte{0xC0}, std::byte{0x0F}, std::byte{0xA2},
    std::byte{0x48}, std::byte{0x8B}, std::byte{0x1C}, std::byte{0x24},
    std::byte{0xB8}, std::byte{0x4D}, std::byte{0x00}, std::byte{0x00},
    std::byte{0x00}, std::byte{0x48}, std::byte{0x83}, std::byte{0xC4},
    std::byte{0x08}, std::byte{0xC3}};

auto EmitUnsafeBody(CodeBuilder& cb) -> void
{ (void)cb.embed(kUnsafeBody.data(), kUnsafeBody.size()); }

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

  // 1. Safe mode rejects the unanalyzable CPUID clobber at build time.
  auto safe = HookBuilder{}
                  .source<AddFn>(target)
                  .patch_with_cold()
                  .jump_with_inline()
                  .target(CreateCodeHook(&EmitUnsafeBody))
                  .build();
  if (safe)
  {
    std::println("unexpected: Safe build accepted raw CPUID");
    RemoveQuietly(*safe);
    return 1;
  }
  PrintError("Safe generated-code build rejected", safe.error());
  PrintStep("target unchanged add(20, 22)", CallAdd(target, 20, 22));

  // 2. Explicit Unsafe opt-in admits the body; structural validation remains.
  auto built = HookBuilder{}
                   .unsafe()
                   .source<AddFn>(target)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateCodeHook(&EmitUnsafeBody))
                   .build();
  if (!built)
  {
    PrintError("unsafe build failed", built.error());
    return 1;
  }
  const HookId id = *built;

  if (auto enabled = EnableHook(id); !enabled)
  {
    PrintError("enable failed", enabled.error());
    RemoveQuietly(id);
    return 1;
  }
  PrintStep("hooked add(20, 22) [unsafe generated code]",
            CallAdd(target, 20, 22));

  if (auto removed = RemoveHook(id); !removed)
  {
    PrintError("remove failed", removed.error());
    return 1;
  }
  PrintStep("removed add(20, 22)", CallAdd(target, 20, 22));
  return 0;
}

auto main() -> int { return veilhook_examples::RunExample(&RunExampleBody); }
