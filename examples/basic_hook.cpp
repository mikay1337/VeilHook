//==============================================================================
// VeilHook example: hooking a simple function end to end.
//
// For the example to be self-contained, the target function lives on its own
// executable page instead of in this binary: a patch transaction must never
// run against code the caller itself is executing from (the thread
// coordinator refuses a caller whose return chain passes through the hooked
// target, and writing this executable's own text is unreliable). The bytes
// below are the same controlled-page pattern the test suite uses:
//
//   int __fastcall add(int a, int b)   // Windows x64: a in ecx, b in edx
//     mov eax, ecx      89 C8
//     add eax, edx      01 D0
//     ret               C3
//
// The example then:
//
//   1. builds a hook with a capturing lambda (the hook owns the captured
//      state until removal),
//   2. enables it (the patch transaction runs here, on this normal thread),
//   3. shows the hooked result,
//
// and finishes with the remaining lifecycle calls:
//
//   - `HookContext` variant: a callback ending its signature with
//     `const HookContext<Fn>&` can call through with `call_original()`
//     (shown in `examples/hook_context.cpp`),
//   - `GetOriginal<Fn>` — the checked trampoline view to the original code,
//   - `DisableHook` / `EnableHook` round-trip (ownership retained),
//   - `RemoveHook` (reclamation; may report `ReclamationDeferred` while a
//     call is in flight, in which case retry after calls drain).
//
// Build: this file is wired into the CMake build as the `veilhook_example`
// target (option VEILHOOK_BUILD_EXAMPLES, on by default when top-level).
// Run: out/build/<preset>/bin/veilhook_example.exe
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <print>
#include <string_view>
#include <utility>

#include "VeilHook/Hook.hpp"
#include "VeilHook/VeilHook.hpp"
#include "example_support.hpp"

// The internal headers below are not part of the public API; they are only
// used here to obtain a memory backend for creating the target page. A real
// program would hook a function that already exists (e.g. in a loaded DLL)
// and skip this step entirely.
#include "memory/MemoryOperations.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kPage = std::size_t{0x1000};

// int __fastcall add(int, int): mov eax, ecx ; add eax, edx ; ret
constexpr std::array<std::byte, 5> kAddCode = {std::byte{0x89}, std::byte{0xC8},
                                               std::byte{0x01}, std::byte{0xD0},
                                               std::byte{0xC3}};

using AddFn = int (*)(int, int);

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

auto PrintStep(const char* label, int value) -> void
{ std::println("{:<46} -> {}", std::string_view(label), value); }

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

  PrintStep("original add(20, 22)", CallAdd(target, 20, 22));

  // --- Build a hook with a capturing lambda -------------------------------
  // The hook takes ownership of the callable (and its captured state).
  // build() prepares a disabled entry; the target bytes are not modified
  // yet. A second build at the same address would fail with
  // HookAlreadyExists.
  auto built = HookBuilder{}
                   .source<AddFn>(target)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook([bias = 1000](int x, int y) -> int
                                              { return x + y + bias; }))
                   .build();
  if (!built)
  {
    std::println("build failed: {}", built.error().ToString());
    return 1;
  }
  const HookId id = *built;

  // --- Enable: the patch transaction runs on this thread ------------------
  if (auto enabled = EnableHook(id); !enabled)
  {
    std::println("enable failed: {}", enabled.error().ToString());
    return 1;
  }
  PrintStep("hooked add(1, 2) [capturing]", CallAdd(target, 1, 2));

  // --- GetOriginal: checked view of the trampoline ------------------------
  // Non-owning: valid only while the hook stays registered. Calling it
  // runs the relocated original instructions plus the continuation.
  auto original = GetOriginal<AddFn>(id);
  if (!original)
  {
    std::println("GetOriginal failed: {}", original.error().ToString());
    return 1;
  }
  PrintStep("GetOriginal add(20, 22)", (*original)(20, 22));

  // --- Disable / re-enable -------------------------------------------------
  // Ownership and resources are retained; only dispatch stops.
  if (auto disabled = DisableHook(id); !disabled)
  {
    std::println("disable failed: {}", disabled.error().ToString());
    return 1;
  }
  PrintStep("disabled add(1, 2)", CallAdd(target, 1, 2));

  if (auto enabled = EnableHook(id); !enabled)
  {
    std::println("enable failed: {}", enabled.error().ToString());
    return 1;
  }
  PrintStep("re-enabled add(40, 2)", CallAdd(target, 40, 2));

  // --- Remove --------------------------------------------------------------
  // Reclamation can be deferred while a call is in flight; this single
  // threaded example has none, so it completes immediately. In a threaded
  // program, retry RemoveHook after in-flight calls drain.
  if (auto removed = RemoveHook(id); !removed)
  {
    std::println("remove failed: {}", removed.error().ToString());
    return 1;
  }
  PrintStep("removed add(20, 22)", CallAdd(target, 20, 22));

  std::println("\nDone. HookId was the target address {:#x} (0 is invalid).",
               static_cast<unsigned long long>(id));
  return 0;
}

auto main() -> int { return veilhook_examples::RunExample(&RunExampleBody); }
