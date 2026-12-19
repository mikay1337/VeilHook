//==============================================================================
// Installed-consumer smoke test (Stage 13; ADR-0017).
//
// Uses only the installed public headers and linked library. Allocates a
// controlled executable page with the Win32 API, hooks the small x64 function
// with the public Safe builder, enables it, verifies the detour and original
// paths, removes the hook, and frees the page.
//==============================================================================

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <memory>
#include <print>

#include "VeilHook/VeilHook.hpp"

using namespace VeilHook;

namespace
{

using AddFn = int (*)(int, int);
using AddSig = int(int, int);

constexpr std::array<std::byte, 5> kAddCode = {std::byte{0x89}, std::byte{0xC8},
                                               std::byte{0x01}, std::byte{0xD0},
                                               std::byte{0xC3}};

auto CallAdd(std::uintptr_t address, int a, int b) -> int
{
  auto* fn = reinterpret_cast<AddFn>(address);  // NOLINT
  return fn(a, b);
}

struct PageGuard
{
  void* base = nullptr;
  PageGuard() = default;
  PageGuard(const PageGuard&) = delete;
  auto operator=(const PageGuard&) -> PageGuard& = delete;
  PageGuard(PageGuard&&) = delete;
  auto operator=(PageGuard&&) -> PageGuard& = delete;
  ~PageGuard()
  {
    if (base != nullptr) { (void)::VirtualFree(base, 0, MEM_RELEASE); }
  }
};

auto RemoveQuietly(HookId id) -> void
{
  if (auto removed = RemoveHook(id); !removed)
  {
    std::println("cleanup RemoveHook failed: {}", removed.error().ToString());
  }
}

}  // namespace

auto RunConsumer() -> int
{
  const auto version = RuntimeVersion();
  if (version.major != 1 || !CheckVersionCompatibility())
  {
    std::println("unexpected installed VeilHook version {}",
                 version.ToString());
    return 1;
  }

  PageGuard page;
  page.base = ::VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE,
                             PAGE_EXECUTE_READWRITE);
  if (page.base == nullptr)
  {
    std::println("VirtualAlloc failed: {}", ::GetLastError());
    return 1;
  }
  std::memcpy(page.base, kAddCode.data(), kAddCode.size());
  const auto target = reinterpret_cast<std::uintptr_t>(page.base);

  if (CallAdd(target, 20, 22) != 42)
  {
    std::println("original target returned the wrong result");
    return 1;
  }

  auto built = HookBuilder{}
                   .source<AddFn>(target)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(
                       [](int a, int b, const HookContext<AddSig>& ctx) -> int
                       { return ctx.call_original(a, b) + 1; }))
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
    RemoveQuietly(id);
    return 1;
  }
  if (CallAdd(target, 20, 22) != 43)
  {
    std::println("hooked target returned the wrong result");
    RemoveQuietly(id);
    return 1;
  }
  auto original = GetOriginal<AddSig>(id);
  if (!original || (*original)(20, 22) != 42)
  {
    std::println("GetOriginal failed or returned the wrong result");
    RemoveQuietly(id);
    return 1;
  }
  if (auto removed = RemoveHook(id); !removed)
  {
    std::println("remove failed: {}", removed.error().ToString());
    return 1;
  }
  if (CallAdd(target, 20, 22) != 42)
  {
    std::println("target was not restored after removal");
    return 1;
  }
  std::println("installed consumer smoke passed (VeilHook {})",
               version.ToString());
  return 0;
}

auto main() -> int
{
  try
  {
    return RunConsumer();
  }
  catch (const std::exception& error)
  {
    std::fputs("consumer smoke failed: ", stderr);
    std::fputs(error.what(), stderr);
    std::fputs("\n", stderr);
    return 1;
  }
  catch (...)
  {
    std::fputs("consumer smoke failed: unknown exception\n", stderr);
    return 1;
  }
}
