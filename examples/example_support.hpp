// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_EXAMPLE_SUPPORT_HPP
#define VEILHOOK_EXAMPLE_SUPPORT_HPP

//==============================================================================
// Shared helpers for the self-contained VeilHook examples.
//
// The examples place their target function on its own executable page instead
// of patching the example binary's own text. Patching a function the calling
// thread is executing from is refused by thread coordination, and writing the
// current executable's text is not a reliable demonstration. A real program
// hooks a function that already exists in a loaded module and does not need
// this setup.
//
// This header reaches into src/ only to obtain a memory backend for creating
// that page; it is not part of the public API and is not installed.
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <expected>
#include <memory>
#include <print>
#include <span>
#include <string_view>
#include <utility>

#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "memory/MemoryOperations.hpp"

namespace veilhook_examples
{

using namespace VeilHook;

inline constexpr auto kPage = std::size_t{0x1000};

using AddFn = int (*)(int, int);
using AddSig = int(int, int);

// int __fastcall add(int, int): mov eax, ecx ; add eax, edx ; ret.
inline constexpr std::array<std::byte, 5> kAddCode = {
    std::byte{0x89}, std::byte{0xC8}, std::byte{0x01}, std::byte{0xD0},
    std::byte{0xC3}};

inline auto CallAdd(std::uintptr_t address, int a, int b) -> int
{
  auto* fn = reinterpret_cast<AddFn>(address);  // NOLINT
  return fn(a, b);
}

struct TargetPage
{
  Allocation allocation;
  std::uintptr_t address = 0;
};

inline auto MakeTargetPage(MemoryOperations& memory,
                           std::span<const std::byte> code = kAddCode)
    -> Result<TargetPage>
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
  if (auto written = memory.Write(page.address, code); !written)
  {
    return std::unexpected(written.error());
  }
  if (auto restored = changed->restore(); !restored)
  {
    return std::unexpected(restored.error());
  }
  if (auto flushed = memory.FlushInstructionCache(page.address, code.size());
      !flushed)
  {
    return std::unexpected(flushed.error());
  }
  return page;
}

inline auto PrintStep(const char* label, int value) -> void
{ std::println("{:<52} -> {}", std::string_view(label), value); }

inline auto PrintError(const char* label, const Error& error) -> void
{ std::println("{:<52} -> {}", std::string_view(label), error.ToString()); }

inline auto RemoveQuietly(HookId id) -> void
{
  if (auto removed = RemoveHook(id); !removed)
  {
    PrintError("cleanup RemoveHook failed", removed.error());
  }
}

inline auto DisableAllQuietly() -> void
{
  if (auto disabled = DisableAll(); !disabled)
  {
    PrintError("cleanup DisableAll failed", disabled.error());
  }
}

template <typename Function>
auto RunExample(Function&& body) -> int
{
  try
  {
    return std::forward<Function>(body)();
  }
  catch (const std::exception& error)
  {
    std::fputs("example failed: ", stderr);
    std::fputs(error.what(), stderr);
    std::fputs("\n", stderr);
    return 1;
  }
  catch (...)
  {
    std::fputs("example failed: unknown exception\n", stderr);
    return 1;
  }
}

}  // namespace veilhook_examples

#endif  // VEILHOOK_EXAMPLE_SUPPORT_HPP
