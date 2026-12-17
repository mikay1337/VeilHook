// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_WIN32MEMORY_HPP
#define VEILHOOK_WIN32MEMORY_HPP

//==============================================================================
// Win32 memory helpers (Stage 1; ADR-0003).
//
// This is the only place in the memory layer that calls Win32 directly
// (PRD §10.3). PageProtection is translated to/from PAGE_* here; nothing above
// sees Win32 constants.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <memory>

#include "memory/MemoryOperations.hpp"

namespace VeilHook::win32
{

constexpr auto kPageSize = std::size_t{4096};
constexpr auto kAllocationGranularity = std::size_t{64} * 1024;

// Effective page protection including write implies read (Windows behaviour).
auto ToWin32Protection(PageProtection protection) -> std::uint32_t;
auto FromWin32Protection(std::uint32_t protection) -> PageProtection;

// Rounds a size up to the next page boundary. Returns 0 on overflow.
[[nodiscard]] auto RoundUpToPageSize(std::size_t size) noexcept -> std::size_t;

// Rounds an address down to a page boundary.
[[nodiscard]] auto RoundDownToPageSize(std::uintptr_t address) noexcept
    -> std::uintptr_t;

// Allocates and commits one page-aligned region at a preferred address if the
// range permits it. Returns nullptr if the address is unavailable; does not
// fall back silently (the caller retries inside its own constraints).
[[nodiscard]] auto AllocatePagesAt(std::uintptr_t address, std::size_t size,
                                   std::uint32_t& last_error) noexcept -> void*;

// Releases a region returned by AllocatePagesAt.
auto FreePages(void* base) noexcept -> bool;

// Creates the Windows x64 memory backend.
[[nodiscard]] VEILHOOK_API auto CreateWin32MemoryOperations()
    -> std::unique_ptr<MemoryOperations>;

}  // namespace VeilHook::win32

#endif  // VEILHOOK_WIN32MEMORY_HPP
