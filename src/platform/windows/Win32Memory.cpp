//==============================================================================
// Win32 memory implementation (Stage 1; ADR-0003).
//
// Private to the Windows backend. Guarded by _WIN32 in the build; the public
// headers keep Win32 constants and types out of the memory abstraction.
//==============================================================================

#include "Win32Memory.hpp"

// Keep windows.h from defining min/max macros that collide with the standard
// library in this translation unit.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include <cstring>
#include <limits>
#include <span>

namespace VeilHook::win32
{

namespace
{

// Translates a Win32 protection mask into project vocabulary. PAGE_NOCACHE and
// PAGE_WRITECOMBINE are combined with the base protection bits.
auto FromBaseProtection(std::uint32_t base) -> PageProtection
{
  switch (base & 0xFFU)
  {
    case PAGE_NOACCESS: return PageProtection::None;
    case PAGE_READONLY: return PageProtection::Read;
    case PAGE_READWRITE: return PageProtection::Read | PageProtection::Write;
    case PAGE_WRITECOPY:
      return PageProtection::Read | PageProtection::Write |
             PageProtection::CopyOnWrite;
    case PAGE_EXECUTE: return PageProtection::Execute;
    case PAGE_EXECUTE_READ:
      return PageProtection::Execute | PageProtection::Read;
    case PAGE_EXECUTE_READWRITE:
      return PageProtection::Execute | PageProtection::Read |
             PageProtection::Write;
    case PAGE_EXECUTE_WRITECOPY:
      return PageProtection::Execute | PageProtection::Read |
             PageProtection::Write | PageProtection::CopyOnWrite;
    default: return PageProtection::None;
  }
}

auto AlignUp(std::uintptr_t value, std::uintptr_t alignment) noexcept
    -> std::uintptr_t
{ return (value + (alignment - 1)) & ~(alignment - 1); }

auto IsPowerOfTwo(std::size_t value) noexcept -> bool
{ return value != 0 && (value & (value - 1)) == 0; }

auto IsValidRange(std::uintptr_t address, std::size_t size) noexcept -> bool
{
  return address != 0 && size != 0 &&
         address <= std::numeric_limits<std::uintptr_t>::max() - size;
}

// Converts an integer address to a pointer. Win32 takes void* arguments while
// the abstraction carries integer addresses; the cast is a direct bit pattern
// conversion because the caller has validated the address as a user-mode range.
auto ToPointer(std::uintptr_t address) noexcept -> void*
{
  // NOLINTNEXTLINE(performance-no-int-to-ptr)
  return reinterpret_cast<void*>(address);
}

auto FromPointer(const void* pointer) noexcept -> std::uintptr_t
{ return reinterpret_cast<std::uintptr_t>(pointer); }

class Win32MemoryOperations final : public MemoryOperations
{
 public:
  auto Query(std::uintptr_t address) -> Result<MemoryRegionInfo> override
  {
    if (address == 0)
    {
      return std::unexpected(
          Error{ErrorCode::MemoryQueryFailed, "null address is not queryable"});
    }

    MEMORY_BASIC_INFORMATION info{};
    const auto queried = VirtualQuery(ToPointer(address), &info, sizeof(info));
    if (queried == 0)
    {
      return std::unexpected(Error{ErrorCode::MemoryQueryFailed,
                                   "VirtualQuery failed", GetLastError()});
    }

    MemoryRegionInfo result{};
    result.base = FromPointer(info.BaseAddress);
    result.size = info.RegionSize;
    result.protection = FromWin32Protection(info.Protect);
    switch (info.State)
    {
      case MEM_FREE: result.state = PageState::Free; break;
      case MEM_RESERVE: result.state = PageState::Reserved; break;
      case MEM_COMMIT: result.state = PageState::Committed; break;
      default: result.state = PageState::Unknown; break;
    }
    return result;
  }

  auto Read(std::uintptr_t address, std::span<std::byte> out)
      -> Result<void> override
  {
    if (out.empty()) { return Ok(); }
    if (!IsValidRange(address, out.size()))
    {
      return std::unexpected(
          Error{ErrorCode::MemoryRangeInvalid, "read range is invalid"});
    }

    auto validation = ValidateRange(address, out.size(), true);
    if (!validation) { return std::unexpected(validation.error()); }

    std::memcpy(out.data(), ToPointer(address), out.size());
    return Ok();
  }

  auto Write(std::uintptr_t address, std::span<const std::byte> data)
      -> Result<void> override
  {
    if (data.empty()) { return Ok(); }
    if (!IsValidRange(address, data.size()))
    {
      return std::unexpected(
          Error{ErrorCode::MemoryRangeInvalid, "write range is invalid"});
    }

    auto validation = ValidateRange(address, data.size(), false);
    if (!validation) { return std::unexpected(validation.error()); }

    std::memcpy(ToPointer(address), data.data(), data.size());
    return Ok();
  }

  auto Protect(std::uintptr_t address, std::size_t size,
               PageProtection protection) -> Result<PageProtection> override
  {
    if (!IsValidRange(address, size))
    {
      return std::unexpected(
          Error{ErrorCode::MemoryRangeInvalid, "protection range is invalid"});
    }

    constexpr auto kKnownProtectionBits =
        static_cast<std::uint32_t>(PageProtection::Read) |
        static_cast<std::uint32_t>(PageProtection::Write) |
        static_cast<std::uint32_t>(PageProtection::Execute) |
        static_cast<std::uint32_t>(PageProtection::CopyOnWrite) |
        static_cast<std::uint32_t>(PageProtection::Guard) |
        static_cast<std::uint32_t>(PageProtection::NoCache) |
        static_cast<std::uint32_t>(PageProtection::WriteCombine);
    const auto raw_protection = static_cast<std::uint32_t>(protection);
    if ((raw_protection & ~kKnownProtectionBits) != 0 ||
        (HasProtection(protection, PageProtection::CopyOnWrite) &&
         !HasProtection(protection, PageProtection::Write)))
    {
      return std::unexpected(
          Error{ErrorCode::MemoryRangeInvalid, "protection is unsupported"});
    }

    const auto page_start = RoundDownToPageSize(address);
    const auto page_end = RoundUpToPageSize(address + size);
    if (page_end == 0 || page_end < page_start)
    {
      return std::unexpected(
          Error{ErrorCode::MemoryRangeInvalid, "protection range overflows"});
    }

    DWORD previous = 0;
    const auto native_protection = ToWin32Protection(protection);
    const auto ok = VirtualProtect(ToPointer(page_start), page_end - page_start,
                                   native_protection, &previous);
    if (ok == 0)
    {
      return std::unexpected(Error{ErrorCode::MemoryProtectionFailed,
                                   "VirtualProtect failed", GetLastError()});
    }
    return FromWin32Protection(previous);
  }

  auto Allocate(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return AllocateInternal(size, alignment, PAGE_READWRITE, 0); }

  auto AllocateExecutable(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  {
    // W^X direction: executable allocations start executable+read, and a
    // caller changes protection through ChangeProtection() to write.
    return AllocateInternal(size, alignment, PAGE_EXECUTE_READ, 0);
  }

  auto AllocateNear(const NearAllocationRequest& request)
      -> Result<Allocation> override
  {
    if (request.size == 0 || request.alignment == 0 ||
        !IsPowerOfTwo(request.alignment))
    {
      return std::unexpected(Error{ErrorCode::MemoryRangeInvalid,
                                   "near-allocation request is invalid"});
    }
    if (request.lowest_address >= request.highest_address_exclusive)
    {
      return std::unexpected(Error{ErrorCode::MemoryRangeInvalid,
                                   "near-allocation range is invalid"});
    }

    const auto rounded = RoundUpToPageSize(request.size);
    if (rounded == 0)
    {
      return std::unexpected(
          Error{ErrorCode::MemoryRangeInvalid, "size overflows"});
    }

    const auto alignment =
        static_cast<std::uintptr_t>(request.alignment) > kAllocationGranularity
            ? static_cast<std::uintptr_t>(request.alignment)
            : static_cast<std::uintptr_t>(kAllocationGranularity);
    constexpr auto kMinimumUserAddress = std::uintptr_t{0x10000};

    // Hard constraints: the whole allocation, rounded up to pages, must lie
    // inside [lowest, highest). Anchor is a search-order preference only.
    const auto high_limit = request.highest_address_exclusive;
    auto candidate_ok = [&](std::uintptr_t candidate) -> bool
    {
      return candidate >= request.lowest_address &&
             candidate >= kMinimumUserAddress && candidate < high_limit &&
             rounded <= high_limit - candidate;
    };

    auto low_aligned = AlignUp(request.lowest_address, alignment);
    if (low_aligned < request.lowest_address)
    {
      return std::unexpected(Error{ErrorCode::MemoryRangeInvalid,
                                   "near-allocation range overflows"});
    }
    if (low_aligned < kMinimumUserAddress)
    {
      low_aligned = AlignUp(kMinimumUserAddress, alignment);
    }

    const auto anchor =
        std::max(request.anchor == 0 ? request.lowest_address : request.anchor,
                 request.lowest_address);
    auto anchor_clamped = anchor;
    if (anchor_clamped >= high_limit) { anchor_clamped = high_limit - 1; }
    auto anchor_aligned = AlignUp(anchor_clamped, alignment);
    if (anchor_aligned < anchor_clamped || anchor_aligned < low_aligned)
    {
      anchor_aligned = low_aligned;
    }

    auto try_one = [&](std::uintptr_t candidate) -> Result<Allocation>
    {
      if (!candidate_ok(candidate))
      {
        return std::unexpected(
            Error{ErrorCode::MemoryRangeInvalid, "candidate out of range"});
      }
      return TryAllocateAt(candidate, request.size, alignment);
    };

    // Upward from the anchor first (deterministic, closest-first), then down.
    for (auto candidate = anchor_aligned; candidate < high_limit;)
    {
      if (high_limit - candidate < rounded) { break; }
      if (candidate_ok(candidate))
      {
        auto attempt = try_one(candidate);
        if (attempt) { return attempt; }
      }
      if (high_limit - candidate < alignment) { break; }
      candidate += alignment;
    }

    if (anchor_aligned > low_aligned)
    {
      for (auto candidate = anchor_aligned - alignment;
           candidate >= low_aligned;)
      {
        if (candidate_ok(candidate))
        {
          auto attempt = try_one(candidate);
          if (attempt) { return attempt; }
        }
        if (candidate - low_aligned < alignment) { break; }
        candidate -= alignment;
      }
    }

    return std::unexpected(Error{ErrorCode::MemoryNearAllocationFailed,
                                 "no allocation satisfies the near range"});
  }

  auto Free(std::uintptr_t base_address, std::size_t /*reserved_size*/) noexcept
      -> Result<void> override
  {
    if (base_address == 0) { return Ok(); }
    if (FreePages(ToPointer(base_address))) { return Ok(); }
    return std::unexpected(Error{ErrorCode::MemoryAllocationFailed,
                                 "VirtualFree failed", GetLastError()});
  }

  auto FlushInstructionCache(std::uintptr_t address, std::size_t size)
      -> Result<void> override
  {
    if (size == 0) { return Ok(); }
    if (!IsValidRange(address, size))
    {
      return std::unexpected(
          Error{ErrorCode::MemoryRangeInvalid, "flush range is invalid"});
    }

    auto validation = ValidateFlushRange(address, size);
    if (!validation) { return std::unexpected(validation.error()); }

    if (::FlushInstructionCache(GetCurrentProcess(), ToPointer(address),
                                size) == 0)
    {
      return std::unexpected(Error{ErrorCode::MemoryCacheFlushFailed,
                                   "FlushInstructionCache failed",
                                   GetLastError()});
    }
    return Ok();
  }

 private:
  auto ValidateRange(std::uintptr_t address, std::size_t size, bool for_read)
      -> Result<void>
  {
    const auto end = address + size;
    std::uintptr_t cursor = address;
    while (cursor < end)
    {
      auto region = Query(cursor);
      if (!region) { return std::unexpected(region.error()); }

      const bool usable =
          region->state == PageState::Committed &&
          !HasProtection(region->protection, PageProtection::Guard) &&
          HasProtection(region->protection, PageProtection::Read) &&
          (for_read ||
           HasProtection(region->protection, PageProtection::Write));
      if (!usable)
      {
        return std::unexpected(Error{
            for_read ? ErrorCode::MemoryReadFailed
                     : ErrorCode::MemoryWriteFailed,
            for_read ? "memory is not readable" : "memory is not writable"});
      }

      if (region->base > cursor || region->size == 0 ||
          region->base >
              std::numeric_limits<std::uintptr_t>::max() - region->size ||
          region->base + region->size <= cursor)
      {
        return std::unexpected(Error{for_read ? ErrorCode::MemoryReadFailed
                                              : ErrorCode::MemoryWriteFailed,
                                     "region does not advance"});
      }
      cursor = region->base + region->size;
    }
    return Ok();
  }

  auto ValidateFlushRange(std::uintptr_t address, std::size_t size)
      -> Result<void>
  {
    const auto end = address + size;
    std::uintptr_t cursor = address;
    while (cursor < end)
    {
      auto region = Query(cursor);
      if (!region) { return std::unexpected(region.error()); }
      if (region->state != PageState::Committed || region->base > cursor ||
          region->size == 0 ||
          region->base >
              std::numeric_limits<std::uintptr_t>::max() - region->size ||
          region->base + region->size <= cursor)
      {
        return std::unexpected(Error{ErrorCode::MemoryCacheFlushFailed,
                                     "cache flush range is not committed"});
      }
      cursor = region->base + region->size;
    }
    return Ok();
  }

  auto AllocateInternal(std::size_t size, std::size_t alignment,
                        std::uint32_t protection, std::uintptr_t fixed)
      -> Result<Allocation>
  {
    if (size == 0 || alignment == 0 || !IsPowerOfTwo(alignment))
    {
      return std::unexpected(Error{ErrorCode::MemoryRangeInvalid,
                                   "allocation request is invalid"});
    }

    const auto rounded = RoundUpToPageSize(size);
    if (rounded == 0)
    {
      return std::unexpected(
          Error{ErrorCode::MemoryRangeInvalid, "allocation size overflows"});
    }

    const auto requested_alignment = static_cast<std::uintptr_t>(alignment);
    const bool needs_over_reserve =
        requested_alignment > kAllocationGranularity;
    if (needs_over_reserve &&
        rounded > static_cast<std::size_t>(
                      std::numeric_limits<std::uintptr_t>::max() -
                      requested_alignment))
    {
      return std::unexpected(
          Error{ErrorCode::MemoryRangeInvalid, "allocation request overflows"});
    }

    std::uint32_t last_error = 0;
    const auto* base = static_cast<void*>(nullptr);
    std::size_t reserved = rounded;
    if (fixed != 0)
    {
      if (fixed % requested_alignment != 0)
      {
        return std::unexpected(Error{ErrorCode::MemoryRangeInvalid,
                                     "fixed address is misaligned"});
      }
      base = AllocatePagesAt(fixed, rounded, last_error);
    }
    else if (needs_over_reserve)
    {
      // Reserve extra so the returned aligned start still has `rounded` bytes.
      reserved = rounded + static_cast<std::size_t>(requested_alignment);
      base =
          VirtualAlloc(nullptr, reserved, MEM_RESERVE | MEM_COMMIT, protection);
      if (base == nullptr) { last_error = GetLastError(); }
    }
    else
    {
      // VirtualAlloc returns 64 KiB aligned memory, which satisfies any
      // alignment up to the allocation granularity.
      base =
          VirtualAlloc(nullptr, rounded, MEM_RESERVE | MEM_COMMIT, protection);
      if (base == nullptr) { last_error = GetLastError(); }
    }

    if (base == nullptr)
    {
      return std::unexpected(Error{ErrorCode::MemoryAllocationFailed,
                                   "VirtualAlloc failed", last_error});
    }

    const auto raw = FromPointer(base);
    const auto effective_alignment =
        needs_over_reserve
            ? requested_alignment
            : static_cast<std::uintptr_t>(kAllocationGranularity);
    const auto aligned = AlignUp(raw, effective_alignment);
    return Allocation(*this, raw, aligned, size, reserved);
  }

  auto TryAllocateAt(std::uintptr_t address, std::size_t size,
                     std::size_t alignment) -> Result<Allocation>
  {
    // The candidate is already aligned to `alignment` and lies inside the
    // hard range constraints checked by the caller.
    return AllocateInternal(size, alignment, PAGE_EXECUTE_READ, address);
  }
};

}  // namespace

auto ToWin32Protection(PageProtection protection) -> std::uint32_t
{
  const bool read = HasProtection(protection, PageProtection::Read);
  const bool write = HasProtection(protection, PageProtection::Write);
  const bool execute = HasProtection(protection, PageProtection::Execute);
  const bool copy = HasProtection(protection, PageProtection::CopyOnWrite);

  std::uint32_t base = PAGE_NOACCESS;
  if (execute)
  {
    if (write && copy) { base = PAGE_EXECUTE_WRITECOPY; }
    else if (write) { base = PAGE_EXECUTE_READWRITE; }
    else if (read) { base = PAGE_EXECUTE_READ; }
    else
    {
      base = PAGE_EXECUTE;
    }
  }
  else
  {
    if (write && copy) { base = PAGE_WRITECOPY; }
    else if (write) { base = PAGE_READWRITE; }
    else if (read) { base = PAGE_READONLY; }
    else
    {
      base = PAGE_NOACCESS;
    }
  }

  if (HasProtection(protection, PageProtection::NoCache))
  {
    base |= PAGE_NOCACHE;
  }
  if (HasProtection(protection, PageProtection::WriteCombine))
  {
    base |= PAGE_WRITECOMBINE;
  }
  if (HasProtection(protection, PageProtection::Guard))
  {
    base = PAGE_GUARD | (base & 0xFFU);
  }
  return base;
}

auto FromWin32Protection(std::uint32_t protection) -> PageProtection
{
  auto result = FromBaseProtection(protection);
  if ((protection & PAGE_NOCACHE) != 0)
  {
    result = result | PageProtection::NoCache;
  }
  if ((protection & PAGE_WRITECOMBINE) != 0)
  {
    result = result | PageProtection::WriteCombine;
  }
  if ((protection & PAGE_GUARD) != 0)
  {
    result = result | PageProtection::Guard;
  }
  return result;
}

auto RoundUpToPageSize(std::size_t size) noexcept -> std::size_t
{
  if (size == 0) { return 0; }
  if (size > std::numeric_limits<std::size_t>::max() - (kPageSize - 1))
  {
    return 0;
  }
  return (size + (kPageSize - 1)) & ~(kPageSize - 1);
}

auto RoundDownToPageSize(std::uintptr_t address) noexcept -> std::uintptr_t
{ return address & ~static_cast<std::uintptr_t>(kPageSize - 1); }

auto AllocatePagesAt(std::uintptr_t address, std::size_t size,
                     std::uint32_t& last_error) noexcept -> void*
{
  const auto rounded = RoundUpToPageSize(size);
  if (rounded == 0)
  {
    last_error = ERROR_INVALID_PARAMETER;
    return nullptr;
  }
  if (address == 0)
  {
    last_error = ERROR_INVALID_ADDRESS;
    return nullptr;
  }

  void* base = VirtualAlloc(ToPointer(address), rounded,
                            MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READ);
  if (base == nullptr) { last_error = GetLastError(); }
  return base;
}

auto FreePages(void* base) noexcept -> bool
{
  if (base == nullptr) { return true; }
  return VirtualFree(base, 0, MEM_RELEASE) != 0;
}

auto CreateWin32MemoryOperations() -> std::unique_ptr<MemoryOperations>
{ return std::make_unique<Win32MemoryOperations>(); }

}  // namespace VeilHook::win32
