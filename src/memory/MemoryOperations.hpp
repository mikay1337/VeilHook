// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_MEMORYOPERATIONS_HPP
#define VEILHOOK_MEMORYOPERATIONS_HPP

//==============================================================================
// Stage 1 memory abstraction (PRD §4.2, §12 Stage 1; ADR-0003).
//
// Internal interface: every platform memory operation lives behind
// MemoryOperations. Core code never calls Win32 directly (PRD §10.3).
//==============================================================================

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <ranges>
#include <span>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"

namespace VeilHook
{

//------------------------------------------------------------------------------
// Page protection (project-owned vocabulary, independent of PAGE_* constants)
//------------------------------------------------------------------------------
enum class PageProtection : std::uint8_t
{
  None = 0,
  Read = 1U << 0,
  Write = 1U << 1,
  Execute = 1U << 2,
  CopyOnWrite = 1U << 3,
  Guard = 1U << 4,
  NoCache = 1U << 5,
  WriteCombine = 1U << 6,
};

constexpr auto operator|(PageProtection lhs, PageProtection rhs) noexcept
    -> PageProtection
{
  return static_cast<PageProtection>(static_cast<std::uint32_t>(lhs) |
                                     static_cast<std::uint32_t>(rhs));
}

constexpr auto operator&(PageProtection lhs, PageProtection rhs) noexcept
    -> PageProtection
{
  return static_cast<PageProtection>(static_cast<std::uint32_t>(lhs) &
                                     static_cast<std::uint32_t>(rhs));
}

constexpr auto HasProtection(PageProtection value, PageProtection flag) noexcept
    -> bool
{ return (value & flag) == flag; }

enum class PageState : std::uint8_t
{
  Free,
  Reserved,
  Committed,
  Unknown,
};

struct MemoryRegionInfo
{
  std::uintptr_t base = 0;
  std::size_t size = 0;
  PageProtection protection = PageProtection::None;
  PageState state = PageState::Unknown;

  [[nodiscard]] constexpr auto readability() const noexcept -> bool
  {
    return state == PageState::Committed &&
           HasProtection(protection, PageProtection::Read) &&
           !HasProtection(protection, PageProtection::Guard);
  }

  [[nodiscard]] constexpr auto writability() const noexcept -> bool
  {
    return state == PageState::Committed &&
           HasProtection(protection, PageProtection::Write) &&
           !HasProtection(protection, PageProtection::Guard);
  }

  [[nodiscard]] constexpr auto executability() const noexcept -> bool
  {
    return state == PageState::Committed &&
           HasProtection(protection, PageProtection::Execute) &&
           !HasProtection(protection, PageProtection::Guard);
  }
};

//------------------------------------------------------------------------------
// Near-allocation request
//
// Hard constraints: the returned allocation's visible address is aligned to
// `alignment` (a power of two; the backend may enforce allocation granularity)
// and the allocation (page-rounded to a whole number of pages) lies entirely
// inside [lowest_address, highest_address_exclusive). `anchor` is a
// search-order preference only (zero selects `lowest_address`); the backend
// never allocates outside the range and returns MemoryNearAllocationFailed when
// no candidate satisfies the constraints. The relocation layer derives these
// values from architecture branch reachability; the memory backend does not
// understand instruction encoding.
//------------------------------------------------------------------------------
struct NearAllocationRequest
{
  std::uintptr_t anchor = 0;
  std::uintptr_t lowest_address = 0;
  std::uintptr_t highest_address_exclusive = 0;
  std::size_t size = 0;
  std::size_t alignment = 1;
};

struct ProtectionSpan
{
  std::uintptr_t address = 0;
  std::size_t size = 0;
  PageProtection previous = PageProtection::None;
};

using RestoreFailureHandler = void (*)(void* context,
                                       const Error& error) noexcept;

class MemoryOperations;
class ProtectionGuard;
class Allocation;

//------------------------------------------------------------------------------
// ProtectionGuard
//
// Explicit restore() returns Result<void>. The non-throwing destructor attempts
// restoration if still active; a fallback failure is recorded on the backend
// (and delivered to the optional handler if one was supplied), never silently
// discarded. Move-only; must not outlive the MemoryOperations that created it.
//------------------------------------------------------------------------------
class ProtectionGuard
{
 public:
  ProtectionGuard() = delete;
  ~ProtectionGuard() noexcept;

  ProtectionGuard(const ProtectionGuard&) = delete;
  auto operator=(const ProtectionGuard&) = delete;

  ProtectionGuard(ProtectionGuard&& other) noexcept;
  auto operator=(ProtectionGuard&& other) noexcept -> ProtectionGuard&;

  // Explicit restoration. No-op success when inactive. On failure the guard
  // stays active so the caller may retry and the destructor still falls back.
  [[nodiscard]] auto restore() noexcept -> Result<void>;

  [[nodiscard]] auto active() const noexcept -> bool;
  [[nodiscard]] auto address() const noexcept -> std::uintptr_t;
  [[nodiscard]] auto size() const noexcept -> std::size_t;

 private:
  friend class MemoryOperations;

  ProtectionGuard(MemoryOperations& operations,
                  std::vector<ProtectionSpan> spans,
                  RestoreFailureHandler handler, void* context) noexcept;

  auto restore_fallback() noexcept -> void;

  MemoryOperations* operations_ = nullptr;
  std::vector<ProtectionSpan> spans_;
  RestoreFailureHandler handler_ = nullptr;
  void* context_ = nullptr;
};

//------------------------------------------------------------------------------
// Allocation
//
// Move-only owning handle. The destructor releases the allocation through the
// creating backend; explicit Release() lets a caller observe failure. The
// moved-from handle is invalid. The handle must not outlive its backend.
//------------------------------------------------------------------------------
class Allocation
{
 public:
  Allocation() = delete;
  ~Allocation() noexcept;

  Allocation(const Allocation&) = delete;
  auto operator=(const Allocation&) = delete;

  Allocation(Allocation&& other) noexcept;
  auto operator=(Allocation&& other) noexcept -> Allocation&;

  [[nodiscard]] auto Release() noexcept -> Result<void>;

  [[nodiscard]] auto valid() const noexcept -> bool;
  [[nodiscard]] auto address() const noexcept -> std::uintptr_t;
  [[nodiscard]] auto size() const noexcept -> std::size_t;

  // Constructed by a MemoryOperations implementation. base_address is the
  // address passed to Free; address is the caller-visible (possibly aligned)
  // start of the allocation; reserved_size is the full reserved extent.
  Allocation(MemoryOperations& operations, std::uintptr_t base_address,
             std::uintptr_t address, std::size_t size,
             std::size_t reserved_size) noexcept;

 private:
  friend class MemoryOperations;

  MemoryOperations* operations_ = nullptr;
  std::uintptr_t base_address_ = 0;
  std::uintptr_t address_ = 0;
  std::size_t size_ = 0;
  std::size_t reserved_size_ = 0;
};

//------------------------------------------------------------------------------
// MemoryOperations
//------------------------------------------------------------------------------
class MemoryOperations
{
 public:
  MemoryOperations() = default;
  virtual ~MemoryOperations() = default;

  MemoryOperations(const MemoryOperations&) = delete;
  auto operator=(const MemoryOperations&) = delete;
  MemoryOperations(MemoryOperations&&) = delete;
  auto operator=(MemoryOperations&&) = delete;

  // Query reports region information at query time; it is not a promise that
  // a later Read/Write/Protect succeeds. Read and Write independently validate
  // and report runtime failures.
  virtual auto Query(std::uintptr_t address) -> Result<MemoryRegionInfo> = 0;
  virtual auto Read(std::uintptr_t address, std::span<std::byte> out)
      -> Result<void> = 0;
  virtual auto Write(std::uintptr_t address, std::span<const std::byte> data)
      -> Result<void> = 0;

  // Applies protection to pages covering [address, address + size) and returns
  // the previous protection for that range. Prefer ChangeProtection() for RAII
  // restoration and for ranges spanning multiple regions.
  virtual auto Protect(std::uintptr_t address, std::size_t size,
                       PageProtection protection) -> Result<PageProtection> = 0;

  virtual auto Allocate(std::size_t size, std::size_t alignment)
      -> Result<Allocation> = 0;
  virtual auto AllocateExecutable(std::size_t size, std::size_t alignment)
      -> Result<Allocation> = 0;
  virtual auto AllocateNear(const NearAllocationRequest& request)
      -> Result<Allocation> = 0;

  // base_address is Allocation's base (not necessarily its aligned address).
  virtual auto Free(std::uintptr_t base_address,
                    std::size_t reserved_size) noexcept -> Result<void> = 0;

  virtual auto FlushInstructionCache(std::uintptr_t address, std::size_t size)
      -> Result<void> = 0;

  // Queries every region covered by [address, address + size), applies the new
  // protection, and returns a guard that restores each region's previous
  // protection. On a partial failure it rolls back what was already applied;
  // if rollback itself fails it reports MemoryProtectionRestoreFailed.
  [[nodiscard]] auto ChangeProtection(std::uintptr_t address, std::size_t size,
                                      PageProtection protection,
                                      RestoreFailureHandler handler = nullptr,
                                      void* context = nullptr) noexcept
      -> Result<ProtectionGuard>;

  [[nodiscard]] auto DestructorRestoreFailures() const noexcept
      -> std::uint64_t;
  [[nodiscard]] auto LastDestructorRestoreFailure() const noexcept -> ErrorCode;
  [[nodiscard]] auto DestructorReleaseFailures() const noexcept
      -> std::uint64_t;
  [[nodiscard]] auto LastDestructorReleaseFailure() const noexcept -> ErrorCode;

 protected:
  auto RecordDestructorRestoreFailure(const Error& error) noexcept -> void;
  auto RecordDestructorReleaseFailure(const Error& error) noexcept -> void;

 private:
  friend class ProtectionGuard;
  friend class Allocation;

  std::atomic<std::uint64_t> destructor_restore_failures_{0};
  std::atomic<std::uint16_t> last_destructor_restore_failure_{
      static_cast<std::uint16_t>(ErrorCode::None)};
  std::atomic<std::uint64_t> destructor_release_failures_{0};
  std::atomic<std::uint16_t> last_destructor_release_failure_{
      static_cast<std::uint16_t>(ErrorCode::None)};
};

//------------------------------------------------------------------------------
// Inline definitions
//------------------------------------------------------------------------------
inline ProtectionGuard::ProtectionGuard(MemoryOperations& operations,
                                        std::vector<ProtectionSpan> spans,
                                        RestoreFailureHandler handler,
                                        void* context) noexcept
    : operations_(&operations),
      spans_(std::move(spans)),
      handler_(handler),
      context_(context)
{
}

inline ProtectionGuard::~ProtectionGuard() noexcept { restore_fallback(); }

inline ProtectionGuard::ProtectionGuard(ProtectionGuard&& other) noexcept
    : operations_(other.operations_),
      spans_(std::move(other.spans_)),
      handler_(other.handler_),
      context_(other.context_)
{
  other.operations_ = nullptr;
  other.handler_ = nullptr;
  other.context_ = nullptr;
  other.spans_.clear();
}

inline auto ProtectionGuard::operator=(ProtectionGuard&& other) noexcept
    -> ProtectionGuard&
{
  if (this != &other)
  {
    restore_fallback();
    operations_ = other.operations_;
    spans_ = std::move(other.spans_);
    handler_ = other.handler_;
    context_ = other.context_;
    other.operations_ = nullptr;
    other.handler_ = nullptr;
    other.context_ = nullptr;
    other.spans_.clear();
  }
  return *this;
}

inline auto ProtectionGuard::restore() noexcept -> Result<void>
{
  if (operations_ == nullptr || spans_.empty()) { return Ok(); }

  bool failed = false;
  Error first_error{};
  for (const auto& span : spans_)
  {
    auto result = operations_->Protect(span.address, span.size, span.previous);
    if (!result)
    {
      if (!failed)
      {
        first_error =
            Error{ErrorCode::MemoryProtectionRestoreFailed,
                  "protection restore failed", result.error().PlatformCode()};
        failed = true;
      }
    }
  }

  if (failed) { return std::unexpected(first_error); }

  operations_ = nullptr;
  spans_.clear();
  return Ok();
}

inline auto ProtectionGuard::restore_fallback() noexcept -> void
{
  if (operations_ == nullptr || spans_.empty())
  {
    operations_ = nullptr;
    spans_.clear();
    return;
  }

  auto result = restore();
  if (!result && operations_ != nullptr)
  {
    operations_->RecordDestructorRestoreFailure(result.error());
    if (handler_ != nullptr) { handler_(context_, result.error()); }
  }
  else
  {
    operations_ = nullptr;
    spans_.clear();
  }
}

inline auto ProtectionGuard::active() const noexcept -> bool
{ return operations_ != nullptr && !spans_.empty(); }

inline auto ProtectionGuard::address() const noexcept -> std::uintptr_t
{ return spans_.empty() ? 0 : spans_.front().address; }

inline auto ProtectionGuard::size() const noexcept -> std::size_t
{
  std::size_t total = 0;
  for (const auto& span : spans_) { total += span.size; }
  return total;
}

inline Allocation::Allocation(MemoryOperations& operations,
                              std::uintptr_t base_address,
                              std::uintptr_t address, std::size_t size,
                              std::size_t reserved_size) noexcept
    : operations_(&operations),
      base_address_(base_address),
      address_(address),
      size_(size),
      reserved_size_(reserved_size)
{
}

inline Allocation::~Allocation() noexcept
{
  if (operations_ != nullptr)
  {
    auto result = Release();
    if (!result)
    {
      operations_->RecordDestructorReleaseFailure(result.error());
    }
  }
}

inline Allocation::Allocation(Allocation&& other) noexcept
    : operations_(other.operations_),
      base_address_(other.base_address_),
      address_(other.address_),
      size_(other.size_),
      reserved_size_(other.reserved_size_)
{
  other.operations_ = nullptr;
  other.base_address_ = 0;
  other.address_ = 0;
  other.size_ = 0;
  other.reserved_size_ = 0;
}

inline auto Allocation::operator=(Allocation&& other) noexcept -> Allocation&
{
  if (this != &other)
  {
    if (operations_ != nullptr)
    {
      auto result = Release();
      if (!result)
      {
        operations_->RecordDestructorReleaseFailure(result.error());
        operations_ = nullptr;
      }
    }
    operations_ = other.operations_;
    base_address_ = other.base_address_;
    address_ = other.address_;
    size_ = other.size_;
    reserved_size_ = other.reserved_size_;
    other.operations_ = nullptr;
    other.base_address_ = 0;
    other.address_ = 0;
    other.size_ = 0;
    other.reserved_size_ = 0;
  }
  return *this;
}

inline auto Allocation::Release() noexcept -> Result<void>
{
  if (operations_ == nullptr) { return Ok(); }

  auto result = operations_->Free(base_address_, reserved_size_);
  if (result)
  {
    operations_ = nullptr;
    base_address_ = 0;
    address_ = 0;
    size_ = 0;
    reserved_size_ = 0;
  }
  return result;
}

inline auto Allocation::valid() const noexcept -> bool
{ return operations_ != nullptr; }

inline auto Allocation::address() const noexcept -> std::uintptr_t
{ return address_; }

inline auto Allocation::size() const noexcept -> std::size_t { return size_; }

inline auto MemoryOperations::ChangeProtection(std::uintptr_t address,
                                               std::size_t size,
                                               PageProtection protection,
                                               RestoreFailureHandler handler,
                                               void* context) noexcept
    -> Result<ProtectionGuard>
{
  if (size == 0 || address == 0 ||
      address > std::numeric_limits<std::uintptr_t>::max() - size)
  {
    return std::unexpected(
        Error{ErrorCode::MemoryRangeInvalid, "protection range is invalid"});
  }

  try
  {
    const auto end = address + size;
    std::vector<ProtectionSpan> spans;
    std::uintptr_t cursor = address;
    while (cursor < end)
    {
      auto region = Query(cursor);
      if (!region) { return std::unexpected(region.error()); }
      if (region->state != PageState::Committed)
      {
        return std::unexpected(Error{ErrorCode::MemoryProtectionFailed,
                                     "protection range is not committed"});
      }
      if (region->base > cursor)
      {
        return std::unexpected(Error{ErrorCode::MemoryProtectionFailed,
                                     "memory region does not cover range"});
      }
      if (region->size == 0 ||
          region->base >
              std::numeric_limits<std::uintptr_t>::max() - region->size)
      {
        return std::unexpected(Error{ErrorCode::MemoryProtectionFailed,
                                     "memory region bounds are invalid"});
      }

      const auto region_end = region->base + region->size;
      if (region_end <= cursor)
      {
        return std::unexpected(Error{ErrorCode::MemoryProtectionFailed,
                                     "memory region did not advance"});
      }
      const auto span_end = end < region_end ? end : region_end;
      spans.push_back(ProtectionSpan{.address = cursor,
                                     .size = span_end - cursor,
                                     .previous = region->protection});
      cursor = span_end;
    }

    std::vector<ProtectionSpan> applied;
    applied.reserve(spans.size());
    for (const auto& span : spans)
    {
      auto previous = Protect(span.address, span.size, protection);
      if (!previous)
      {
        bool rollback_failed = false;
        std::uint32_t rollback_platform_code = 0;
        for (auto& entry : std::ranges::reverse_view(applied))
        {
          auto rollback = Protect(entry.address, entry.size, entry.previous);
          if (!rollback)
          {
            if (!rollback_failed)
            {
              rollback_platform_code = rollback.error().PlatformCode();
            }
            rollback_failed = true;
          }
        }
        if (rollback_failed)
        {
          return std::unexpected(
              Error{ErrorCode::MemoryProtectionRestoreFailed,
                    "rollback of partial protection change failed",
                    rollback_platform_code});
        }
        return std::unexpected(previous.error());
      }
      applied.push_back(ProtectionSpan{
          .address = span.address, .size = span.size, .previous = *previous});
    }

    return ProtectionGuard(*this, std::move(applied), handler, context);
  }
  catch (...)
  {
    // Vectors can only throw on resource exhaustion, and both are built before
    // the first Protect() call. A throwing Protect() would violate the
    // MemoryOperations contract; this guard keeps ChangeProtection noexcept.
    return std::unexpected(Error{ErrorCode::InternalInvariantViolated,
                                 "protection change could not allocate state"});
  }
}

inline auto MemoryOperations::DestructorRestoreFailures() const noexcept
    -> std::uint64_t
{ return destructor_restore_failures_.load(); }

inline auto MemoryOperations::LastDestructorRestoreFailure() const noexcept
    -> ErrorCode
{ return static_cast<ErrorCode>(last_destructor_restore_failure_.load()); }

inline auto MemoryOperations::DestructorReleaseFailures() const noexcept
    -> std::uint64_t
{ return destructor_release_failures_.load(); }

inline auto MemoryOperations::LastDestructorReleaseFailure() const noexcept
    -> ErrorCode
{ return static_cast<ErrorCode>(last_destructor_release_failure_.load()); }

inline auto MemoryOperations::RecordDestructorRestoreFailure(
    const Error& error) noexcept -> void
{
  destructor_restore_failures_.fetch_add(1);
  last_destructor_restore_failure_.store(
      static_cast<std::uint16_t>(error.Code()));
}

inline auto MemoryOperations::RecordDestructorReleaseFailure(
    const Error& error) noexcept -> void
{
  destructor_release_failures_.fetch_add(1);
  last_destructor_release_failure_.store(
      static_cast<std::uint16_t>(error.Code()));
}

// Creates the memory backend compiled for this target. When no memory backend
// is compiled for the configuration (unsupported opt-in build), the returned
// backend fails every operation with UnsupportedCapability rather than acting
// as a placeholder (PRD §10.3, ADR-0003 item 1).
//
// VEILHOOK_API is required so the internal test executables can reach the
// factory from the shared-library build; this header is not installed.
[[nodiscard]] VEILHOOK_API auto CreatePlatformMemoryOperations()
    -> std::unique_ptr<MemoryOperations>;

}  // namespace VeilHook

#endif  // VEILHOOK_MEMORYOPERATIONS_HPP
