//==============================================================================
// Stage 1 unit tests: memory abstraction logic and failure paths using a fake
// MemoryOperations (PRD §12 Stage 1; ADR-0003).
//
// Failure injection lives in this test double, not in the production API
// (ADR-0003 open question: failure injection).
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <set>
#include <snitch/snitch.hpp>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

#include "memory/MemoryOperations.hpp"
#include "memory/UnsupportedMemoryOperations.hpp"

using namespace VeilHook;

//------------------------------------------------------------------------------
// Compile-time contract for the Stage 1 handles
//------------------------------------------------------------------------------
static_assert(!std::is_default_constructible_v<Allocation>);
static_assert(!std::is_copy_constructible_v<Allocation>);
static_assert(!std::is_copy_assignable_v<Allocation>);
static_assert(std::is_nothrow_move_constructible_v<Allocation>);
static_assert(std::is_nothrow_move_assignable_v<Allocation>);
static_assert(std::is_nothrow_destructible_v<Allocation>);
static_assert(std::same_as<decltype(std::declval<Allocation&>().Release()),
                           Result<void>>);

static_assert(!std::is_default_constructible_v<ProtectionGuard>);
static_assert(!std::is_copy_constructible_v<ProtectionGuard>);
static_assert(!std::is_copy_assignable_v<ProtectionGuard>);
static_assert(std::is_nothrow_move_constructible_v<ProtectionGuard>);
static_assert(std::is_nothrow_move_assignable_v<ProtectionGuard>);
static_assert(std::is_nothrow_destructible_v<ProtectionGuard>);
static_assert(std::same_as<decltype(std::declval<ProtectionGuard&>().restore()),
                           Result<void>>);
static_assert(noexcept(std::declval<ProtectionGuard&>().restore()));
static_assert(
    std::same_as<decltype(std::declval<MemoryOperations&>().ChangeProtection(
                     0, 0, PageProtection::None)),
                 Result<ProtectionGuard>>);

namespace
{

struct FakeRegion
{
  std::uintptr_t base = 0;
  std::size_t size = 0;
  PageProtection protection = PageProtection::None;
  PageState state = PageState::Committed;
};

struct ProtectCall
{
  std::uintptr_t address = 0;
  std::size_t size = 0;
  PageProtection protection = PageProtection::None;
};

class FakeMemoryOperations final : public MemoryOperations
{
 public:
  std::vector<FakeRegion> regions;
  std::vector<ProtectCall> protect_calls;
  std::vector<std::uintptr_t> freed_addresses;

  // Failure injection: calls are numbered from 1 in call order.
  std::set<std::size_t> fail_on_calls;
  bool fail_all_protects = false;
  std::uint32_t protect_failure_code = 0;
  bool fail_free = false;
  std::uint32_t free_failure_code = 0;

  std::uintptr_t next_allocation_base = 0x100000;
  std::size_t next_allocation_size = 0;

  void AddRegion(std::uintptr_t base, std::size_t size,
                 PageProtection protection,
                 PageState state = PageState::Committed)
  {
    regions.push_back(FakeRegion{
        .base = base, .size = size, .protection = protection, .state = state});
  }

  auto Query(std::uintptr_t address) -> Result<MemoryRegionInfo> override
  {
    for (const auto& region : regions)
    {
      if (address >= region.base && address - region.base < region.size)
      {
        return MemoryRegionInfo{.base = region.base,
                                .size = region.size,
                                .protection = region.protection,
                                .state = region.state};
      }
    }
    return Fail(ErrorCode::MemoryQueryFailed, "fake: no region", 87);
  }

  auto Read(std::uintptr_t /*address*/, std::span<std::byte> /*out*/)
      -> Result<void> override
  { return Fail(ErrorCode::UnsupportedCapability, "fake: read unused"); }

  auto Write(std::uintptr_t /*address*/, std::span<const std::byte> /*data*/)
      -> Result<void> override
  { return Fail(ErrorCode::UnsupportedCapability, "fake: write unused"); }

  auto Protect(std::uintptr_t address, std::size_t size,
               PageProtection protection) -> Result<PageProtection> override
  {
    protect_calls.push_back(ProtectCall{
        .address = address, .size = size, .protection = protection});
    const auto call_number = protect_calls.size();
    if (fail_all_protects || fail_on_calls.contains(call_number))
    {
      return Fail(ErrorCode::MemoryProtectionFailed,
                  "fake: injected protect failure", protect_failure_code);
    }

    for (auto& region : regions)
    {
      if (address >= region.base && address - region.base < region.size &&
          size <= region.size - (address - region.base))
      {
        const auto previous = region.protection;
        region.protection = protection;
        return previous;
      }
    }
    return Fail(ErrorCode::MemoryProtectionFailed,
                "fake: protect outside region", 487);
  }

  auto Allocate(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return MakeAllocation(size, alignment); }

  auto AllocateExecutable(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return MakeAllocation(size, alignment); }

  auto AllocateNear(const NearAllocationRequest& /*request*/)
      -> Result<Allocation> override
  {
    return Fail(ErrorCode::MemoryNearAllocationFailed,
                "fake: near allocation unused");
  }

  auto Free(std::uintptr_t base_address, std::size_t /*reserved_size*/) noexcept
      -> Result<void> override
  {
    try
    {
      freed_addresses.push_back(base_address);
    }
    catch (...)
    {
      return Fail(ErrorCode::MemoryAllocationFailed,
                  "fake: could not record free");
    }
    if (fail_free)
    {
      return Fail(ErrorCode::MemoryAllocationFailed,
                  "fake: injected free failure", free_failure_code);
    }
    return Ok();
  }

  auto FlushInstructionCache(std::uintptr_t /*address*/, std::size_t /*size*/)
      -> Result<void> override
  { return Ok(); }

 private:
  auto MakeAllocation(std::size_t size, std::size_t alignment)
      -> Result<Allocation>
  {
    if (size == 0 || alignment == 0)
    {
      return Fail(ErrorCode::MemoryRangeInvalid, "fake: invalid allocation");
    }
    const auto base = next_allocation_base;
    next_allocation_base += 0x10000;
    next_allocation_size = size;
    return Allocation(*this, base, base, size, 0x1000);
  }
};

struct HandlerState
{
  int calls = 0;
  ErrorCode code = ErrorCode::None;
  std::uint32_t platform_code = 0;
};

void OnRestoreFailure(void* context, const Error& error) noexcept
{
  auto* state = static_cast<HandlerState*>(context);
  ++state->calls;
  state->code = error.Code();
  state->platform_code = error.PlatformCode();
}

}  // namespace

TEST_CASE("ChangeProtection spans regions and restores each span",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  operations.AddRegion(0x10000, 0x1000, PageProtection::Read);
  operations.AddRegion(0x11000, 0x1000,
                       PageProtection::Read | PageProtection::Write);
  operations.AddRegion(0x12000, 0x1000, PageProtection::Execute);

  auto changed = operations.ChangeProtection(
      0x10800, 0x1000, PageProtection::Read | PageProtection::Write);
  REQUIRE(changed.has_value());
  auto& guard = *changed;
  CHECK(guard.active());
  CHECK(guard.address() == 0x10800);
  CHECK(guard.size() == 0x1000);

  // Two spans: [0x10800, 0x11000) and [0x11000, 0x11800).
  REQUIRE(operations.protect_calls.size() == 2);
  CHECK(operations.protect_calls[0].address == 0x10800);
  CHECK(operations.protect_calls[0].size == 0x800);
  CHECK(operations.protect_calls[1].address == 0x11000);
  CHECK(operations.protect_calls[1].size == 0x800);

  auto restored = guard.restore();
  REQUIRE(restored.has_value());
  CHECK_FALSE(guard.active());
  REQUIRE(operations.protect_calls.size() == 4);
  CHECK(operations.protect_calls[2].address == 0x10800);
  CHECK(operations.protect_calls[2].protection == PageProtection::Read);
  CHECK(operations.protect_calls[3].address == 0x11000);
  CHECK(operations.protect_calls[3].protection ==
        (PageProtection::Read | PageProtection::Write));

  // Restoring an inactive guard is a no-op success.
  auto again = guard.restore();
  CHECK(again.has_value());
  CHECK(operations.protect_calls.size() == 4);
  CHECK(operations.Query(0x10800)->protection == PageProtection::Read);
}

TEST_CASE("ProtectionGuard is move-only and moving transfers the obligation",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  operations.AddRegion(0x10000, 0x2000, PageProtection::Read);

  {
    auto changed = operations.ChangeProtection(
        0x10000, 0x1000, PageProtection::Read | PageProtection::Write);
    REQUIRE(changed.has_value());
    auto original = std::move(*changed);
    CHECK(original.active());

    const ProtectionGuard moved_to = std::move(original);
    CHECK(moved_to.active());
    // Moved-from restore is a no-op, no extra Protect call. Inspecting a
    // moved-from guard is intentional here because the contract specifies its
    // inactive state, so the linter warnings are suppressed.
    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    CHECK(original.restore().has_value());
    CHECK(operations.protect_calls.size() == 1);
    // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    CHECK_FALSE(original.active());
  }

  // The moved-to guard restored on destruction as well as explicit call.
  CHECK(operations.protect_calls.size() == 2);
}

TEST_CASE("Failed explicit restore keeps the guard active and retryable",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  operations.AddRegion(0x10000, 0x1000, PageProtection::Read);

  auto changed =
      operations.ChangeProtection(0x10000, 0x1000, PageProtection::Execute);
  REQUIRE(changed.has_value());
  auto& guard = *changed;

  operations.fail_on_calls.insert(operations.protect_calls.size() + 1);
  operations.protect_failure_code = 0x57;
  auto failed = guard.restore();
  REQUIRE_FALSE(failed.has_value());
  CHECK(failed.error().Code() == ErrorCode::MemoryProtectionRestoreFailed);
  CHECK(failed.error().PlatformCode() == 0x57);
  CHECK(guard.active());
  // A failed explicit restore is not a destructor fallback failure.
  CHECK(operations.DestructorRestoreFailures() == 0);

  auto retried = guard.restore();
  CHECK(retried.has_value());
  CHECK_FALSE(guard.active());
  CHECK(operations.Query(0x10000)->protection == PageProtection::Read);
}

TEST_CASE("Destructor fallback records restore failure and invokes handler",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  operations.AddRegion(0x10000, 0x1000, PageProtection::Read);
  HandlerState handler_state;

  {
    auto changed =
        operations.ChangeProtection(0x10000, 0x1000, PageProtection::Execute,
                                    &OnRestoreFailure, &handler_state);
    REQUIRE(changed.has_value());

    // Make the fallback restore fail.
    operations.fail_all_protects = true;
    operations.protect_failure_code = 0x2A;
  }

  CHECK(operations.DestructorRestoreFailures() == 1);
  CHECK(operations.LastDestructorRestoreFailure() ==
        ErrorCode::MemoryProtectionRestoreFailed);
  CHECK(handler_state.calls == 1);
  CHECK(handler_state.code == ErrorCode::MemoryProtectionRestoreFailed);
  CHECK(handler_state.platform_code == 0x2A);
}

TEST_CASE("Destructor fallback failure is observable without a handler",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  operations.AddRegion(0x10000, 0x1000, PageProtection::Read);

  {
    auto changed =
        operations.ChangeProtection(0x10000, 0x1000, PageProtection::Execute);
    REQUIRE(changed.has_value());
    operations.fail_all_protects = true;
  }

  CHECK(operations.DestructorRestoreFailures() == 1);
  CHECK(operations.LastDestructorRestoreFailure() ==
        ErrorCode::MemoryProtectionRestoreFailed);
}

TEST_CASE("ChangeProtection rolls back applied spans on partial failure",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  operations.AddRegion(0x10000, 0x1000, PageProtection::Read);
  operations.AddRegion(0x11000, 0x1000, PageProtection::Execute);
  operations.AddRegion(0x12000, 0x1000,
                       PageProtection::Read | PageProtection::Write);

  // Call 2 is the initial Protect on the second span; the rollback of span 1
  // is call 3 and must succeed.
  operations.fail_on_calls.insert(2);
  operations.protect_failure_code = 0x5;
  auto changed = operations.ChangeProtection(
      0x10000, 0x3000, PageProtection::Read | PageProtection::Write);
  REQUIRE_FALSE(changed.has_value());
  CHECK(changed.error().Code() == ErrorCode::MemoryProtectionFailed);
  CHECK(changed.error().PlatformCode() == 0x5);
  REQUIRE(operations.protect_calls.size() == 3);
  CHECK(operations.protect_calls[2].address == 0x10000);
  CHECK(operations.protect_calls[2].protection == PageProtection::Read);

  // Both regions are back to their original protection.
  CHECK(operations.Query(0x10000)->protection == PageProtection::Read);
  CHECK(operations.Query(0x11000)->protection == PageProtection::Execute);
  CHECK(operations.Query(0x12000)->protection ==
        (PageProtection::Read | PageProtection::Write));
}

TEST_CASE("ChangeProtection reports restore failure when rollback fails",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  operations.AddRegion(0x10000, 0x1000, PageProtection::Read);
  operations.AddRegion(0x11000, 0x1000, PageProtection::Read);

  // Call 2 fails the apply of span 2; call 3 fails the rollback of span 1.
  operations.fail_on_calls.insert(2);
  operations.fail_on_calls.insert(3);
  operations.protect_failure_code = 0x33;
  auto changed =
      operations.ChangeProtection(0x10000, 0x2000, PageProtection::Execute);
  REQUIRE_FALSE(changed.has_value());
  CHECK(changed.error().Code() == ErrorCode::MemoryProtectionRestoreFailed);
  CHECK(changed.error().PlatformCode() == 0x33);
}

TEST_CASE("ChangeProtection rejects invalid and uncommitted ranges",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  operations.AddRegion(0x10000, 0x1000, PageProtection::Read);
  operations.AddRegion(0x11000, 0x1000, PageProtection::Read,
                       PageState::Reserved);

  auto zero_size =
      operations.ChangeProtection(0x10000, 0, PageProtection::Execute);
  REQUIRE_FALSE(zero_size.has_value());
  CHECK(zero_size.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto null_address =
      operations.ChangeProtection(0, 0x1000, PageProtection::Execute);
  REQUIRE_FALSE(null_address.has_value());
  CHECK(null_address.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto overflowing = operations.ChangeProtection(
      std::numeric_limits<std::uintptr_t>::max() - 8, 32,
      PageProtection::Execute);
  REQUIRE_FALSE(overflowing.has_value());
  CHECK(overflowing.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto uncommitted =
      operations.ChangeProtection(0x11000, 0x1000, PageProtection::Execute);
  REQUIRE_FALSE(uncommitted.has_value());
  CHECK(uncommitted.error().Code() == ErrorCode::MemoryProtectionFailed);

  auto unmapped =
      operations.ChangeProtection(0x90000, 0x1000, PageProtection::Execute);
  REQUIRE_FALSE(unmapped.has_value());
  CHECK(unmapped.error().Code() == ErrorCode::MemoryQueryFailed);

  CHECK(operations.protect_calls.empty());
}

TEST_CASE("Allocation is a move-only releasing handle",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  auto allocated = operations.AllocateExecutable(64, 64);
  REQUIRE(allocated.has_value());
  auto& allocation = *allocated;
  CHECK(allocation.valid());
  CHECK(allocation.size() == 64);
  const auto address = allocation.address();
  CHECK(address != 0);

  Allocation moved = std::move(allocation);
  // Inspecting the moved-from handle is intentional: the contract specifies
  // that it is invalid and release-safe.
  // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
  CHECK(allocation.Release().has_value());
  CHECK(operations.freed_addresses.empty());
  // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
  CHECK_FALSE(allocation.valid());
  // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
  CHECK(allocation.address() == 0);
  // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
  CHECK(allocation.size() == 0);
  CHECK(moved.valid());
  CHECK(moved.address() == address);

  auto released = moved.Release();
  REQUIRE(released.has_value());
  CHECK_FALSE(moved.valid());
  REQUIRE(operations.freed_addresses.size() == 1);
  CHECK(operations.freed_addresses[0] == address);
  // Second release is a no-op.
  CHECK(moved.Release().has_value());
  CHECK(operations.freed_addresses.size() == 1);
}

TEST_CASE("Allocation destructor releases and records release failures",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  std::uintptr_t first_address = 0;
  {
    auto allocated = operations.Allocate(64, 64);
    REQUIRE(allocated.has_value());
    first_address = allocated->address();
  }
  REQUIRE(operations.freed_addresses.size() == 1);
  CHECK(operations.freed_addresses[0] == first_address);
  CHECK(operations.DestructorReleaseFailures() == 0);

  {
    auto allocated = operations.Allocate(64, 64);
    REQUIRE(allocated.has_value());
    operations.fail_free = true;
    operations.free_failure_code = 0x48;

    // Explicit failure leaves the handle valid so release can be retried.
    auto failed = allocated->Release();
    REQUIRE_FALSE(failed.has_value());
    CHECK(failed.error().Code() == ErrorCode::MemoryAllocationFailed);
    CHECK(failed.error().PlatformCode() == 0x48);
    CHECK(allocated->valid());
    CHECK(operations.DestructorReleaseFailures() == 0);
  }
  CHECK(operations.DestructorReleaseFailures() == 1);
  CHECK(operations.LastDestructorReleaseFailure() ==
        ErrorCode::MemoryAllocationFailed);
}

TEST_CASE("Allocation move assignment releases the existing allocation",
          "[memory][fake]")  // NOLINT
{
  FakeMemoryOperations operations;
  auto first = operations.Allocate(64, 64);
  auto second = operations.Allocate(64, 64);
  REQUIRE(first.has_value());
  REQUIRE(second.has_value());
  const auto first_address = first->address();
  const auto second_address = second->address();

  *first = std::move(*second);
  REQUIRE(operations.freed_addresses.size() == 1);
  CHECK(operations.freed_addresses[0] == first_address);
  CHECK_FALSE(second->valid());
  CHECK(first->valid());
  CHECK(first->address() == second_address);
}

TEST_CASE("Unsupported memory backend reports UnsupportedCapability",
          "[memory][fake]")  // NOLINT
{
  UnsupportedMemoryOperations operations;
  std::array<std::byte, 4> buffer{};

  auto query = operations.Query(0x1000);
  REQUIRE_FALSE(query.has_value());
  CHECK(query.error().Code() == ErrorCode::UnsupportedCapability);

  auto read = operations.Read(0x1000, buffer);
  REQUIRE_FALSE(read.has_value());
  CHECK(read.error().Code() == ErrorCode::UnsupportedCapability);

  auto write = operations.Write(0x1000, buffer);
  REQUIRE_FALSE(write.has_value());
  CHECK(write.error().Code() == ErrorCode::UnsupportedCapability);

  auto protect = operations.Protect(0x1000, 4, PageProtection::Read);
  REQUIRE_FALSE(protect.has_value());
  CHECK(protect.error().Code() == ErrorCode::UnsupportedCapability);

  auto allocate = operations.Allocate(16, 16);
  REQUIRE_FALSE(allocate.has_value());
  CHECK(allocate.error().Code() == ErrorCode::UnsupportedCapability);

  auto executable = operations.AllocateExecutable(16, 16);
  REQUIRE_FALSE(executable.has_value());
  CHECK(executable.error().Code() == ErrorCode::UnsupportedCapability);

  auto near = operations.AllocateNear(
      NearAllocationRequest{.anchor = 0x100000,
                            .lowest_address = 0x20000,
                            .highest_address_exclusive = 0x400000,
                            .size = 16,
                            .alignment = 16});
  REQUIRE_FALSE(near.has_value());
  CHECK(near.error().Code() == ErrorCode::UnsupportedCapability);

  auto free = operations.Free(0x1000, 0x1000);
  REQUIRE_FALSE(free.has_value());
  CHECK(free.error().Code() == ErrorCode::UnsupportedCapability);

  auto flush = operations.FlushInstructionCache(0x1000, 4);
  REQUIRE_FALSE(flush.has_value());
  CHECK(flush.error().Code() == ErrorCode::UnsupportedCapability);

  auto change = operations.ChangeProtection(0x1000, 4, PageProtection::Read);
  REQUIRE_FALSE(change.has_value());
  CHECK(change.error().Code() == ErrorCode::UnsupportedCapability);
}
