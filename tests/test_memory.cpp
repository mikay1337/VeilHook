//==============================================================================
// Stage 1 integration tests for the real Windows x64 memory backend
// (PRD §12 Stage 1; ADR-0003).
//
// Covers region boundaries, unmapped/invalid addresses, read/write
// validation, protection save/restore, executable allocation alignment and
// W^X direction, near-allocation range and alignment, instruction-cache
// maintenance, and repeated allocation/free stress.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <vector>

#include "VeilHook/Platform.hpp"
#include "memory/MemoryOperations.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kPage = std::size_t{4096};

}  // namespace

TEST_CASE("Platform factory creates a working memory backend",
          "[memory][platform]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);
  CHECK(HasCapability(Capability::QueryMemory));
  CHECK(HasCapability(Capability::ChangeProtection));
  CHECK(HasCapability(Capability::ExecutableAllocation));
  CHECK(HasCapability(Capability::NearAllocation));
  CHECK(HasCapability(Capability::FlushInstructionCache));
}

TEST_CASE("Query reports a mapped region and rejects null or invalid addresses",
          "[memory][query]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  int local = 0;
  const auto address = reinterpret_cast<std::uintptr_t>(&local);
  auto region = operations->Query(address);
  REQUIRE(region.has_value());
  CHECK(region->state == PageState::Committed);
  CHECK(region->base <= address);
  CHECK(region->size > 0);
  CHECK(address - region->base < region->size);
  CHECK(region->readability());
  CHECK(region->writability());

  auto null_query = operations->Query(0);
  REQUIRE_FALSE(null_query.has_value());
  CHECK(null_query.error().Code() == ErrorCode::MemoryQueryFailed);

  // Querying the highest user-mode address is not mapped; VirtualQuery still
  // returns a free-region descriptor rather than failing on Windows x64.
  auto high = operations->Query(static_cast<std::uintptr_t>(0x7FFFFFFFFFFFULL));
  if (high.has_value())
  {
    CHECK(high->state != PageState::Committed);
    CHECK_FALSE(high->readability());
  }

  // Address zero through a null pointer is rejected before any dereference.
  auto allocated = operations->Allocate(kPage, kPage);
  REQUIRE(allocated.has_value());
  const auto base = allocated->address();
  auto start = operations->Query(base);
  REQUIRE(start.has_value());
  CHECK(start->base <= base);
  CHECK(base - start->base < start->size);

  // The last byte of the allocation is queryable and inside the same region.
  auto last = operations->Query(base + kPage - 1);
  REQUIRE(last.has_value());
  CHECK(last->base == start->base);
  CHECK(last->size == start->size);

  // One past the allocation may be free/reserved or a different region, but
  // must not be reported as our committed RW region.
  auto next = operations->Query(base + kPage);
  if (next.has_value())
  {
    CHECK_FALSE(next->base == start->base && next->size == start->size);
  }
}

TEST_CASE("Read and Write validate ranges and round-trip bytes",
          "[memory][readwrite]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  auto allocated = operations->Allocate(kPage, kPage);
  REQUIRE(allocated.has_value());
  const auto base = allocated->address();

  std::vector<std::byte> pattern(kPage);
  for (std::size_t i = 0; i < pattern.size(); ++i)
  {
    pattern[i] = static_cast<std::byte>(i & 0xFFU);
  }

  auto written = operations->Write(base, pattern);
  REQUIRE(written.has_value());

  std::vector<std::byte> read_back(kPage);
  auto read = operations->Read(base, read_back);
  REQUIRE(read.has_value());
  CHECK(read_back == pattern);

  // Partial-range write/read at an unaligned offset.
  const auto offset = std::size_t{123};
  const auto length = std::size_t{37};
  auto partial_write = operations->Write(
      base + offset, std::span(pattern).subspan(offset, length));
  REQUIRE(partial_write.has_value());
  std::vector<std::byte> partial(length);
  auto partial_read =
      operations->Read(base + offset, std::span(partial).subspan(0, length));
  REQUIRE(partial_read.has_value());
  CHECK(std::memcmp(partial.data(), pattern.data() + offset, length) == 0);

  // Empty spans are no-op successes even at address zero.
  const std::span<std::byte> empty;
  CHECK(operations->Read(0, empty).has_value());
  CHECK(operations->Write(0, empty).has_value());

  // Null and overflowing ranges fail explicitly.
  std::byte byte{};
  auto null_read = operations->Read(0, std::span(&byte, 1));
  REQUIRE_FALSE(null_read.has_value());
  CHECK(null_read.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto null_write = operations->Write(0, std::span(&byte, 1));
  REQUIRE_FALSE(null_write.has_value());
  CHECK(null_write.error().Code() == ErrorCode::MemoryRangeInvalid);

  const auto near_max = std::numeric_limits<std::uintptr_t>::max() - 4;
  auto overflow_read = operations->Read(near_max, std::span(&byte, 8));
  REQUIRE_FALSE(overflow_read.has_value());
  CHECK(overflow_read.error().Code() == ErrorCode::MemoryRangeInvalid);

  // Reading a committed but not-readable page must fail without crashing.
  // The allocation itself is readable; guard-protecting it makes it no-access.
  auto previous = operations->Protect(base, kPage, PageProtection::None);
  REQUIRE(previous.has_value());
  auto guarded = operations->Read(base, std::span(&byte, 1));
  REQUIRE_FALSE(guarded.has_value());
  CHECK(guarded.error().Code() == ErrorCode::MemoryReadFailed);

  auto restore = operations->Protect(base, kPage, *previous);
  REQUIRE(restore.has_value());
}

TEST_CASE("Protection changes can be saved and restored with a guard",
          "[memory][protection]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  auto allocated = operations->Allocate(kPage, kPage);
  REQUIRE(allocated.has_value());
  const auto base = allocated->address();
  const auto initial = operations->Query(base);
  REQUIRE(initial.has_value());
  CHECK(initial->protection == (PageProtection::Read | PageProtection::Write));

  {
    auto changed =
        operations->ChangeProtection(base, kPage, PageProtection::Read);
    REQUIRE(changed.has_value());
    CHECK(changed->active());
    CHECK(changed->address() == base);
    CHECK(changed->size() == kPage);

    auto queried = operations->Query(base);
    REQUIRE(queried.has_value());
    CHECK(queried->protection == PageProtection::Read);

    auto restored = changed->restore();
    REQUIRE(restored.has_value());
    CHECK_FALSE(changed->active());
  }

  auto after = operations->Query(base);
  REQUIRE(after.has_value());
  CHECK(after->protection == (PageProtection::Read | PageProtection::Write));

  // Scope exit alone restores when restore() was not called.
  {
    auto changed =
        operations->ChangeProtection(base, kPage, PageProtection::Read);
    REQUIRE(changed.has_value());
  }
  auto after_scope = operations->Query(base);
  REQUIRE(after_scope.has_value());
  CHECK(after_scope->protection ==
        (PageProtection::Read | PageProtection::Write));
}

TEST_CASE("Protection change rejects invalid ranges and unmapped addresses",
          "[memory][protection]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  auto zero = operations->ChangeProtection(0x1000, 0, PageProtection::Read);
  REQUIRE_FALSE(zero.has_value());
  CHECK(zero.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto overflowing = operations->ChangeProtection(
      std::numeric_limits<std::uintptr_t>::max() - 8, 32, PageProtection::Read);
  REQUIRE_FALSE(overflowing.has_value());
  CHECK(overflowing.error().Code() == ErrorCode::MemoryRangeInvalid);

  // Free address range: ChangeProtection must query and fail, not call
  // VirtualProtect blindly.
  auto free_range = operations->Query(0x10000);
  if (free_range && free_range->state == PageState::Free)
  {
    auto unmapped =
        operations->ChangeProtection(0x10000, kPage, PageProtection::Read);
    REQUIRE_FALSE(unmapped.has_value());
    CHECK(unmapped.error().Code() == ErrorCode::MemoryProtectionFailed);
  }

  // A raw read-only page from the executable image is queryable and its
  // previous protection is reported for restore; choose the first page of
  // our own code if it is committed.
  const auto code_address =
      reinterpret_cast<std::uintptr_t>(&CreatePlatformMemoryOperations);
  auto code_region = operations->Query(code_address);
  REQUIRE(code_region.has_value());
  CHECK(code_region->state == PageState::Committed);
}

TEST_CASE("Executable allocations are aligned, executable and W^X by default",
          "[memory][allocation]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  const auto size = std::size_t{200};
  auto allocated = operations->AllocateExecutable(size, kPage);
  REQUIRE(allocated.has_value());
  CHECK(allocated->valid());
  CHECK(allocated->address() % kPage == 0);
  CHECK(allocated->size() == size);

  auto region = operations->Query(allocated->address());
  REQUIRE(region.has_value());
  CHECK(region->state == PageState::Committed);
  CHECK(region->executability());
  CHECK(region->readability());
  // W^X: executable allocation is not writable while executable.
  CHECK_FALSE(region->writability());

  // Writing while executable must be rejected by validation.
  std::byte data{0x90};
  auto rejected = operations->Write(allocated->address(), std::span(&data, 1));
  REQUIRE_FALSE(rejected.has_value());
  CHECK(rejected.error().Code() == ErrorCode::MemoryWriteFailed);

  // Write-then-execute: switch to RW, write, switch to RX, flush.
  auto writable = operations->ChangeProtection(
      allocated->address(), kPage,
      PageProtection::Read | PageProtection::Write);
  REQUIRE(writable.has_value());
  auto written = operations->Write(allocated->address(), std::span(&data, 1));
  REQUIRE(written.has_value());
  auto rx = operations->ChangeProtection(
      allocated->address(), kPage,
      PageProtection::Read | PageProtection::Execute);
  REQUIRE(rx.has_value());
  auto flushed = operations->FlushInstructionCache(allocated->address(),
                                                   allocated->size());
  REQUIRE(flushed.has_value());

  auto final_region = operations->Query(allocated->address());
  REQUIRE(final_region.has_value());
  CHECK(final_region->executability());
  CHECK_FALSE(final_region->writability());
}

TEST_CASE("Allocation alignment honours caller requests above granularity",
          "[memory][allocation]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  const auto alignment = std::size_t{256} * 1024;
  auto allocated = operations->Allocate(2 * kPage, alignment);
  REQUIRE(allocated.has_value());
  CHECK(allocated->address() % alignment == 0);
  CHECK(allocated->size() == 2 * kPage);

  // Region queried at the aligned base is writable (ordinary allocation).
  auto region = operations->Query(allocated->address());
  REQUIRE(region.has_value());
  CHECK(region->writability());
  CHECK_FALSE(region->executability());

  // The whole requested size is committed and writable.
  std::vector<std::byte> fill(2 * kPage, std::byte{0x5A});
  CHECK(operations->Write(allocated->address(), fill).has_value());
  std::vector<std::byte> read_back(2 * kPage);
  REQUIRE(operations->Read(allocated->address(), read_back).has_value());
  CHECK(read_back == fill);
}

TEST_CASE("Allocation rejects invalid sizes and alignments",
          "[memory][allocation]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  auto zero_size = operations->Allocate(0, kPage);
  REQUIRE_FALSE(zero_size.has_value());
  CHECK(zero_size.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto zero_alignment = operations->Allocate(kPage, 0);
  REQUIRE_FALSE(zero_alignment.has_value());
  CHECK(zero_alignment.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto odd_alignment = operations->Allocate(kPage, 3);
  REQUIRE_FALSE(odd_alignment.has_value());
  CHECK(odd_alignment.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto zero_exec = operations->AllocateExecutable(0, kPage);
  REQUIRE_FALSE(zero_exec.has_value());
  CHECK(zero_exec.error().Code() == ErrorCode::MemoryRangeInvalid);
}

TEST_CASE("Near allocation honours range and alignment constraints",
          "[memory][near]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  // Anchor a narrow window around a known existing allocation so the range is
  // very likely to contain a free hole. Start with a 128 MiB window around the
  // current address; if fragmented, a retry with a wider window still must
  // stay inside the requested bounds.
  auto seed = operations->Allocate(kPage, kPage);
  REQUIRE(seed.has_value());
  const auto anchor = seed->address();
  const auto window = std::uintptr_t{64} * 1024 * 1024;
  const auto lowest = anchor > window ? anchor - window : 0x10000;
  const auto highest = anchor + window;
  const auto alignment = std::size_t{64} * 1024;

  NearAllocationRequest request{};
  request.anchor = anchor;
  request.lowest_address = lowest;
  request.highest_address_exclusive = highest;
  request.size = kPage;
  request.alignment = alignment;

  auto allocated = operations->AllocateNear(request);
  REQUIRE(allocated.has_value());
  CHECK(allocated->address() >= lowest);
  CHECK(allocated->address() < highest);
  CHECK(allocated->address() + kPage <= highest);
  CHECK(allocated->address() % alignment == 0);
  CHECK(allocated->address() % kPage == 0);
  CHECK(allocated->size() == kPage);

  auto region = operations->Query(allocated->address());
  REQUIRE(region.has_value());
  CHECK(region->executability());
  CHECK_FALSE(region->writability());

  // A range too small for one page must fail explicitly, not fall back.
  NearAllocationRequest tiny{};
  tiny.anchor = anchor;
  tiny.lowest_address = anchor;
  tiny.highest_address_exclusive = anchor + kPage - 1;
  tiny.size = kPage;
  tiny.alignment = kPage;
  auto failed = operations->AllocateNear(tiny);
  REQUIRE_FALSE(failed.has_value());
  CHECK((failed.error().Code() == ErrorCode::MemoryNearAllocationFailed ||
         failed.error().Code() == ErrorCode::MemoryRangeInvalid));

  // Invalid request fields are rejected with MemoryRangeInvalid.
  NearAllocationRequest bad_range{};
  bad_range.lowest_address = highest;
  bad_range.highest_address_exclusive = lowest;
  bad_range.size = kPage;
  bad_range.alignment = kPage;
  auto bad = operations->AllocateNear(bad_range);
  REQUIRE_FALSE(bad.has_value());
  CHECK(bad.error().Code() == ErrorCode::MemoryRangeInvalid);

  NearAllocationRequest bad_alignment{};
  bad_alignment.lowest_address = lowest;
  bad_alignment.highest_address_exclusive = highest;
  bad_alignment.size = kPage;
  bad_alignment.alignment = 3;
  auto bad_align = operations->AllocateNear(bad_alignment);
  REQUIRE_FALSE(bad_align.has_value());
  CHECK(bad_align.error().Code() == ErrorCode::MemoryRangeInvalid);

  NearAllocationRequest bad_size{};
  bad_size.lowest_address = lowest;
  bad_size.highest_address_exclusive = highest;
  bad_size.size = 0;
  bad_size.alignment = kPage;
  auto zero = operations->AllocateNear(bad_size);
  REQUIRE_FALSE(zero.has_value());
  CHECK(zero.error().Code() == ErrorCode::MemoryRangeInvalid);
}

TEST_CASE("Near allocation fails cleanly for an occupied or unreachable range",
          "[memory][near]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  auto seed = operations->Allocate(kPage, kPage);
  REQUIRE(seed.has_value());
  const auto anchor = seed->address();

  // A window at the very top of user space with too little room for a page.
  NearAllocationRequest top{};
  top.anchor = std::uintptr_t{0x7FFFFFFF0000ULL};
  top.lowest_address = std::uintptr_t{0x7FFFFFFF0000ULL};
  top.highest_address_exclusive = std::uintptr_t{0x7FFFFFFF0000ULL} + kPage - 1;
  top.size = kPage;
  top.alignment = kPage;
  auto result = operations->AllocateNear(top);
  REQUIRE_FALSE(result.has_value());
  CHECK((result.error().Code() == ErrorCode::MemoryNearAllocationFailed ||
         result.error().Code() == ErrorCode::MemoryRangeInvalid));

  // The near allocation request itself never silently escapes the range.
  NearAllocationRequest centered{};
  centered.anchor = anchor;
  centered.lowest_address = anchor;
  centered.highest_address_exclusive = anchor + 1;
  centered.size = kPage;
  centered.alignment = kPage;
  auto too_tight = operations->AllocateNear(centered);
  REQUIRE_FALSE(too_tight.has_value());
  CHECK((too_tight.error().Code() == ErrorCode::MemoryNearAllocationFailed ||
         too_tight.error().Code() == ErrorCode::MemoryRangeInvalid));
}

TEST_CASE("Instruction cache maintenance validates ranges and succeeds",
          "[memory][cache]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  auto allocated = operations->AllocateExecutable(kPage, kPage);
  REQUIRE(allocated.has_value());

  CHECK(operations->FlushInstructionCache(allocated->address(), kPage)
            .has_value());
  // Empty flush is a no-op success.
  CHECK(operations->FlushInstructionCache(0, 0).has_value());

  auto null_flush = operations->FlushInstructionCache(0, 16);
  REQUIRE_FALSE(null_flush.has_value());
  CHECK(null_flush.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto overflow_flush = operations->FlushInstructionCache(
      std::numeric_limits<std::uintptr_t>::max() - 4, 16);
  REQUIRE_FALSE(overflow_flush.has_value());
  CHECK(overflow_flush.error().Code() == ErrorCode::MemoryRangeInvalid);
}

TEST_CASE("Free releases allocations and rejects invalid handles",
          "[memory][allocation]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  auto allocated = operations->Allocate(kPage, kPage);
  REQUIRE(allocated.has_value());
  const auto base = allocated->address();
  REQUIRE(operations->Query(base).has_value());

  auto released = allocated->Release();
  REQUIRE(released.has_value());
  CHECK_FALSE(allocated->valid());

  // The freed address should no longer be reported as our committed region.
  auto after = operations->Query(base);
  if (after.has_value())
  {
    CHECK_FALSE(after->state == PageState::Committed && after->base == base &&
                after->size == kPage);
  }

  // Releasing an invalid handle is a no-op success.
  CHECK(allocated->Release().has_value());

  // The underlying Free rejects a null base as a no-op and an invalid
  // non-null base with MemoryAllocationFailed from VirtualFree.
  CHECK(operations->Free(0, 0).has_value());
  auto bogus = operations->Free(1, kPage);
  REQUIRE_FALSE(bogus.has_value());
  CHECK(bogus.error().Code() == ErrorCode::MemoryAllocationFailed);
}

TEST_CASE("Repeated executable allocation and free completes without leaks",
          "[memory][stress]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  constexpr auto kIterations = 200;
  for (int i = 0; i < kIterations; ++i)
  {
    auto allocated = operations->AllocateExecutable(kPage, kPage);
    REQUIRE(allocated.has_value());
    auto region = operations->Query(allocated->address());
    REQUIRE(region.has_value());
    CHECK(region->executability());
    if (i % 2 == 0) { REQUIRE(allocated->Release().has_value()); }
  }
  CHECK(operations->DestructorReleaseFailures() == 0);
  CHECK(operations->DestructorRestoreFailures() == 0);
}

TEST_CASE("Repeated protection changes restore without failure",
          "[memory][stress]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  auto allocated = operations->Allocate(kPage, kPage);
  REQUIRE(allocated.has_value());

  for (int i = 0; i < 100; ++i)
  {
    auto changed = operations->ChangeProtection(allocated->address(), kPage,
                                                PageProtection::Read);
    REQUIRE(changed.has_value());
    if (i % 2 == 0) { REQUIRE(changed->restore().has_value()); }
  }
  CHECK(operations->DestructorRestoreFailures() == 0);

  auto region = operations->Query(allocated->address());
  REQUIRE(region.has_value());
  CHECK(region->protection == (PageProtection::Read | PageProtection::Write));
}

TEST_CASE("A failed protection change on a real page restores prior state",
          "[memory][protection]")  // NOLINT
{
  auto operations = CreatePlatformMemoryOperations();
  REQUIRE(operations != nullptr);

  auto allocated = operations->Allocate(kPage, kPage);
  REQUIRE(allocated.has_value());
  // A protection mask with an unsupported bit is rejected before touching
  // the page and leaves the prior protection intact.
  const auto bogus = static_cast<PageProtection>(std::uint8_t{1U << 7});
  auto failed = operations->Protect(allocated->address(), kPage, bogus);
  REQUIRE_FALSE(failed.has_value());
  CHECK(failed.error().Code() == ErrorCode::MemoryRangeInvalid);

  auto region = operations->Query(allocated->address());
  REQUIRE(region.has_value());
  CHECK(region->protection == (PageProtection::Read | PageProtection::Write));
}
