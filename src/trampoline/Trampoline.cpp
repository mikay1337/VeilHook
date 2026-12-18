//==============================================================================
// Stage 3 trampoline construction and lifetime (PRD §12 Stage 3; ADR-0004).
//
// Creation reads the bounded displaced source window through MemoryOperations,
// plans and validates the relocation, allocates executable memory near the
// target with explicit rel32 reachability bounds, publishes the validated
// bytes under a protection guard, restores executable protection and flushes
// the instruction cache. The target bytes are only read, never modified: no
// patch activation happens here.
//==============================================================================

#include "trampoline/Trampoline.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "instruction/relocation/CodeValidation.hpp"
#include "instruction/relocation/Relocation.hpp"
#include "memory/MemoryOperations.hpp"

namespace VeilHook
{

namespace
{

constexpr auto kMinimumUserAddress = std::uint64_t{0x10000};
constexpr auto kTrampolineAlignment = std::size_t{16};
constexpr auto kContinuationTransferSize = std::size_t{5};

auto SaturatingAdd(std::uint64_t lhs, std::uint64_t rhs) noexcept
    -> std::uint64_t
{
  if (lhs > std::numeric_limits<std::uint64_t>::max() - rhs)
  {
    return std::numeric_limits<std::uint64_t>::max();
  }
  return lhs + rhs;
}

auto SaturatingSub(std::uint64_t lhs, std::uint64_t rhs) noexcept
    -> std::uint64_t
{ return lhs < rhs ? 0 : lhs - rhs; }

auto SaturatingAddSigned(std::uint64_t base, std::int64_t delta) noexcept
    -> std::uint64_t
{
  if (delta >= 0)
  {
    return SaturatingAdd(base, static_cast<std::uint64_t>(delta));
  }
  const auto magnitude =
      static_cast<std::uint64_t>(-(delta + 1)) + std::uint64_t{1};
  return SaturatingSub(base, magnitude);
}

auto FitsRel32(std::uint64_t from_address,
               std::uint64_t target_address) noexcept -> bool
{
  const auto delta = target_address - from_address;
  return delta <= static_cast<std::uint64_t>(kX64MaxRel32Displacement) ||
         delta >= kX64MinRel32AsUnsigned;
}

auto SafeRelease(Allocation& allocation) noexcept -> void
{
  // Best-effort cleanup on an already-failing path: if Release fails here the
  // Allocation destructor retries and records the failure on the backend.
  const auto released = allocation.Release();
  if (released.has_value()) { return; }
  // Allocation stays valid; its destructor retries and records any failure.
}

// Reads the displaced source block one instruction boundary at a time. It
// starts with the caller-required minimum window and extends only when the
// decoder reports a truncated instruction at the end of the supplied bytes, so
// it never reads beyond a boundary that completes the block.
auto ReadSourceBlock(InstructionDecoder& decoder, MemoryOperations& memory,
                     std::uint64_t target_address,
                     std::size_t minimum_displaced_size,
                     std::vector<std::byte>& source,
                     std::size_t& displaced_size) -> Result<void>
{
  if (minimum_displaced_size == 0)
  {
    return Fail(ErrorCode::RelocationFailed,
                "minimum displaced size must be non-zero");
  }
  if (target_address == 0)
  {
    return Fail(ErrorCode::MemoryRangeInvalid,
                "trampoline target address is invalid");
  }
  if (target_address >
      std::numeric_limits<std::uint64_t>::max() - minimum_displaced_size)
  {
    return Fail(ErrorCode::RelocationFailed,
                "target displaced block overflows the address space");
  }

  source.resize(minimum_displaced_size);
  auto initial = memory.Read(target_address, source);
  if (!initial) { return std::unexpected(initial.error()); }

  std::size_t offset = 0;
  while (offset < minimum_displaced_size)
  {
    auto decoded =
        decoder.Decode(std::span<const std::byte>(source).subspan(offset),
                       target_address + offset);
    if (!decoded)
    {
      if (decoded.error().Code() != ErrorCode::DecodeTruncated)
      {
        return std::unexpected(decoded.error());
      }
      if (source.size() - offset >= kMaxInstructionLength)
      {
        return std::unexpected(decoded.error());
      }
      if (target_address >
          std::numeric_limits<std::uint64_t>::max() - source.size())
      {
        return Fail(ErrorCode::RelocationFailed,
                    "target displaced block overflows the address space");
      }

      std::byte next{};
      auto extended = memory.Read(target_address + source.size(),
                                  std::span<std::byte>(&next, 1));
      if (!extended) { return std::unexpected(extended.error()); }
      source.push_back(next);
      continue;
    }

    if (decoded->length == 0 || decoded->length > kMaxInstructionLength ||
        decoded->length > source.size() - offset)
    {
      return Fail(ErrorCode::InternalInvariantViolated,
                  "decoder returned an instruction outside the bounded source");
    }
    offset += decoded->length;
  }

  displaced_size = offset;
  source.resize(displaced_size);
  return Ok();
}

auto WritePublishedCode(MemoryOperations& memory, std::uintptr_t address,
                        std::span<const std::byte> bytes) -> Result<void>
{
  auto changed = memory.ChangeProtection(
      address, bytes.size(), PageProtection::Read | PageProtection::Write);
  if (!changed) { return std::unexpected(changed.error()); }
  auto guard = std::move(*changed);

  auto written = memory.Write(address, bytes);
  if (!written)
  {
    auto write_error = written.error();
    auto restored = guard.restore();
    if (!restored) { return std::unexpected(restored.error()); }
    return std::unexpected(write_error);
  }

  auto restored = guard.restore();
  if (!restored) { return std::unexpected(restored.error()); }

  auto flushed = memory.FlushInstructionCache(address, bytes.size());
  if (!flushed) { return std::unexpected(flushed.error()); }
  return Ok();
}

}  // namespace

Trampoline::Trampoline(Trampoline&& other) noexcept
    : allocation_(std::move(other.allocation_)),
      target_address_(other.target_address_),
      displaced_size_(other.displaced_size_),
      continuation_offset_(other.continuation_offset_),
      continuation_address_(other.continuation_address_),
      code_size_(other.code_size_),
      displaced_bytes_(std::move(other.displaced_bytes_))
{
  other.target_address_ = 0;
  other.displaced_size_ = 0;
  other.continuation_offset_ = 0;
  other.continuation_address_ = 0;
  other.code_size_ = 0;
}

auto Trampoline::operator=(Trampoline&& other) noexcept -> Trampoline&
{
  if (this != &other)
  {
    allocation_ = std::move(other.allocation_);
    target_address_ = other.target_address_;
    displaced_size_ = other.displaced_size_;
    continuation_offset_ = other.continuation_offset_;
    continuation_address_ = other.continuation_address_;
    code_size_ = other.code_size_;
    displaced_bytes_ = std::move(other.displaced_bytes_);
    other.target_address_ = 0;
    other.displaced_size_ = 0;
    other.continuation_offset_ = 0;
    other.continuation_address_ = 0;
    other.code_size_ = 0;
  }
  return *this;
}

Trampoline::Trampoline(Allocation allocation, std::uint64_t target_address,
                       std::size_t displaced_size,
                       std::size_t continuation_offset,
                       std::uint64_t continuation_address,
                       std::size_t code_size,
                       std::vector<std::byte> displaced_bytes) noexcept
    : allocation_(std::move(allocation)),
      target_address_(target_address),
      displaced_size_(displaced_size),
      continuation_offset_(continuation_offset),
      continuation_address_(continuation_address),
      code_size_(code_size),
      displaced_bytes_(std::move(displaced_bytes))
{
}

auto Trampoline::Release() noexcept -> Result<void>
{
  auto released = allocation_.Release();
  if (!released) { return released; }
  target_address_ = 0;
  displaced_size_ = 0;
  continuation_offset_ = 0;
  continuation_address_ = 0;
  code_size_ = 0;
  return Ok();
}

auto Trampoline::valid() const noexcept -> bool { return allocation_.valid(); }

auto Trampoline::address() const noexcept -> std::uintptr_t
{ return allocation_.valid() ? allocation_.address() : 0; }

auto Trampoline::size() const noexcept -> std::size_t
{ return allocation_.valid() ? code_size_ : 0; }

auto Trampoline::target_address() const noexcept -> std::uint64_t
{ return target_address_; }

auto Trampoline::displaced_size() const noexcept -> std::size_t
{ return displaced_size_; }

auto Trampoline::continuation_offset() const noexcept -> std::size_t
{ return continuation_offset_; }

auto Trampoline::continuation_address() const noexcept -> std::uint64_t
{ return continuation_address_; }

auto Trampoline::displaced_bytes() const noexcept -> std::span<const std::byte>
{ return displaced_bytes_; }

auto CreatePlatformTrampoline(InstructionDecoder& decoder,
                              MemoryOperations& memory,
                              const TrampolineRequest& request)
    -> Result<Trampoline>
{
  if (decoder.Mode() != InstructionSet::X64)
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "trampoline construction requires an x64 instruction decoder");
  }

  std::vector<std::byte> source;
  std::size_t displaced_size = 0;
  auto read =
      ReadSourceBlock(decoder, memory, request.target_address,
                      request.minimum_displaced_size, source, displaced_size);
  if (!read) { return std::unexpected(read.error()); }

  if (request.target_address > std::numeric_limits<std::uint64_t>::max() -
                                   std::max(displaced_size, std::size_t{5}))
  {
    return Fail(ErrorCode::RelocationOutOfRange,
                "target block or patch range overflows the address space");
  }
  const auto continuation_target =
      request.target_address + static_cast<std::uint64_t>(displaced_size);
  if (displaced_size >
      (std::numeric_limits<std::size_t>::max() - kContinuationTransferSize) / 3)
  {
    return Fail(ErrorCode::RelocationFailed,
                "displaced block size overflows the trampoline size");
  }

  // A promoted short branch expands a two-byte encoding to at most six bytes,
  // so the relocated stream never exceeds three times the displaced size and
  // is followed by one five-byte continuation transfer.
  const auto max_code_size = (displaced_size * 3) + kContinuationTransferSize;

  // The trampoline must be reachable from the target by a rel32 patch jump
  // (from target + 5) and must be able to reach the continuation target with
  // its trailing rel32 transfer. Both bounds are computed conservatively
  // against the largest possible generated stream so any validated plan fits.
  const auto patch_base = request.target_address + 5;
  const auto patch_low =
      SaturatingAddSigned(patch_base, kX64MinRel32Displacement);
  const auto patch_high =
      SaturatingAddSigned(patch_base, kX64MaxRel32Displacement);

  const auto continuation_low = SaturatingSub(
      continuation_target,
      SaturatingAdd(static_cast<std::uint64_t>(kX64MaxRel32Displacement),
                    static_cast<std::uint64_t>(max_code_size)));
  const auto continuation_high = SaturatingSub(
      SaturatingAdd(continuation_target, std::uint64_t{0x80000000ULL}),
      static_cast<std::uint64_t>(max_code_size));

  auto lowest = std::max({patch_low, continuation_low, kMinimumUserAddress});
  auto highest_inclusive = std::min(patch_high, continuation_high);
  highest_inclusive = std::min(highest_inclusive,
                               std::numeric_limits<std::uint64_t>::max() - 1);
  if (lowest > highest_inclusive)
  {
    return Fail(ErrorCode::MemoryNearAllocationFailed,
                "no trampoline address satisfies rel32 reachability");
  }
  const auto highest_exclusive = highest_inclusive + 1;

  NearAllocationRequest allocation_request{};
  allocation_request.anchor =
      static_cast<std::uintptr_t>(request.target_address);
  allocation_request.lowest_address = static_cast<std::uintptr_t>(lowest);
  allocation_request.highest_address_exclusive =
      static_cast<std::uintptr_t>(highest_exclusive);
  allocation_request.size = max_code_size;
  allocation_request.alignment = kTrampolineAlignment;

  auto allocated = memory.AllocateNear(allocation_request);
  if (!allocated) { return std::unexpected(allocated.error()); }
  auto allocation = std::move(*allocated);

  const auto trampoline_address =
      static_cast<std::uint64_t>(allocation.address());
  if (trampoline_address < lowest || trampoline_address >= highest_exclusive ||
      trampoline_address == 0 || !FitsRel32(patch_base, trampoline_address) ||
      trampoline_address >
          std::numeric_limits<std::uint64_t>::max() - max_code_size)
  {
    SafeRelease(allocation);
    return Fail(ErrorCode::MemoryNearAllocationFailed,
                "allocated trampoline is outside the rel32 reachable range");
  }

  auto relocator = CreatePlatformRelocator();
  if (!relocator)
  {
    SafeRelease(allocation);
    return std::unexpected(relocator.error());
  }

  const RelocationRequest relocation_request{
      .source_address = request.target_address,
      .source_bytes = source,
      .minimum_displaced_size = request.minimum_displaced_size,
      .trampoline_address = trampoline_address,
  };
  auto planned = (*relocator)->Plan(decoder, relocation_request);
  if (!planned)
  {
    auto error = planned.error();
    SafeRelease(allocation);
    return std::unexpected(error);
  }
  const auto& plan = *planned;

  if (plan.total_size > allocation.size())
  {
    SafeRelease(allocation);
    return Fail(ErrorCode::TrampolineTooSmall,
                "allocated trampoline cannot hold the relocated code");
  }
  if (plan.displaced_size != displaced_size ||
      plan.continuation_target != continuation_target ||
      plan.trampoline_address != trampoline_address ||
      plan.continuation_offset > plan.total_size ||
      plan.total_size - plan.continuation_offset != kContinuationTransferSize)
  {
    SafeRelease(allocation);
    return Fail(ErrorCode::CodeValidationFailed,
                "relocation plan is inconsistent with the trampoline request");
  }
  // Revalidate the complete generated stream before publishing it to
  // executable memory, even though the relocator already validated its plan.
  auto validated = ValidateRelocationPlan(decoder, plan);
  if (!validated)
  {
    auto error = validated.error();
    SafeRelease(allocation);
    return std::unexpected(error);
  }
  if (!FitsRel32(trampoline_address + plan.total_size, continuation_target))
  {
    SafeRelease(allocation);
    return Fail(ErrorCode::RelocationOutOfRange,
                "continuation transfer is out of rel32 range");
  }

  auto published = WritePublishedCode(memory, allocation.address(), plan.bytes);
  if (!published)
  {
    auto error = published.error();
    SafeRelease(allocation);
    return std::unexpected(error);
  }

  return Trampoline(std::move(allocation), request.target_address,
                    displaced_size, plan.continuation_offset,
                    plan.continuation_target, plan.total_size,
                    std::move(source));
}

}  // namespace VeilHook
