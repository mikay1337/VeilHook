//==============================================================================
// Stage 3 tests: trampoline construction and lifetime (PRD §12 Stage 3;
// ADR-0004). Real-backend execution tests run the generated trampolines on
// controlled functions; fake-backend tests inject failures (read, allocate,
// protect, write, flush) and out-of-range allocations, verifying that every
// failure releases the allocation exactly once and never publishes bytes.
//==============================================================================

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <optional>
#include <set>
#include <snitch/snitch.hpp>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "memory/MemoryOperations.hpp"
#include "trampoline/Trampoline.hpp"

using namespace VeilHook;

static_assert(!std::is_default_constructible_v<Trampoline>);
static_assert(!std::is_copy_constructible_v<Trampoline>);
static_assert(!std::is_copy_assignable_v<Trampoline>);
static_assert(std::is_nothrow_move_constructible_v<Trampoline>);
static_assert(std::is_nothrow_move_assignable_v<Trampoline>);

namespace
{

constexpr auto kPage = std::size_t{0x1000};

auto ToBytes(std::initializer_list<std::uint8_t> values)
    -> std::vector<std::byte>
{
  std::vector<std::byte> bytes;
  bytes.reserve(values.size());
  for (const auto value : values)
  {
    bytes.push_back(static_cast<std::byte>(value));
  }
  return bytes;
}

auto Decoder() -> std::unique_ptr<InstructionDecoder>
{
  auto created = CreatePlatformInstructionDecoder();
  REQUIRE(created.has_value());
  return std::move(*created);
}

// Writes `code` into a fresh executable allocation, restores RX protection
// and flushes the instruction cache. Returns the owning allocation (source
// stays alive) and leaves `data_cell` pointing at a writable zero region in
// the same allocation at a fixed +0x400 offset.
struct SourceFunction
{
  Allocation allocation;
  std::uintptr_t address = 0;
};

auto MakeSource(std::unique_ptr<MemoryOperations>& memory,
                std::span<const std::byte> code) -> SourceFunction
{
  auto allocated = memory->AllocateExecutable(kPage, kPage);
  REQUIRE(allocated.has_value());
  SourceFunction source{.allocation = std::move(*allocated)};
  source.address = source.allocation.address();
  REQUIRE(source.address != 0);

  auto changed = memory->ChangeProtection(
      source.address, kPage, PageProtection::Read | PageProtection::Write);
  REQUIRE(changed.has_value());
  REQUIRE(memory->Write(source.address, code).has_value());
  REQUIRE(changed->restore().has_value());
  REQUIRE(
      memory->FlushInstructionCache(source.address, code.size()).has_value());
  return source;
}

auto CallAsInt(std::uintptr_t address) -> int
{
  auto* function = reinterpret_cast<int (*)()>(address);  // NOLINT
  return function();
}

auto ReadBytes(MemoryOperations& memory, std::uintptr_t address,
               std::size_t size) -> std::vector<std::byte>
{
  std::vector<std::byte> bytes(size);
  REQUIRE(memory.Read(address, bytes).has_value());
  return bytes;
}

//------------------------------------------------------------------------------
// Fake backend: one contiguous arena. Source region at kSourceBase, near
// allocation returns kTrampolineBase (or an injected address/size), storage
// is a flat zero-filled buffer so Read/Write actually copy.</s>
constexpr auto kSourceBase = std::uintptr_t{0x100000};
constexpr auto kTrampolineBase = std::uintptr_t{0x200000};
constexpr auto kArenaSize = std::size_t{0x200000};
constexpr auto kFakePageSize = std::size_t{0x1000};

class FakeMemoryOperations final : public MemoryOperations
{
 public:
  std::vector<std::byte> arena{kArenaSize, std::byte{0}};
  std::set<std::string_view> fail_steps;
  std::uintptr_t near_address_override = 0;
  std::size_t near_size_override = 0;
  bool near_bounds_override = false;
  std::uintptr_t near_override_base = 0;
  int free_calls = 0;
  int allocate_calls = 0;

  auto RegionAt(std::uintptr_t address) -> Result<MemoryRegionInfo>
  {
    if (address >= kSourceBase && address < kSourceBase + kFakePageSize)
    {
      return MemoryRegionInfo{.base = kSourceBase,
                              .size = kFakePageSize,
                              .protection = PageProtection::Execute,
                              .state = PageState::Committed};
    }
    if (address >= kTrampolineBase && address < kTrampolineBase + kFakePageSize)
    {
      return MemoryRegionInfo{.base = kTrampolineBase,
                              .size = kFakePageSize,
                              .protection = PageProtection::Execute,
                              .state = PageState::Committed};
    }
    if (near_bounds_override && address >= near_override_base &&
        address - near_override_base < kFakePageSize)
    {
      return MemoryRegionInfo{.base = near_override_base,
                              .size = kFakePageSize,
                              .protection = PageProtection::Execute,
                              .state = PageState::Committed};
    }
    return Fail(ErrorCode::MemoryQueryFailed, "fake: unknown address");
  }

  auto Query(std::uintptr_t address) -> Result<MemoryRegionInfo> override
  { return RegionAt(address); }

  auto Check(std::uintptr_t address, std::size_t size, std::string_view step)
      -> Result<void>
  {
    if (fail_steps.contains(step))
    {
      if (step == "protect" || step == "read")
      {
        return Fail(ErrorCode::MemoryProtectionFailed,
                    "fake: injected failure");
      }
      if (step == "write")
      {
        return Fail(ErrorCode::MemoryWriteFailed, "fake: injected failure");
      }
      if (step == "flush")
      {
        return Fail(ErrorCode::MemoryCacheFlushFailed,
                    "fake: injected failure");
      }
      if (step == "read-memory")
      {
        return Fail(ErrorCode::MemoryReadFailed, "fake: injected failure");
      }
      return Fail(ErrorCode::MemoryAllocationFailed, "fake: injected");
    }
    const auto offset = OffsetOf(address);
    if (!offset.has_value() || size > arena.size() - *offset)
    {
      return Fail(ErrorCode::MemoryRangeInvalid, "fake: out of arena");
    }
    return Ok();
  }

  auto OffsetOf(std::uintptr_t address) const -> std::optional<std::size_t>
  {
    if (address < kArenaBase) { return std::nullopt; }
    const auto offset = static_cast<std::size_t>(address - kArenaBase);
    return offset < arena.size() ? std::optional{offset} : std::nullopt;
  }

  auto Read(std::uintptr_t address, std::span<std::byte> out)
      -> Result<void> override
  {
    if (fail_steps.contains("read-memory"))
    {
      return Fail(ErrorCode::MemoryReadFailed, "fake: injected read");
    }
    const auto offset = OffsetOf(address);
    if (!offset.has_value() || out.size() > arena.size() - *offset)
    {
      return Fail(ErrorCode::MemoryReadFailed, "fake: read out of arena");
    }
    std::memcpy(out.data(), arena.data() + *offset, out.size());
    return Ok();
  }

  auto Write(std::uintptr_t address, std::span<const std::byte> data)
      -> Result<void> override
  {
    if (fail_steps.contains("write"))
    {
      return Fail(ErrorCode::MemoryWriteFailed, "fake: injected write");
    }
    const auto offset = OffsetOf(address);
    if (!offset.has_value() || data.size() > arena.size() - *offset)
    {
      return Fail(ErrorCode::MemoryWriteFailed, "fake: write out of arena");
    }
    std::memcpy(arena.data() + *offset, data.data(), data.size());
    return Ok();
  }

  auto Protect(std::uintptr_t address, std::size_t size,
               PageProtection protection) -> Result<PageProtection> override
  {
    (void)protection;
    if (fail_steps.contains("protect"))
    {
      return Fail(ErrorCode::MemoryProtectionFailed, "fake: injected");
    }
    const auto offset = OffsetOf(address);
    if (!offset.has_value() || size > arena.size() - *offset)
    {
      return Fail(ErrorCode::MemoryProtectionFailed, "fake: bad range");
    }
    return PageProtection::Execute;
  }

  auto Allocate(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return Unused(size, alignment); }

  auto AllocateExecutable(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return Unused(size, alignment); }

  auto AllocateNear(const NearAllocationRequest& request)
      -> Result<Allocation> override
  {
    ++allocate_calls;
    if (fail_steps.contains("allocate"))
    {
      return Fail(ErrorCode::MemoryNearAllocationFailed, "fake: injected");
    }
    const auto base =
        near_address_override != 0 ? near_address_override : kTrampolineBase;
    const auto size =
        near_size_override != 0 ? near_size_override : request.size;
    if (near_bounds_override) { near_override_base = base; }
    return Allocation(*this, base, base, size, kFakePageSize);
  }

  auto Free(std::uintptr_t /*base_address*/,
            std::size_t /*reserved_size*/) noexcept -> Result<void> override
  {
    ++free_calls;
    return Ok();
  }

  auto FlushInstructionCache(std::uintptr_t address, std::size_t size)
      -> Result<void> override
  {
    if (fail_steps.contains("flush"))
    {
      return Fail(ErrorCode::MemoryCacheFlushFailed, "fake: injected");
    }
    const auto offset = OffsetOf(address);
    if (!offset.has_value() || size > arena.size() - *offset)
    {
      return Fail(ErrorCode::MemoryCacheFlushFailed, "fake: bad range");
    }
    return Ok();
  }

  void SeedSource(std::span<const std::byte> bytes)
  {
    const auto offset = OffsetOf(kSourceBase);
    REQUIRE(offset.has_value());
    std::memcpy(arena.data() + *offset, bytes.data(), bytes.size());
  }

  static constexpr auto kArenaBase = std::uintptr_t{0x100000};

 private:
  auto Unused(std::size_t /*size*/, std::size_t /*alignment*/)
      -> Result<Allocation>
  { return Fail(ErrorCode::UnsupportedCapability, "fake: unused"); }
};

auto TrampolineRequestFor(std::uintptr_t target, std::size_t minimum)
    -> TrampolineRequest
{
  return TrampolineRequest{.target_address = target,
                           .minimum_displaced_size = minimum};
}

}  // namespace

//------------------------------------------------------------------------------
// Real backend: execution tests
//------------------------------------------------------------------------------
TEST_CASE("Trampoline executes copied code and continues to the remainder",
          "[trampoline][real][execute]")  // NOLINT
{
  auto decoder = Decoder();
  auto memory = CreatePlatformMemoryOperations();
  REQUIRE(memory != nullptr);

  // mov eax, 42 ; ret
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});
  auto source = MakeSource(memory, code);
  const auto original = ReadBytes(*memory, source.address, code.size());

  auto created = CreatePlatformTrampoline(
      *decoder, *memory, TrampolineRequestFor(source.address, 5));
  REQUIRE(created.has_value());
  CHECK(created->valid());
  CHECK(created->address() != 0);
  CHECK(created->size() == 10);
  CHECK(created->displaced_size() == 5);
  CHECK(created->continuation_offset() == 5);
  CHECK(created->continuation_address() == source.address + 5);
  CHECK(created->target_address() == source.address);

  CHECK(CallAsInt(created->address()) == 42);
  CHECK(CallAsInt(source.address) == 42);

  // Target bytes were never modified.
  CHECK(ReadBytes(*memory, source.address, code.size()) == original);

  // The published trampoline starts with the copied instruction and ends
  // with the E9 continuation.
  const auto trampoline_code = ReadBytes(*memory, created->address(), 10);
  CHECK(trampoline_code[0] == std::byte{0xB8});
  CHECK(trampoline_code[5] == std::byte{0xE9});

  // Move transfers ownership; moved-from handle is invalid.
  auto moved = std::move(*created);
  CHECK_FALSE(created->valid());
  CHECK(moved.valid());

  // Explicit Release frees exactly once and invalidates the handle.
  REQUIRE(moved.Release().has_value());
  CHECK_FALSE(moved.valid());
  CHECK(moved.address() == 0);
  CHECK(moved.size() == 0);
  CHECK(moved.Release().has_value());  // idempotent on invalid handle
}

TEST_CASE("Trampoline executes RIP-relative rewritten load",
          "[trampoline][real][execute][rip-relative]")  // NOLINT
{
  auto decoder = Decoder();
  auto memory = CreatePlatformMemoryOperations();
  REQUIRE(memory != nullptr);

  // mov eax, [rip+0x3FA]  (6 bytes) ; ret
  // Instruction at +0, length 6, so target = addr+6+0x3FA = addr+0x400.
  auto block = std::vector<std::byte>(kPage, std::byte{0});
  const auto code = ToBytes({0x8B, 0x05, 0xFA, 0x03, 0x00, 0x00, 0xC3});
  std::memcpy(block.data(), code.data(), code.size());
  const auto value = std::int32_t{1234};
  std::memcpy(block.data() + 0x400,
              reinterpret_cast<const std::byte*>(&value),  // NOLINT
              sizeof(value));
  auto source = MakeSource(memory, block);
  // Sanity: the data cell really holds the expected value.
  std::int32_t read_back = 0;
  REQUIRE(memory
              ->Read(source.address + 0x400,
                     std::span<std::byte>(
                         reinterpret_cast<std::byte*>(&read_back),  // NOLINT
                         sizeof(read_back)))
              .has_value());
  REQUIRE(read_back == 1234);

  auto created = CreatePlatformTrampoline(
      *decoder, *memory, TrampolineRequestFor(source.address, 6));
  REQUIRE(created.has_value());
  CHECK(CallAsInt(created->address()) == 1234);
  CHECK(CallAsInt(source.address) == 1234);
}

TEST_CASE("Trampoline executes internal branch and relative call",
          "[trampoline][real][execute]")  // NOLINT
{
  auto decoder = Decoder();
  auto memory = CreatePlatformMemoryOperations();
  REQUIRE(memory != nullptr);

  // xor eax, eax ; jz +5 ; mov eax, 99 ; mov eax, 7 ; ret
  // Displaced block (14 bytes): 31 C0 74 05 B8 63 00 00 00 B8 07 00 00 00
  // jz target = offset 9 (second mov). Trampoline returns 7.
  const auto internal_code =
      ToBytes({0x31, 0xC0, 0x74, 0x05, 0xB8, 0x63, 0x00, 0x00, 0x00, 0xB8, 0x07,
               0x00, 0x00, 0x00, 0xC3});
  auto internal = MakeSource(memory, internal_code);
  auto internal_trampoline = CreatePlatformTrampoline(
      *decoder, *memory, TrampolineRequestFor(internal.address, 14));
  REQUIRE(internal_trampoline.has_value());
  CHECK(CallAsInt(internal_trampoline->address()) == 7);
  CHECK(CallAsInt(internal.address) == 7);

  // call helper(+0x40) ; continuation: add eax, 1 ; ret ; helper: mov eax,16 ;
  // ret call at +0: E8 disp32, target = addr+5+disp = addr+0x40 -> disp = 0x3B.
  auto call_block = std::vector<std::byte>(kPage, std::byte{0xCC});
  const auto call_code =
      ToBytes({0xE8, 0x3B, 0x00, 0x00, 0x00, 0x83, 0xC0, 0x01, 0xC3});
  std::memcpy(call_block.data(), call_code.data(), call_code.size());
  const auto helper = ToBytes({0xB8, 0x10, 0x00, 0x00, 0x00, 0xC3});
  std::memcpy(call_block.data() + 0x40, helper.data(), helper.size());

  auto call_source = MakeSource(memory, call_block);
  auto call_trampoline = CreatePlatformTrampoline(
      *decoder, *memory, TrampolineRequestFor(call_source.address, 5));
  REQUIRE(call_trampoline.has_value());
  CHECK(CallAsInt(call_trampoline->address()) == 17);
  CHECK(CallAsInt(call_source.address) == 17);
}

TEST_CASE("Trampoline rejects invalid requests on the real backend",
          "[trampoline][real][failure]")  // NOLINT
{
  auto decoder = Decoder();
  auto memory = CreatePlatformMemoryOperations();
  REQUIRE(memory != nullptr);

  auto zero_minimum = CreatePlatformTrampoline(*decoder, *memory,
                                               TrampolineRequestFor(0x1000, 0));
  REQUIRE_FALSE(zero_minimum.has_value());
  CHECK(zero_minimum.error().Code() == ErrorCode::RelocationFailed);

  auto null_target =
      CreatePlatformTrampoline(*decoder, *memory, TrampolineRequestFor(0, 5));
  REQUIRE_FALSE(null_target.has_value());
  CHECK(null_target.error().Code() == ErrorCode::MemoryRangeInvalid);
}

//------------------------------------------------------------------------------
// Fake backend: failure injection and lifetime accounting
//------------------------------------------------------------------------------
TEST_CASE("Fake backend: allocation failure frees nothing and propagates",
          "[trampoline][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  FakeMemoryOperations memory;
  memory.SeedSource(ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}));
  memory.fail_steps.insert("allocate");

  auto created = CreatePlatformTrampoline(*decoder, memory,
                                          TrampolineRequestFor(kSourceBase, 5));
  REQUIRE_FALSE(created.has_value());
  CHECK(created.error().Code() == ErrorCode::MemoryNearAllocationFailed);
  CHECK(memory.allocate_calls == 1);
  CHECK(memory.free_calls == 0);
}

TEST_CASE("Fake backend: out-of-range allocation is rejected and freed",
          "[trampoline][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  FakeMemoryOperations memory;
  memory.SeedSource(ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}));
  // An address far outside the rel32 window around the source.
  memory.near_address_override = kSourceBase + 0x90000000ULL;
  memory.near_bounds_override = true;

  auto created = CreatePlatformTrampoline(*decoder, memory,
                                          TrampolineRequestFor(kSourceBase, 5));
  REQUIRE_FALSE(created.has_value());
  CHECK(created.error().Code() == ErrorCode::MemoryNearAllocationFailed);
  CHECK(memory.free_calls == 1);
}

TEST_CASE("Fake backend: undersized allocation yields TrampolineTooSmall",
          "[trampoline][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  FakeMemoryOperations memory;
  memory.SeedSource(ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}));
  memory.near_size_override = 1;

  auto created = CreatePlatformTrampoline(*decoder, memory,
                                          TrampolineRequestFor(kSourceBase, 5));
  REQUIRE_FALSE(created.has_value());
  CHECK(created.error().Code() == ErrorCode::TrampolineTooSmall);
  CHECK(memory.free_calls == 1);
}

TEST_CASE("Fake backend: read, protect, write and flush failures propagate",
          "[trampoline][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});

  {
    FakeMemoryOperations memory;
    memory.SeedSource(code);
    memory.fail_steps.insert("read-memory");
    auto created = CreatePlatformTrampoline(
        *decoder, memory, TrampolineRequestFor(kSourceBase, 5));
    REQUIRE_FALSE(created.has_value());
    CHECK(created.error().Code() == ErrorCode::MemoryReadFailed);
    CHECK(memory.allocate_calls == 0);
    CHECK(memory.free_calls == 0);
  }
  {
    FakeMemoryOperations memory;
    memory.SeedSource(code);
    memory.fail_steps.insert("protect");
    auto created = CreatePlatformTrampoline(
        *decoder, memory, TrampolineRequestFor(kSourceBase, 5));
    REQUIRE_FALSE(created.has_value());
    CHECK(created.error().Code() == ErrorCode::MemoryProtectionFailed);
    CHECK(memory.free_calls == 1);
  }
  {
    FakeMemoryOperations memory;
    memory.SeedSource(code);
    memory.fail_steps.insert("write");
    auto created = CreatePlatformTrampoline(
        *decoder, memory, TrampolineRequestFor(kSourceBase, 5));
    REQUIRE_FALSE(created.has_value());
    CHECK(created.error().Code() == ErrorCode::MemoryWriteFailed);
    CHECK(memory.free_calls == 1);
  }
  {
    FakeMemoryOperations memory;
    memory.SeedSource(code);
    memory.fail_steps.insert("flush");
    auto created = CreatePlatformTrampoline(
        *decoder, memory, TrampolineRequestFor(kSourceBase, 5));
    REQUIRE_FALSE(created.has_value());
    CHECK(created.error().Code() == ErrorCode::MemoryCacheFlushFailed);
    CHECK(memory.free_calls == 1);
  }
}

TEST_CASE("Fake backend: success publishes bytes and frees on release",
          "[trampoline][fake]")  // NOLINT
{
  auto decoder = Decoder();
  FakeMemoryOperations memory;
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});
  memory.SeedSource(code);

  auto created = CreatePlatformTrampoline(*decoder, memory,
                                          TrampolineRequestFor(kSourceBase, 5));
  REQUIRE(created.has_value());
  CHECK(created->address() == kTrampolineBase);
  CHECK(created->size() == 10);
  CHECK(memory.free_calls == 0);

  // Published bytes: copied instruction first, E9 continuation last.
  const auto published = ReadBytes(memory, created->address(), created->size());
  CHECK(std::memcmp(published.data(), code.data(), 5) == 0);
  CHECK(published[5] == std::byte{0xE9});

  // Source bytes untouched by construction.
  CHECK(std::memcmp(memory.arena.data() +
                        (kSourceBase - FakeMemoryOperations::kArenaBase),
                    code.data(), code.size()) == 0);

  REQUIRE(created->Release().has_value());
  CHECK(memory.free_calls == 1);
}
