//==============================================================================
// Stage 5 tests: first Safe inline function hook (PRD §12 Stage 5; ADR-0012).
//
// Real-backend tests build real hooks against controlled executable
// functions and execute through the detour. Lifecycle tests cover build
// reservation, duplicate refusal, enable/disable/remove, batch order,
// GetOriginal, and the documented error mapping. The registry is reset
// between cases through the testing seam (each test file is its own
// process, so no cross-file pollution is possible).
//==============================================================================

#include <array>
#include <atomic>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "hook/HookRegistry.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "memory/MemoryOperations.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kPage = std::size_t{0x1000};

// mov eax, 42 ; ret -- a 5-byte displaced block plus the trailing ret.
auto CodeReturns42() -> std::array<std::byte, 6>
{
  return {std::byte{0xB8}, std::byte{0x2A}, std::byte{0x00},
          std::byte{0x00}, std::byte{0x00}, std::byte{0xC3}};
}

// pop rcx? No -- keep the second function distinct:
//   mov eax, 7 ; ret
auto CodeReturns7() -> std::array<std::byte, 6>
{
  return {std::byte{0xB8}, std::byte{0x07}, std::byte{0x00},
          std::byte{0x00}, std::byte{0x00}, std::byte{0xC3}};
}

// (byte-vector conversion helper intentionally omitted: the controlled
// sources below compare against the original byte arrays directly.)

// Detour targets: plain functions whose addresses outlive every test.
// Stage 5 accepts function pointers and non-capturing callables only.
auto DetourReturns7() -> int { return 7; }
auto DetourReturns100() -> int { return 100; }
auto DetourReturns200() -> int { return 200; }
auto DetourReturns1() -> int { return 1; }
auto DetourReturns2() -> int { return 2; }
auto DetourReturns3() -> int { return 3; }
auto DetourReturns9() -> int { return 9; }
// Used only for its type in the compile-time deduction checks below.
[[maybe_unused]] auto DetourReturns55() -> int { return 55; }

// Allocates an executable page holding `code`, restores RX, flushes.
struct SourceFunction
{
  Allocation allocation;
  std::uintptr_t address = 0;
};

auto MakeSource(MemoryOperations& memory, std::span<const std::byte> code)
    -> SourceFunction
{
  auto allocated = memory.AllocateExecutable(kPage, kPage);
  REQUIRE(allocated.has_value());
  SourceFunction source{.allocation = std::move(*allocated)};
  source.address = source.allocation.address();
  REQUIRE(source.address != 0);

  auto changed = memory.ChangeProtection(
      source.address, kPage, PageProtection::Read | PageProtection::Write);
  REQUIRE(changed.has_value());
  REQUIRE(memory.Write(source.address, code).has_value());
  REQUIRE(changed->restore().has_value());
  REQUIRE(
      memory.FlushInstructionCache(source.address, code.size()).has_value());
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

// The registry tests own their backends through the testing seam so the
// source-function allocation and the hook machinery share one backend.
struct Fixture
{
  Fixture(const Fixture&) = delete;
  auto operator=(const Fixture&) -> Fixture& = delete;
  Fixture(Fixture&&) = delete;
  auto operator=(Fixture&&) -> Fixture& = delete;

  std::unique_ptr<MemoryOperations> memory_owner;
  MemoryOperations* memory = nullptr;

  Fixture()
  {
    memory_owner = CreatePlatformMemoryOperations();
    REQUIRE(memory_owner != nullptr);
    memory = memory_owner.get();
    auto decoder = CreatePlatformInstructionDecoder();
    REQUIRE(decoder.has_value());
    auto coordinator = CreatePlatformThreadCoordinator();
    REQUIRE(coordinator != nullptr);
    detail::Registry().SetBackendsForTesting(nullptr, std::move(*decoder),
                                             std::move(coordinator));
    // Registry memory override stays null: it creates its own platform
    // backend sharing the same process memory.
  }

  ~Fixture() { detail::Registry().ResetForTesting(); }
};

}  // namespace

TEST_CASE(
    "Stage 5: build reserves without activation; enable detours; "
    "GetOriginal calls through; disable and remove restore",
    "[hook][lifecycle]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeReturns42();
  auto source = MakeSource(memory, code);
  const auto original = ReadBytes(memory, source.address, code.size());
  REQUIRE(CallAsInt(source.address) == 42);

  auto built = HookBuilder{}
                   .source<int (*)()>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourReturns7))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  CHECK(id == static_cast<HookId>(source.address));

  // Build must not activate: target bytes and behavior unchanged.
  CHECK(ReadBytes(memory, source.address, code.size()) == original);
  CHECK(CallAsInt(source.address) == 42);

  // GetOriginal on a prepared hook returns the trampoline view.
  auto prepared_original = GetOriginal<int (*)()>(id);
  REQUIRE(prepared_original.has_value());
  CHECK(prepared_original->valid());
  CHECK((*prepared_original)() == 42);

  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAsInt(source.address) == 7);

  // The original is still reachable through the trampoline while enabled.
  auto original_view = GetOriginal<int (*)()>(id);
  REQUIRE(original_view.has_value());
  CHECK((*original_view)() == 42);

  REQUIRE(DisableHook(id).has_value());
  CHECK(CallAsInt(source.address) == 42);
  CHECK(ReadBytes(memory, source.address, code.size()) == original);

  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAsInt(source.address) == 7);
  REQUIRE(RemoveHook(id).has_value());
  CHECK(CallAsInt(source.address) == 42);
  CHECK(ReadBytes(memory, source.address, code.size()) == original);

  // After removal the ID is unknown again (no generation tag: a rebuild at
  // the same address reuses the value, which is documented caller duty).
  CHECK(EnableHook(id).error().Code() == ErrorCode::HookNotFound);
  CHECK_FALSE(GetOriginal<int (*)()>(id).has_value());
}

TEST_CASE("Stage 5: duplicate build refused; prepared ownership retained",
          "[hook][lifecycle]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeReturns42();
  auto source = MakeSource(memory, code);

  auto first = HookBuilder{}
                   .source<int (*)()>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourReturns1))
                   .build();
  REQUIRE(first.has_value());

  auto second = HookBuilder{}
                    .source<int (*)()>(source.address)
                    .patch_with_cold()
                    .jump_with_inline()
                    .target(CreateFunctionHook(&DetourReturns2))
                    .build();
  REQUIRE_FALSE(second.has_value());
  CHECK(second.error().Code() == ErrorCode::HookAlreadyExists);
  CHECK(CallAsInt(source.address) == 42);  // never overwritten

  REQUIRE(RemoveHook(*first).has_value());

  // After completed removal the address may be hooked again.
  auto rebuilt = HookBuilder{}
                     .source<int (*)()>(source.address)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook(&DetourReturns3))
                     .build();
  REQUIRE(rebuilt.has_value());
  CHECK(*rebuilt == *first);  // documented ABA: same value, new hook
  REQUIRE(RemoveHook(*rebuilt).has_value());
}

TEST_CASE("Stage 5: lifecycle error mapping for invalid and unknown ids",
          "[hook][lifecycle]")  // NOLINT
{
  const Fixture fixture;
  CHECK(EnableHook(kInvalidHookId).error().Code() == ErrorCode::HookInvalid);
  CHECK(DisableHook(kInvalidHookId).error().Code() == ErrorCode::HookInvalid);
  CHECK(RemoveHook(kInvalidHookId).error().Code() == ErrorCode::HookInvalid);
  CHECK_FALSE(GetOriginal<int (*)()>(kInvalidHookId).has_value());

  const auto unknown = HookId{0x1234000};
  CHECK(EnableHook(unknown).error().Code() == ErrorCode::HookNotFound);
  CHECK(DisableHook(unknown).error().Code() == ErrorCode::HookNotFound);
  CHECK(RemoveHook(unknown).error().Code() == ErrorCode::HookNotFound);
}

TEST_CASE("Stage 5: already-enabled and not-enabled report distinctly",
          "[hook][lifecycle]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeReturns42();
  auto source = MakeSource(memory, code);

  auto built = HookBuilder{}
                   .source<int (*)()>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourReturns9))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;

  CHECK(DisableHook(id).error().Code() == ErrorCode::HookNotEnabled);
  REQUIRE(EnableHook(id).has_value());
  CHECK(EnableHook(id).error().Code() == ErrorCode::HookAlreadyEnabled);
  REQUIRE(DisableHook(id).has_value());
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 5: EnableAll/DisableAll operate on the runtime table",
          "[hook][batch]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto first_code = CodeReturns42();
  auto second_code = CodeReturns7();
  auto first_source = MakeSource(memory, first_code);
  auto second_source = MakeSource(memory, second_code);

  auto first = HookBuilder{}
                   .source<int (*)()>(first_source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourReturns100))
                   .build();
  REQUIRE(first.has_value());
  auto second = HookBuilder{}
                    .source<int (*)()>(second_source.address)
                    .patch_with_cold()
                    .jump_with_inline()
                    .target(CreateFunctionHook(&DetourReturns200))
                    .build();
  REQUIRE(second.has_value());

  REQUIRE(EnableAll().has_value());
  CHECK(CallAsInt(first_source.address) == 100);
  CHECK(CallAsInt(second_source.address) == 200);

  // A second EnableAll skips hooks already in the requested state.
  REQUIRE(EnableAll().has_value());

  REQUIRE(DisableAll().has_value());
  CHECK(CallAsInt(first_source.address) == 42);
  CHECK(CallAsInt(second_source.address) == 7);

  REQUIRE(RemoveHook(*first).has_value());
  REQUIRE(RemoveHook(*second).has_value());
}

// A real C++ function used as a typed source. Its signature is deduced at
// compile time; runtime patching of the test binary's own code is not
// attempted (the enable transaction would coordinate the process against
// itself), so execution coverage stays with the controlled-page cases
// above and this case verifies the deduction shapes only.
auto Stage5SampleFunction() -> int { return 42; }

using SampleFunctionPointer = int (*)();

// The builder stage returned by .source(fn-pointer) knows the signature.
static_assert(std::same_as<decltype(std::declval<HookBuilder&&>().source(
                               static_cast<SampleFunctionPointer>(nullptr))),
                           detail::TypedHookBuilder<int()>>);

TEST_CASE("Stage 5: typed function source deduces the signature",
          "[hook][builder]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;

  // Deduced-signature source against a controlled page: the builder stage
  // type proves the deduction; a raw-address build with the same signature
  // exercises the runtime path (covered in depth above).
  static_assert(
      detail::kCallableMatchesSignature<decltype(&DetourReturns55), int()>);
  static_assert(
      !detail::kCallableMatchesSignature<decltype(&DetourReturns55), int(int)>);

  auto code = CodeReturns42();
  auto source = MakeSource(memory, code);
  CHECK(CallAsInt(source.address) == 42);
}

TEST_CASE("Stage 5/7: unsafe requests fail explicitly; page-trap is gated",
          "[hook][builder]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeReturns42();
  auto source = MakeSource(memory, code);

  // Stage 7 (ADR-0013): the page-trap strategy is GATED -- PageTrapPatching
  // is absent until the execution gate's context preservation is proven,
  // so the request (via both the new name and the deprecated alias) fails
  // explicitly at build and is never silently downgraded to coldpatch.
  // The internal machinery is exercised directly by
  // test_hook_stage7.cpp.
  auto hot = HookBuilder{}
                 .source<int (*)()>(source.address)
                 .patch_with_page_trap()
                 .jump_with_inline()
                 .target(CreateFunctionHook(&DetourReturns1))
                 .build();
  REQUIRE_FALSE(hot.has_value());
  CHECK(hot.error().Code() == ErrorCode::PatchLayoutNotHotpatchable);

  auto alias = HookBuilder{}
                   .source<int (*)()>(source.address)
                   .patch_with_hotpatch()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourReturns1))
                   .build();
  REQUIRE_FALSE(alias.has_value());
  CHECK(alias.error().Code() == ErrorCode::PatchLayoutNotHotpatchable);

  // NOTE: `.unsafe()` returns the builder stage; the request must still
  // fail at build rather than silently downgrade validation.
  auto unsafe_built = HookBuilder{}
                          .source<int (*)()>(source.address)
                          .unsafe()
                          .patch_with_cold()
                          .jump_with_inline()
                          .target(CreateFunctionHook(&DetourReturns1))
                          .build();
  REQUIRE_FALSE(unsafe_built.has_value());
  CHECK(unsafe_built.error().Code() == ErrorCode::UnsupportedCapability);
}

TEST_CASE("Stage 5/7: FunctionHook advertised; page-trap capability gated off",
          "[hook][capability]")  // NOLINT
{
  CHECK(HasCapability(Capability::FunctionHook));
  // ADR-0013 §7.4-7.5: PageTrapPatching stays absent until the execution
  // gate is proven. (The deprecated InlineHotPatch alias is 0, so
  // HasCapability(InlineHotPatch) is vacuously true -- assert the value,
  // not the predicate.)
  CHECK_FALSE(HasCapability(Capability::PageTrapPatching));
  CHECK(static_cast<std::uint64_t>(Capability::InlineHotPatch) == 0);
}

TEST_CASE("Stage 5: concurrent duplicate builds have exactly one winner",
          "[hook][concurrency]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeReturns42();
  auto source = MakeSource(memory, code);

  constexpr auto kThreads = 8;
  std::atomic<int> successes{0};
  std::atomic<int> already_exists{0};
  std::vector<std::thread> workers;
  workers.reserve(kThreads);
  for (int i = 0; i < kThreads; ++i)
  {
    workers.emplace_back(
        [&]() -> void
        {
          auto built = HookBuilder{}
                           .source<int (*)()>(source.address)
                           .patch_with_cold()
                           .jump_with_inline()
                           .target(CreateFunctionHook(&DetourReturns1))
                           .build();
          if (built.has_value()) { successes.fetch_add(1); }
          else if (built.error().Code() == ErrorCode::HookAlreadyExists)
          {
            already_exists.fetch_add(1);
          }
        });
  }
  for (auto& worker : workers) { worker.join(); }

  CHECK(successes.load() == 1);
  CHECK(already_exists.load() == kThreads - 1);
  CHECK(CallAsInt(source.address) == 42);

  REQUIRE(RemoveHook(static_cast<HookId>(source.address)).has_value());
}

TEST_CASE("Stage 5: GetOriginal stays callable while disabled",
          "[hook][lifecycle]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeReturns42();
  auto source = MakeSource(memory, code);

  auto built = HookBuilder{}
                   .source<int (*)()>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourReturns7))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;

  auto prepared = GetOriginal<int (*)()>(id);
  REQUIRE(prepared.has_value());
  CHECK((*prepared)() == 42);

  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAsInt(source.address) == 7);
  REQUIRE(DisableHook(id).has_value());

  auto disabled = GetOriginal<int (*)()>(id);
  REQUIRE(disabled.has_value());
  CHECK((*disabled)() == 42);

  REQUIRE(RemoveHook(id).has_value());
  CHECK_FALSE(GetOriginal<int (*)()>(id).has_value());
}

TEST_CASE("Stage 5: verified rollback during enable releases the reservation",
          "[hook][lifecycle]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeReturns42();
  auto source = MakeSource(memory, code);
  const auto original = ReadBytes(memory, source.address, code.size());

  auto built = HookBuilder{}
                   .source<int (*)()>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DetourReturns7))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;

  // External writer between build and enable: the transaction's snapshot
  // step catches the mismatch and rolls back (ADR-0005/0012). Mutate one
  // byte of the displaced head and then restore the function bytes so the
  // rebuild below sees a clean target.
  {
    auto changed = memory.ChangeProtection(
        source.address, kPage, PageProtection::Read | PageProtection::Write);
    REQUIRE(changed.has_value());
    std::array<std::byte, 1> tamper{std::byte{0x90}};
    REQUIRE(memory.Write(source.address, tamper).has_value());
    REQUIRE(changed->restore().has_value());
  }

  auto enabled = EnableHook(id);
  REQUIRE_FALSE(enabled.has_value());
  CHECK(enabled.error().Code() == ErrorCode::PatchTargetModified);

  // The verified rollback released the reservation: the id is gone and the
  // address may be rebuilt (after the external tamper is repaired).
  CHECK(EnableHook(id).error().Code() == ErrorCode::HookNotFound);
  {
    auto changed = memory.ChangeProtection(
        source.address, kPage, PageProtection::Read | PageProtection::Write);
    REQUIRE(changed.has_value());
    REQUIRE(memory.Write(source.address, original).has_value());
    REQUIRE(changed->restore().has_value());
    REQUIRE(memory.FlushInstructionCache(source.address, original.size())
                .has_value());
  }
  auto rebuilt = HookBuilder{}
                     .source<int (*)()>(source.address)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook(&DetourReturns7))
                     .build();
  REQUIRE(rebuilt.has_value());
  REQUIRE(EnableHook(*rebuilt).has_value());
  CHECK(CallAsInt(source.address) == 7);
  REQUIRE(RemoveHook(*rebuilt).has_value());
  CHECK(CallAsInt(source.address) == 42);
}
