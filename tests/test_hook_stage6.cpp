//==============================================================================
// Stage 6 tests: capturing lambda ownership, HookContext, single-hook
// callback lifetime (PRD §12 Stage 6; ADR-0008, ADR-0012).
//
// Real-backend tests against controlled executable pages (same pattern as
// test_hook.cpp). Byte templates below were hand-assembled for the displaced
// heads and verified against the Zydis-disassembled relocation in the
// Stage 3/5 suites.
//==============================================================================

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <numeric>
#include <snitch/snitch.hpp>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "hook/HookRegistry.hpp"
#include "memory/MemoryOperations.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kPage = std::size_t{0x1000};

// int __fastcall add(int,int): mov eax,ecx ; add eax,edx ; ret
//   89 C8 01 D0 C3  (5-byte displaced head + ret)
auto CodeAdd() -> std::array<std::byte, 6>
{
  return {std::byte{0x89}, std::byte{0xC8}, std::byte{0x01},
          std::byte{0xD0}, std::byte{0xC3}, std::byte{0x90}};
}

// int __fastcall sum6(int,int,int,int,int,int): reads its stack arguments
// via rbp (established with `push rbp` first, so the offsets are frame-
// relative and caller-independent):
//   push rbp            55
//   mov rbp, rsp        48 89 E5
//   mov eax, ecx        89 C8
//   add eax, edx        01 D0
//   add eax, r8d        44 01 C0   (REX.R: reg field = r8 source)
//   add eax, r9d        44 01 C8
//   add eax, [rbp+48]   03 45 30   (5th arg: rbp+40 is the return slot;
//   add eax, [rbp+56]   03 45 38    verified by probe: 10000/100000 there)
//   pop rbp             5D
//   ret                 C3
// Total: 1+3+2+2+3+3+3+3+1+1 = 22 bytes, all plain relocatable instructions.
auto CodeSum6() -> std::array<std::byte, 22>
{
  return {std::byte{0x55},  // push rbp
          std::byte{0x48}, std::byte{0x89},
          std::byte{0xE5},                   // mov rbp, rsp
          std::byte{0x89}, std::byte{0xC8},  // mov eax, ecx
          std::byte{0x01}, std::byte{0xD0},  // add eax, edx
          std::byte{0x44}, std::byte{0x01},
          std::byte{0xC0},  // add eax, r8d
          std::byte{0x44}, std::byte{0x01},
          std::byte{0xC8},  // add eax, r9d
          std::byte{0x03}, std::byte{0x45},
          std::byte{0x30},  // add eax, dword [rbp+48]
          std::byte{0x03}, std::byte{0x45},
          std::byte{0x38},   // add eax, dword [rbp+56]
          std::byte{0x5D},   // pop rbp
          std::byte{0xC3}};  // ret
}

// double __fastcall fpd(double): decoded head is the argument copy itself:
//   movsd xmm0, xmm0  F2 0F 10 C0 ; ret  C3
auto CodeDoubleIdentity() -> std::array<std::byte, 5>
{
  return {std::byte{0xF2}, std::byte{0x0F}, std::byte{0x10}, std::byte{0xC0},
          std::byte{0xC3}};
}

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

auto CallAdd(std::uintptr_t address, int a, int b) -> int
{
  auto* fn = reinterpret_cast<int (*)(int, int)>(address);  // NOLINT
  return fn(a, b);
}

auto CallSum6(std::uintptr_t address, int a, int b, int c, int d, int e, int f)
    -> int
{
  // NOLINTNEXTLINE(performance-no-int-to-ptr)
  auto* fn = reinterpret_cast<int (*)(int, int, int, int, int, int)>(address);
  return fn(a, b, c, d, e, f);
}

auto CallDouble(std::uintptr_t address, double value) -> double
{
  auto* fn = reinterpret_cast<double (*)(double)>(address);  // NOLINT
  return fn(value);
}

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
  }

  ~Fixture() { detail::Registry().ResetForTesting(); }
};

}  // namespace

TEST_CASE("Stage 6: capturing lambda keeps captured state after builder scope",
          "[hook][stage6]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);
  REQUIRE(CallAdd(source.address, 20, 22) == 42);

  std::atomic<int> captured_uses{0};
  HookId id = kInvalidHookId;
  {
    const int bias = 1000;
    auto built = HookBuilder{}
                     .source<int (*)(int, int)>(source.address)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook(
                         [bias = bias, &captured_uses](int x, int y) -> int
                         {
                           captured_uses.fetch_add(1);
                           return x + y + bias;
                         }))
                     .build();
    REQUIRE(built.has_value());
    id = *built;
  }  // builder (and its target wrapper) destroyed here; hook owns the bundle.

  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 1, 2) == 1003);
  CHECK(CallAdd(source.address, 40, 2) == 1042);
  CHECK(captured_uses.load() == 2);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 6: HookContext call_original bypasses the callback",
          "[hook][stage6]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  auto built =
      HookBuilder{}
          .source<int (*)(int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateFunctionHook(
              [](int x, int y, const HookContext<int(int, int)>& ctx) -> int
              { return ctx.call_original(x, y) + 5; }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 47);  // original 42, +5
  CHECK(CallAdd(source.address, 1, 1) == 7);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 6: DisableHook from a normal thread stops dispatches",
          "[hook][stage6]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  std::atomic<int> callback_count{0};
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(
                       [&callback_count](int x, int y) -> int
                       {
                         callback_count.fetch_add(1);
                         return x + y + 100;
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  CHECK(CallAdd(source.address, 1, 2) == 103);
  CHECK(callback_count.load() == 1);
  REQUIRE(DisableHook(id).has_value());
  CHECK(CallAdd(source.address, 1, 2) == 3);
  CHECK(callback_count.load() == 1);

  // Re-enable dispatches again.
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 1, 2) == 103);
  CHECK(callback_count.load() == 2);
  REQUIRE(RemoveHook(id).has_value());
}

namespace
{

// Move-only callable: exercises the Stage 6 documented decision. The hook
// owns it by move into the bundle; copies are impossible.
struct MoveOnlyAdder
{
  std::unique_ptr<int> bias;

  MoveOnlyAdder() = default;
  MoveOnlyAdder(const MoveOnlyAdder&) = delete;
  auto operator=(const MoveOnlyAdder&) = delete;
  MoveOnlyAdder(MoveOnlyAdder&&) noexcept = default;
  auto operator=(MoveOnlyAdder&&) noexcept -> MoveOnlyAdder& = default;
  ~MoveOnlyAdder() = default;

  auto operator()(int x, int y) const -> int { return x + y + *bias; }
};

}  // namespace

TEST_CASE("Stage 6: move-only capturing callable is owned by the hook",
          "[hook][stage6]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  MoveOnlyAdder adder;
  adder.bias = std::make_unique<int>(500);
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(std::move(adder)))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 1, 1) == 502);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE(
    "Stage 6: six-argument signature survives the register/stack rotation",
    "[hook][stage6]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeSum6();
  auto source = MakeSource(memory, code);
  REQUIRE(CallSum6(source.address, 1, 2, 3, 4, 5, 6) == 21);

  auto built =
      HookBuilder{}
          .source<int (*)(int, int, int, int, int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateFunctionHook(
              [scale = 10](int a, int b, int c, int d, int e, int f) -> int
              { return (a + b + c + d + e + f) * scale; }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallSum6(source.address, 1, 2, 3, 4, 5, 6) == 210);
  CHECK(CallSum6(source.address, 10, 20, 30, 40, 50, 60) == 2100);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 6: floating-point argument survives the xmm rotation",
          "[hook][stage6]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeDoubleIdentity();
  auto source = MakeSource(memory, code);
  REQUIRE(CallDouble(source.address, 1.5) == 1.5);

  auto built =
      HookBuilder{}
          .source<double (*)(double)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateFunctionHook([factor = 2.0](double value) -> double
                                     { return value * factor; }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallDouble(source.address, 1.5) == 3.0);
  CHECK(CallDouble(source.address, -2.25) == -4.5);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 6: recursive calls through the hooked target work",
          "[hook][stage6]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  // The detour re-enters the hooked target once per nested call: depth 3.
  std::uintptr_t target = source.address;
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(
                       [&target, depth = 0](int x, int y) mutable -> int
                       {
                         if (depth < 3)
                         {
                           ++depth;
                           auto* fn =
                               reinterpret_cast<int (*)(int, int)>(  // NOLINT
                                   target);
                           return fn(x, y) + 1;
                         }
                         return x + y;
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  // innermost: 3; each level adds 1 -> 3 + 3 = 6
  CHECK(CallAdd(source.address, 1, 2) == 6);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 6: RemoveHook during callback defers; caller retries",
          "[hook][stage6][lifetime]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  std::atomic<bool> inside{false};
  std::atomic<bool> release{false};
  Result<void> remove_result = std::unexpected(Error{});
  HookId id = kInvalidHookId;
  auto built =
      HookBuilder{}
          .source<int (*)(int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateFunctionHook(
              [&](int x, int y) -> int
              {
                inside.store(true);
                while (!release.load())
                {
                  std::this_thread::sleep_for(std::chrono::milliseconds(2));
                }
                return x + y;
              }))
          .build();
  REQUIRE(built.has_value());
  id = *built;
  REQUIRE(EnableHook(id).has_value());

  std::thread caller([&]() -> void { (void)CallAdd(source.address, 1, 2); });
  while (!inside.load())
  {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  remove_result = RemoveHook(id);
  CHECK(remove_result.has_value() == false);
  CHECK(remove_result.error().Code() == ErrorCode::ReclamationDeferred);
  release.store(true);
  caller.join();
  // No epilogue finalization: the caller retries after the call drains.
  REQUIRE(RemoveHook(id).has_value());
  CHECK(EnableHook(id).error().Code() == ErrorCode::HookNotFound);
}

TEST_CASE("Stage 6: concurrent calls with enable/disable churn stay consistent",
          "[hook][stage6][stress]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  auto built =
      HookBuilder{}
          .source<int (*)(int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateFunctionHook(
              [](int x, int y, const HookContext<int(int, int)>& ctx) -> int
              { return ctx.call_original(x, y) + 1; }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  constexpr auto kThreads = 6;
  constexpr auto kCallsPerThread = 400;
  std::atomic<int> bad_results{0};
  std::vector<std::thread> workers;
  workers.reserve(kThreads);
  for (int t = 0; t < kThreads; ++t)
  {
    workers.emplace_back(
        [&, t]() -> void
        {
          for (int i = 0; i < kCallsPerThread; ++i)
          {
            const int a = (t * 1000) + i;
            const int result = CallAdd(source.address, a, 1);
            // Legal results: original (a+1) or hooked
            // (a+2). Anything else is corruption.
            if (result != a + 1 && result != a + 2)
            {
              bad_results.fetch_add(1);
            }
          }
        });
  }
  // Churn enable/disable from this thread while calls hammer the target.
  for (int i = 0; i < 40; ++i)
  {
    // NOLINTNEXTLINE(bugprone-unused-return-value)
    static_cast<void>(DisableHook(id));
    // NOLINTNEXTLINE(bugprone-unused-return-value)
    static_cast<void>(EnableHook(id));
  }
  for (auto& worker : workers) { worker.join(); }
  CHECK(bad_results.load() == 0);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE(
    "Stage 6: duplicate builds never overwrite during callback/lifecycle "
    "stress",
    "[hook][stage6][stress]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  std::atomic<int> callback_value{0};
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(
                       [&callback_value](int, int) -> int
                       {
                         callback_value.store(777);
                         return 777;
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  std::atomic<int> duplicate_wins{0};
  std::vector<std::thread> workers;
  workers.reserve(4);
  for (int t = 0; t < 4; ++t)
  {
    workers.emplace_back(
        [&]() -> void
        {
          for (int i = 0; i < 60; ++i)
          {
            auto dup = HookBuilder{}
                           .source<int (*)(int, int)>(source.address)
                           .patch_with_cold()
                           .jump_with_inline()
                           .target(CreateFunctionHook([](int, int) -> int
                                                      { return -1; }))
                           .build();
            if (dup.has_value()) { duplicate_wins.fetch_add(1); }
            (void)CallAdd(source.address, 1, 2);
          }
        });
  }
  for (auto& worker : workers) { worker.join(); }
  CHECK(duplicate_wins.load() == 0);
  CHECK(callback_value.load() == 777);  // original owner never overwritten
  REQUIRE(RemoveHook(id).has_value());
}
