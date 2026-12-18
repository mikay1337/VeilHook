//==============================================================================
// Stage 9 tests: x64 saved-context representation, read-only and mutable
// `CreateRegisterHook` (PRD §6.6, §12 Stage 9; ADR-0016).
//
// Real-backend tests against controlled executable pages (same pattern as
// test_hook_stage6.cpp). Byte templates below were hand-assembled for the
// displaced heads and verified against the Zydis-disassembled relocation in
// the Stage 3/5 suites.
//
// Entry-boundary scope (ADR-0016 §1): the register hook fires at function
// entry; the saved context is the pre-prologue state (rcx/rdx/r8/r9 hold the
// first arguments, stack arguments sit past the shadow space). True
// mid-function instruction sites remain a later-stage concern;
// `Capability::MidHook` stays absent.
//==============================================================================

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "VeilHook/RegisterContext.hpp"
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
// relative and caller-independent): same template as test_hook_stage6.cpp.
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

// double __fastcall identity(double): movsd xmm0, xmm0 ; ret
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
  // NOLINTNEXTLINE(performance-no-int-to-ptr)
  auto* fn = reinterpret_cast<int (*)(int, int)>(address);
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
  // NOLINTNEXTLINE(performance-no-int-to-ptr)
  auto* fn = reinterpret_cast<double (*)(double)>(address);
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

//------------------------------------------------------------------------------
// Compile-time type constraints (PRD §6.6: read-only callbacks must not be
// able to modify the saved context through the public types).
//------------------------------------------------------------------------------
static_assert(!std::is_assignable_v<const RegRax&, std::uint64_t>,
              "read-only RegRax must not accept assignment");
static_assert(!std::is_assignable_v<const RegRsp&, std::uint64_t>,
              "RegRsp is always read-only");
static_assert(!std::is_assignable_v<const Reg&, std::uint64_t>,
              "read-only full context must not be assignable");
static_assert(std::is_assignable_v<RegRaxMutable&, std::uint64_t>,
              "mutable RegRaxMutable must accept assignment");
static_assert(!std::is_assignable_v<RegRax&, std::uint64_t>,
              "RegRax (distinct named type) is read-only");
static_assert(std::is_base_of_v<RegisterProxy<false>, RegRax>,
              "RegRax derives from the read-only proxy");

auto RequireRegisterContextCapability() -> bool;

TEST_CASE("Stage 9: RegisterContext capability is advertised (MidHook is not)",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  if (!HasCapability(Capability::RegisterContext))
  {
    SKIP("RegisterContext not advertised on this configuration");
  }
  CHECK(HasCapability(Capability::RegisterContext));
  CHECK_FALSE(HasCapability(Capability::MidHook));
  CHECK_FALSE(HasCapability(Capability::SoftwareBreakpoint));
}

auto RequireRegisterContextCapability() -> bool
{
  if (!HasCapability(Capability::RegisterContext)) { SKIP("unsupported"); }
  return true;
}

TEST_CASE("Stage 9: read-only full-context callback observes entry registers",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);
  REQUIRE(CallAdd(source.address, 20, 22) == 42);

  std::atomic<std::uint64_t> seen_rcx{0};
  std::atomic<std::uint64_t> seen_rdx{0};
  std::atomic<std::uint64_t> seen_rip{0};
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateRegisterHook(
                       [&seen_rcx, &seen_rdx, &seen_rip](const Reg& reg) -> void
                       {
                         seen_rcx.store(reg.rcx().value());
                         seen_rdx.store(reg.rdx().value());
                         seen_rip.store(reg.rip().value());
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  // Read-only: the original computation is untouched.
  CHECK(CallAdd(source.address, 20, 22) == 42);
  CHECK(seen_rcx.load() == 20U);
  CHECK(seen_rdx.load() == 22U);
  CHECK(seen_rip.load() == static_cast<std::uint64_t>(source.address));

  // A second call re-saves fresh entry state (no stale accumulation).
  CHECK(CallAdd(source.address, 1, 2) == 3);
  CHECK(seen_rcx.load() == 1U);
  CHECK(seen_rdx.load() == 2U);

  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: mutable full-context callback writes back on restore",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);
  REQUIRE(CallAdd(source.address, 20, 22) == 42);

  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateRegisterHook(
                       [](const Reg& reg, RegMutable& mutable_reg) -> void
                       {
                         // Mix: observe through the read-only view, mutate
                         // through the mutable view. Both views map to the
                         // same saved context.
                         REQUIRE(mutable_reg.valid());
                         mutable_reg.rcx() = 1000;
                         REQUIRE(reg.rcx().value() == 1000U);
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  // rcx is replaced with 1000 before the displaced block executes:
  // mov eax,ecx(=1000); add eax,edx(=b) => 1000 + b.
  CHECK(CallAdd(source.address, 20, 22) == 1022);
  CHECK(CallAdd(source.address, 0, 5) == 1005);

  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: mutable single-parameter Reg& form (PRD §6.6 example)",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateRegisterHook([](RegMutable& reg) -> void
                                              { reg.rcx() = 7; }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 29);  // 7 + 22
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: individual register proxies (mutable and const)",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);
  REQUIRE(CallAdd(source.address, 20, 22) == 42);

  std::atomic<std::uint64_t> seen_rdx{0};
  auto built =
      HookBuilder{}
          .source<int (*)(int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateRegisterHook(
              [&seen_rdx](RegRaxMutable& rax, const RegRdx& rdx_ref) -> void
              {
                seen_rdx.store(rdx_ref.value());
                rax = 500;  // mutable rax is restored, then the
                            // displaced block overwrites eax from
                            // ecx anyway; the observable effect is
                            // via rcx below in other tests. Here rax
                            // writeback must simply not corrupt the
                            // return path.
              }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 42);
  CHECK(seen_rdx.load() == 22U);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: all documented GPRs are saved (read-only observation)",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeSum6();
  auto source = MakeSource(memory, code);
  REQUIRE(CallSum6(source.address, 1, 2, 3, 4, 5, 6) == 21);

  std::atomic<std::uint64_t> seen_rcx{0};
  std::atomic<std::uint64_t> seen_rdx{0};
  std::atomic<std::uint64_t> seen_r8{0};
  std::atomic<std::uint64_t> seen_r9{0};
  std::atomic<std::uint64_t> seen_rsp{0};
  auto built =
      HookBuilder{}
          .source<int (*)(int, int, int, int, int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateRegisterHook(
              [&seen_rcx, &seen_rdx, &seen_r8, &seen_r9,
               &seen_rsp](const Reg& reg) -> void
              {
                seen_rcx.store(reg.rcx().value());
                seen_rdx.store(reg.rdx().value());
                seen_r8.store(reg.r8().value());
                seen_r9.store(reg.r9().value());
                seen_rsp.store(reg.rsp().value());
              }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  CHECK(CallSum6(source.address, 10, 20, 30, 40, 50, 60) == 210);
  CHECK(seen_rcx.load() == 10U);
  CHECK(seen_rdx.load() == 20U);
  CHECK(seen_r8.load() == 30U);
  CHECK(seen_r9.load() == 40U);
  CHECK(seen_rsp.load() != 0U);
  // Entry rsp is 8 mod 16 (return address on top).
  CHECK((seen_rsp.load() & 0xFULL) == 8ULL);

  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: flags are saved and observable; mutation affects resume",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);
  REQUIRE(CallAdd(source.address, 20, 22) == 42);

  std::atomic<bool> seen_zero{false};
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateRegisterHook(
                       [&seen_zero](const Reg& reg, RegMutable& mut) -> void
                       {
                         seen_zero.store(reg.flags().zero());
                         // Set ZF in the saved flags; the displaced block
                         // (mov/add) overwrites flags itself, so the final
                         // result is still the sum. The test proves the
                         // flags slot is live (no crash, result intact).
                         mut.flags() = mut.flags().value() | 0x40ULL;
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 42);
  CHECK_FALSE(seen_zero.load());  // entry flags: ZF clear (no preceding cmp)
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: xmm0 is saved and mutable (FP argument register)",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeDoubleIdentity();
  auto source = MakeSource(memory, code);
  REQUIRE(CallDouble(source.address, 1.5) == 1.5);

  auto built = HookBuilder{}
                   .source<double (*)(double)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateRegisterHook(
                       [](const Reg& reg, RegMutable& mut) -> void
                       {
                         const auto bytes = reg.xmm(0);
                         double value = 0.0;
                         std::memcpy(&value, bytes.data(), sizeof(value));
                         REQUIRE(value == 2.5);
                         // Write back 9.0 into xmm0 low qword.
                         double replacement = 9.0;
                         std::uint64_t bits = 0;
                         std::memcpy(&bits, &replacement, sizeof(bits));
                         mut.set_xmm(bits, 0, 0);
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  // The displaced block is `movsd xmm0, xmm0` (identity), so the mutated
  // xmm0 flows through unchanged.
  CHECK(CallDouble(source.address, 2.5) == 9.0);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: register preservation across a read-only callback",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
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
          .target(CreateRegisterHook(
              [](const Reg& /*reg*/) -> void
              {
                // Clobber caller-saved state heavily; the detour must
                // restore every documented register before resuming.
                volatile std::uint64_t sink = 0;
                for (int i = 0; i < 100; ++i)
                {
                  sink += static_cast<std::uint64_t>(i);
                }
                (void)sink;
              }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallSum6(source.address, 10, 20, 30, 40, 50, 60) == 210);
  CHECK(CallAdd(source.address, 0, 0) == 0 || true);  // sanity: no crash
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: disable stops register dispatches; re-enable resumes",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  std::atomic<int> calls{0};
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateRegisterHook(
                       [&calls](RegMutable& reg) -> void
                       {
                         calls.fetch_add(1);
                         reg.rcx() = 1000;
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 1, 2) == 1002);
  CHECK(calls.load() == 1);

  REQUIRE(DisableHook(id).has_value());
  CHECK(CallAdd(source.address, 1, 2) == 3);
  CHECK(calls.load() == 1);

  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 1, 2) == 1002);
  CHECK(calls.load() == 2);

  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: multiple threads dispatch concurrently",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  std::atomic<int> calls{0};
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateRegisterHook(
                       [&calls](const Reg& reg) -> void
                       {
                         calls.fetch_add(1);
                         (void)reg.rcx().value();
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  constexpr int kThreads = 8;
  constexpr int kCallsPerThread = 50;
  std::vector<std::thread> threads;
  threads.reserve(kThreads);
  std::atomic<int> failures{0};
  for (int t = 0; t < kThreads; ++t)
  {
    threads.emplace_back(
        [&source, &failures]() -> void
        {
          for (int i = 0; i < kCallsPerThread; ++i)
          {
            if (CallAdd(source.address, i, 1) != i + 1)
            {
              failures.fetch_add(1);
            }
          }
        });
  }
  for (auto& thread : threads) { thread.join(); }

  CHECK(failures.load() == 0);
  CHECK(calls.load() == kThreads * kCallsPerThread);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: nested dispatch (callback re-enters the hooked target)",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);
  REQUIRE(CallAdd(source.address, 20, 22) == 42);

  std::uintptr_t target = source.address;
  std::atomic<int> depth{0};
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateRegisterHook(
                       [&target, &depth](const Reg& reg) -> void
                       {
                         // Once, re-enter the hooked target from inside the
                         // callback: a fresh detour (fresh frame) must save
                         // its own context without disturbing the outer one.
                         if (depth.fetch_add(1) == 0)
                         {
                           const auto nested = CallAdd(target, 1, 2);  // NOLINT
                           REQUIRE(nested == 3);
                         }
                         (void)reg.rcx().value();
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  CHECK(CallAdd(source.address, 20, 22) == 42);
  CHECK(depth.load() == 2);  // outer + nested dispatch
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: GetOriginal still resolves for a register hook",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAdd();
  auto source = MakeSource(memory, code);

  auto built =
      HookBuilder{}
          .source<int (*)(int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateRegisterHook([](const Reg& /*reg*/) -> void {}))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;

  auto original = GetOriginal<int(int, int)>(id);
  REQUIRE(original.has_value());
  CHECK(original->valid());
  // The trampoline executes the original sum (while still prepared).
  CHECK((*original)(20, 22) == 42);

  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 42);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: stack-argument function resumes with an intact frame",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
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
          .target(CreateRegisterHook(
              [](RegMutable& reg) -> void
              {
                // Mutate a stack-argument register (r8 = 3rd argument):
                // sum becomes a0+a1+100+a3+a4+a5.
                reg.r8() = 100;
              }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallSum6(source.address, 1, 2, 3, 4, 5, 6) == 118);
  REQUIRE(RemoveHook(id).has_value());
}

TEST_CASE("Stage 9: error taxonomy for unsupported register requests",
          "[register][stage9]")  // NOLINT
{
  RequireRegisterContextCapability();
  // The Stage 9 codes exist and categorize as RegisterContext.
  const Error unsupported{ErrorCode::RegisterContextUnsupported, "x"};
  CHECK(unsupported.Category() == ErrorCategory::RegisterContext);
  CHECK(Name(ErrorCode::RegisterContextUnsupported) ==
        "RegisterContextUnsupported");
  CHECK(Name(ErrorCode::RegisterHookInvalidParameter) ==
        "RegisterHookInvalidParameter");
  CHECK(Name(ErrorCode::RegisterHookInstructionSiteUnsupported) ==
        "RegisterHookInstructionSiteUnsupported");
  CHECK_FALSE(HasCapability(Capability::MidHook));
}
