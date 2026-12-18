//==============================================================================
// Stage 10 tests: Windows x64 software breakpoints (PRD §6.8, §12 Stage 10;
// ADR-0010).
//
// Real-backend tests against controlled executable pages (same pattern as
// test_register_hook.cpp). The site byte is replaced with 0xCC by
// EnableBreakpoint; the process VEH handler claims only registered, armed
// sites, invokes the Stage 9 register-context callback, and redirects the
// faulting thread through the per-site trampoline, which executes the
// relocated original instruction and falls through to the continuation.
//
// Scope notes (ADR-0010): this suite covers the Stage 10 software trigger.
// Hardware breakpoints (Stage 11) have their own suite in
// test_hardware_breakpoint.cpp. A debugger or other exception handler that is
// earlier in the VEH chain still observes the exception if it requests
// first-in-chain registration; unrelated exceptions are forwarded untouched.
//==============================================================================

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#endif

#include "VeilHook/Breakpoint.hpp"
#include "VeilHook/Error.hpp"
#include "VeilHook/Platform.hpp"
#include "VeilHook/RegisterContext.hpp"
#include "breakpoint/BreakpointRegistry.hpp"
#include "memory/MemoryOperations.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kPage = std::size_t{0x1000};

// int __fastcall add(int,int): mov eax,ecx ; add eax,edx ; ret
auto CodeAdd() -> std::array<std::byte, 6>
{
  return {std::byte{0x89}, std::byte{0xC8}, std::byte{0x01},
          std::byte{0xD0}, std::byte{0xC3}, std::byte{0x90}};
}

// int __fastcall flags(int): xor eax,eax ; test ecx,ecx ; setnz al ; ret
// (breakpoint at the setnz observes the flags test left behind)
auto CodeFlags() -> std::array<std::byte, 8>
{
  return {std::byte{0x31}, std::byte{0xC0}, std::byte{0x85}, std::byte{0xC9},
          std::byte{0x0F}, std::byte{0x95}, std::byte{0xC0}, std::byte{0xC3}};
}

// int __fastcall one(int): push rbp ; mov rbp,rsp ; mov eax,ecx ; pop rbp ; ret
// (the site is the 1-byte prologue instruction)
auto CodeOneByte() -> std::array<std::byte, 8>
{
  return {std::byte{0x55}, std::byte{0x48}, std::byte{0x89}, std::byte{0xE5},
          std::byte{0x89}, std::byte{0xC8}, std::byte{0x5D}, std::byte{0xC3}};
}

// int __fastcall rip_relative(): mov eax, [rip+0xFA] ; ret, with the value
// 12345 stored at page offset 0x100 (the relocation has to rewrite the
// RIP-relative displacement for the trampoline).
auto CodeRipRelative() -> std::array<std::byte, 0x108>
{
  std::array<std::byte, 0x108> image{};
  image[0] = std::byte{0x8B};
  image[1] = std::byte{0x05};
  image[2] = std::byte{0xFA};
  image[3] = std::byte{0x00};
  image[4] = std::byte{0x00};
  image[5] = std::byte{0x00};
  image[6] = std::byte{0xC3};
  image[0x100] = std::byte{0x39};  // 12345 == 0x3039
  image[0x101] = std::byte{0x30};
  return image;
}

// int __fastcall foreign(): int3 ; mov eax,7 ; ret (an unregistered 0xCC).
auto CodeForeignInt3() -> std::array<std::byte, 7>
{
  return {std::byte{0xCC}, std::byte{0xB8}, std::byte{0x07}, std::byte{0x00},
          std::byte{0x00}, std::byte{0x00}, std::byte{0xC3}};
}

auto CallAdd(std::uintptr_t address, int a, int b) -> int
{
  // NOLINTNEXTLINE(performance-no-int-to-ptr)
  auto* fn = reinterpret_cast<int (*)(int, int)>(address);
  return fn(a, b);
}

auto CallInt(std::uintptr_t address, int value) -> int
{
  // NOLINTNEXTLINE(performance-no-int-to-ptr)
  auto* fn = reinterpret_cast<int (*)(int)>(address);
  return fn(value);
}

auto CallVoid(std::uintptr_t address) -> int
{
  // NOLINTNEXTLINE(performance-no-int-to-ptr)
  auto* fn = reinterpret_cast<int (*)()>(address);
  return fn();
}

struct Fixture
{
  Fixture(const Fixture&) = delete;
  auto operator=(const Fixture&) -> Fixture& = delete;
  Fixture(Fixture&&) = delete;
  auto operator=(Fixture&&) -> Fixture& = delete;

  std::unique_ptr<MemoryOperations> memory_owner;
  std::vector<Allocation> pages;

  Fixture()
  {
    memory_owner = CreatePlatformMemoryOperations();
    REQUIRE(memory_owner != nullptr);
  }

  ~Fixture()
  {
    // Release every breakpoint before the executable pages are freed. A test
    // that failed early may have left a site armed; clearing the registry is
    // safe because the page is about to go away and no thread is inside it.
    detail::BreakpointRegistryInstance().ResetForTesting();
  }

  [[nodiscard]] auto AddPage(std::span<const std::byte> image) -> std::uintptr_t
  {
    auto allocated = memory_owner->AllocateExecutable(kPage, kPage);
    REQUIRE(allocated.has_value());
    const auto address = allocated->address();
    REQUIRE(address != 0);
    auto changed = memory_owner->ChangeProtection(
        address, kPage, PageProtection::Read | PageProtection::Write);
    REQUIRE(changed.has_value());
    REQUIRE(memory_owner->Write(address, image).has_value());
    REQUIRE(changed->restore().has_value());
    REQUIRE(
        memory_owner->FlushInstructionCache(address, image.size()).has_value());
    pages.push_back(std::move(*allocated));
    return address;
  }
};

auto RequireSoftwareBreakpointCapability() -> void
{
  if (!HasCapability(Capability::SoftwareBreakpoint))
  {
    SKIP("software breakpoints are not advertised on this configuration");
  }
}

auto WaitFor(std::atomic<bool>& flag) -> bool
{
  for (int attempt = 0; attempt < 5000; ++attempt)
  {
    if (flag.load()) { return true; }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return false;
}

#ifdef _WIN32

// State read by the test exception handlers (they run on arbitrary threads
// inside the exception dispatcher and must not allocate or lock).
std::atomic<std::uintptr_t> g_preceding_site{0};
std::atomic<int> g_preceding_seen{0};
std::atomic<std::uintptr_t> g_foreign_site{0};
std::atomic<int> g_foreign_seen{0};
std::atomic<int> g_custom_seen{0};
constexpr auto kCustomExceptionCode = std::uint32_t{0xE0001234UL};

auto PrecedingVeh(EXCEPTION_POINTERS* info) -> LONG
{
  if (info == nullptr || info->ExceptionRecord == nullptr)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  if (info->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const auto address = reinterpret_cast<std::uintptr_t>(  // NOLINT
      info->ExceptionRecord->ExceptionAddress);
  if (address != g_preceding_site.load()) { return EXCEPTION_CONTINUE_SEARCH; }
  g_preceding_seen.fetch_add(1);
  return EXCEPTION_CONTINUE_SEARCH;
}

auto TrailingVeh(EXCEPTION_POINTERS* info) -> LONG
{
  if (info == nullptr || info->ExceptionRecord == nullptr ||
      info->ContextRecord == nullptr)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const auto code = info->ExceptionRecord->ExceptionCode;
  if (code == EXCEPTION_BREAKPOINT)
  {
    const auto address = reinterpret_cast<std::uintptr_t>(  // NOLINT
        info->ExceptionRecord->ExceptionAddress);
    if (address != g_foreign_site.load()) { return EXCEPTION_CONTINUE_SEARCH; }
    // Resume at the instruction after the foreign int3 regardless of the
    // exact RIP value the kernel leaves in the context.
    info->ContextRecord->Rip = address + 1;
    g_foreign_seen.fetch_add(1);
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  if (code == kCustomExceptionCode)
  {
    g_custom_seen.fetch_add(1);
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

struct VehRegistration
{
  VehRegistration(const VehRegistration&) = delete;
  auto operator=(const VehRegistration&) -> VehRegistration& = delete;
  VehRegistration(VehRegistration&&) = delete;
  auto operator=(VehRegistration&&) -> VehRegistration& = delete;

  void* handle = nullptr;

  explicit VehRegistration(PVECTORED_EXCEPTION_HANDLER handler,
                           ULONG first) noexcept
  { handle = ::AddVectoredExceptionHandler(first, handler); }

  ~VehRegistration()
  {
    if (handle != nullptr) { ::RemoveVectoredExceptionHandler(handle); }
  }
};

#endif  // _WIN32

}  // namespace

//------------------------------------------------------------------------------
// Builder and lifecycle (PRD §6.8; mirrors the HookId verbs)
//------------------------------------------------------------------------------

TEST_CASE("Stage 10: capability and breakpoint lifecycle",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeAdd();
  const auto address = fixture.AddPage(code);

  std::atomic<int> hits{0};
  auto built =
      BreakpointBuilder{}
          .source(address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([&hits](const Reg& /*context*/) -> void
                                     { hits.fetch_add(1); }))
          .build();
  REQUIRE(built.has_value());
  const auto id = *built;
  CHECK(id == address);

  // Build reserves the site but does not modify it.
  CHECK(hits.load() == 0);
  CHECK(CallAdd(address, 2, 3) == 5);
  CHECK(hits.load() == 0);

  REQUIRE(EnableBreakpoint(id).has_value());
  CHECK(CallAdd(address, 2, 3) == 5);
  CHECK(hits.load() == 1);
  CHECK(CallAdd(address, 4, 5) == 9);
  CHECK(hits.load() == 2);

  auto second_enable = EnableBreakpoint(id);
  REQUIRE_FALSE(second_enable.has_value());
  CHECK(second_enable.error().Code() == ErrorCode::BreakpointAlreadyEnabled);

  REQUIRE(DisableBreakpoint(id).has_value());
  CHECK(CallAdd(address, 2, 3) == 5);
  CHECK(hits.load() == 2);
  auto second_disable = DisableBreakpoint(id);
  REQUIRE_FALSE(second_disable.has_value());
  CHECK(second_disable.error().Code() == ErrorCode::BreakpointNotEnabled);

  // Re-enable without rebuilding; the site byte is restored each time.
  REQUIRE(EnableBreakpoint(id).has_value());
  CHECK(CallAdd(address, 1, 2) == 3);
  CHECK(hits.load() == 3);

  REQUIRE(RemoveBreakpoint(id).has_value());
  CHECK(CallAdd(address, 1, 2) == 3);
  CHECK(hits.load() == 3);

  auto enable_removed = EnableBreakpoint(id);
  REQUIRE_FALSE(enable_removed.has_value());
  CHECK(enable_removed.error().Code() == ErrorCode::BreakpointNotFound);
  auto disable_removed = DisableBreakpoint(id);
  REQUIRE_FALSE(disable_removed.has_value());
  CHECK(disable_removed.error().Code() == ErrorCode::BreakpointNotFound);
  auto remove_removed = RemoveBreakpoint(id);
  REQUIRE_FALSE(remove_removed.has_value());
  CHECK(remove_removed.error().Code() == ErrorCode::BreakpointNotFound);
}

TEST_CASE("Stage 10: build rejects unsupported configurations and sites",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeAdd();
  const auto address = fixture.AddPage(code);

  auto hardware_all_threads =
      BreakpointBuilder{}
          .source(address)
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Execute)
          .thread_scope(ThreadScope::AllThreads)
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(hardware_all_threads.has_value());
  CHECK(hardware_all_threads.error().Code() ==
        ErrorCode::BreakpointScopeUnsupported);

  auto unsafe =
      BreakpointBuilder{}
          .source(address)
          .unsafe()
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(unsafe.has_value());
  CHECK(unsafe.error().Code() == ErrorCode::BreakpointScopeUnsupported);

  auto no_address =
      BreakpointBuilder{}
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(no_address.has_value());
  CHECK(no_address.error().Code() == ErrorCode::BreakpointInvalid);

  auto no_target = BreakpointBuilder{}
                       .source(address)
                       .trigger_with_software_breakpoint()
                       .build();
  REQUIRE_FALSE(no_target.has_value());
  CHECK(no_target.error().Code() == ErrorCode::NotConfigured);

  // An existing 0xCC byte is foreign state and must never be clobbered.
  const std::array<std::byte, 2> int3_site{std::byte{0xCC}, std::byte{0xC3}};
  const auto int3_address = fixture.AddPage(int3_site);
  auto on_int3 =
      BreakpointBuilder{}
          .source(int3_address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(on_int3.has_value());
  CHECK(on_int3.error().Code() == ErrorCode::BreakpointInvalid);

  // Control-transfer and unsupported instructions cannot be relocated into a
  // straight-line trampoline.
  const std::array<std::byte, 3> ret_site{std::byte{0xC3}, std::byte{0x90},
                                          std::byte{0x90}};
  const auto ret_address = fixture.AddPage(ret_site);
  auto on_ret =
      BreakpointBuilder{}
          .source(ret_address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(on_ret.has_value());
  CHECK(on_ret.error().Code() == ErrorCode::BreakpointUnsupportedInstruction);

  const std::array<std::byte, 4> jmp_site{std::byte{0xEB}, std::byte{0x00},
                                          std::byte{0x90}, std::byte{0xC3}};
  const auto jmp_address = fixture.AddPage(jmp_site);
  auto on_jmp =
      BreakpointBuilder{}
          .source(jmp_address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(on_jmp.has_value());
  CHECK(on_jmp.error().Code() == ErrorCode::BreakpointUnsupportedInstruction);

  const std::array<std::byte, 3> ud2_site{std::byte{0x0F}, std::byte{0x0B},
                                          std::byte{0xC3}};
  const auto ud2_address = fixture.AddPage(ud2_site);
  auto on_ud2 =
      BreakpointBuilder{}
          .source(ud2_address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(on_ud2.has_value());
  CHECK(on_ud2.error().Code() == ErrorCode::BreakpointUnsupportedInstruction);

  // Duplicate reservation and overlapping displaced ranges are explicit
  // failures while the first breakpoint is only prepared.
  const std::array<std::byte, 6> wide_code{std::byte{0xB8}, std::byte{0x90},
                                           std::byte{0x90}, std::byte{0x90},
                                           std::byte{0x90}, std::byte{0xC3}};
  const auto wide_address = fixture.AddPage(wide_code);
  auto wide =
      BreakpointBuilder{}
          .source(wide_address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE(wide.has_value());
  auto duplicate =
      BreakpointBuilder{}
          .source(wide_address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(duplicate.has_value());
  CHECK(duplicate.error().Code() == ErrorCode::BreakpointAlreadyExists);
  auto overlap =
      BreakpointBuilder{}
          .source(wide_address + 1)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(overlap.has_value());
  CHECK(overlap.error().Code() == ErrorCode::BreakpointAlreadyExists);
  REQUIRE(RemoveBreakpoint(*wide).has_value());
}

//------------------------------------------------------------------------------
// Context delivery and original-instruction execution
//------------------------------------------------------------------------------

TEST_CASE("Stage 10: callback observes entry context and mutates registers",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeAdd();
  const auto address = fixture.AddPage(code);

  struct Observed
  {
    std::uint64_t rcx = 0;
    std::uint64_t rdx = 0;
    std::uint64_t rip = 0;
    std::uint64_t rsp = 0;
  };

  Observed observed{};
  std::atomic<int> hits{0};
  auto observed_bp = BreakpointBuilder{}
                         .source(address)
                         .trigger_with_software_breakpoint()
                         .target(CreateRegisterHook(
                             [&observed, &hits](const Reg& context) -> void
                             {
                               observed.rcx = context.rcx().value();
                               observed.rdx = context.rdx().value();
                               observed.rip = context.rip().value();
                               observed.rsp = context.rsp().value();
                               hits.fetch_add(1);
                             }))
                         .build();
  REQUIRE(observed_bp.has_value());
  REQUIRE(EnableBreakpoint(*observed_bp).has_value());
  CHECK(CallAdd(address, 20, 22) == 42);
  CHECK(hits.load() == 1);
  CHECK(observed.rcx == 20);
  CHECK(observed.rdx == 22);
  CHECK(observed.rip == address);
  CHECK((observed.rsp % 16) == 8);  // Win64 entry stack alignment
  REQUIRE(DisableBreakpoint(*observed_bp).has_value());
  REQUIRE(RemoveBreakpoint(*observed_bp).has_value());

  // Mutating the entry argument changes what the relocated original
  // instruction executes with: mov eax,ecx sees the edited rcx.
  auto entry_bp = BreakpointBuilder{}
                      .source(address)
                      .trigger_with_software_breakpoint()
                      .target(CreateRegisterHook([](RegRcxMutable& rcx) -> void
                                                 { rcx = rcx.value() + 100; }))
                      .build();
  REQUIRE(entry_bp.has_value());
  REQUIRE(EnableBreakpoint(*entry_bp).has_value());
  CHECK(CallAdd(address, 5, 22) == 127);
  REQUIRE(DisableBreakpoint(*entry_bp).has_value());
  REQUIRE(RemoveBreakpoint(*entry_bp).has_value());

  // A breakpoint on the second instruction (a true mid-function site) runs
  // its relocated instruction after the callback restores the mutated rax.
  auto mid_bp = BreakpointBuilder{}
                    .source(address + 2)
                    .trigger_with_software_breakpoint()
                    .target(CreateRegisterHook([](RegRaxMutable& rax) -> void
                                               { rax = 100; }))
                    .build();
  REQUIRE(mid_bp.has_value());
  REQUIRE(EnableBreakpoint(*mid_bp).has_value());
  CHECK(CallAdd(address, 5, 22) == 122);
  REQUIRE(RemoveBreakpoint(*mid_bp).has_value());
}

TEST_CASE("Stage 10: flags are observed and mutable through the proxies",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeFlags();
  const auto address = fixture.AddPage(code);

  std::atomic<bool> zf_seen{false};
  std::atomic<bool> force_zero{true};
  auto flags_bp =
      BreakpointBuilder{}
          .source(address + 4)  // setnz al
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook(
              [&zf_seen, &force_zero](FlagsProxy<true>& flags) -> void
              {
                zf_seen.store(flags.zero());
                if (force_zero.load()) { flags = flags.value() | 0x40ULL; }
                else
                {
                  flags = flags.value() & ~0x40ULL;
                }
              }))
          .build();
  REQUIRE(flags_bp.has_value());
  REQUIRE(EnableBreakpoint(*flags_bp).has_value());

  // test ecx,ecx sets ZF=0 for ecx=5; forcing ZF makes setnz produce 0.
  CHECK(CallInt(address, 5) == 0);
  CHECK_FALSE(zf_seen.load());
  // test ecx,ecx sets ZF=1 for ecx=0; clearing ZF makes setnz produce 1.
  force_zero.store(false);
  CHECK(CallInt(address, 0) == 1);
  CHECK(zf_seen.load());
  REQUIRE(RemoveBreakpoint(*flags_bp).has_value());
}

TEST_CASE("Stage 10: multiple sites coexist and can be disabled individually",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeAdd();
  const auto address = fixture.AddPage(code);

  std::atomic<int> entry_hits{0};
  std::atomic<int> mid_hits{0};
  auto entry_bp = BreakpointBuilder{}
                      .source(address)
                      .trigger_with_software_breakpoint()
                      .target(CreateRegisterHook(
                          [&entry_hits](const Reg& /*context*/) -> void
                          { entry_hits.fetch_add(1); }))
                      .build();
  auto mid_bp = BreakpointBuilder{}
                    .source(address + 2)
                    .trigger_with_software_breakpoint()
                    .target(CreateRegisterHook(
                        [&mid_hits](RegRaxMutable& rax) -> void
                        {
                          mid_hits.fetch_add(1);
                          rax = 200;
                        }))
                    .build();
  REQUIRE(entry_bp.has_value());
  REQUIRE(mid_bp.has_value());
  REQUIRE(EnableBreakpoint(*entry_bp).has_value());
  REQUIRE(EnableBreakpoint(*mid_bp).has_value());

  CHECK(CallAdd(address, 5, 22) == 222);
  CHECK(entry_hits.load() == 1);
  CHECK(mid_hits.load() == 1);

  REQUIRE(DisableBreakpoint(*entry_bp).has_value());
  CHECK(CallAdd(address, 5, 22) == 222);
  CHECK(entry_hits.load() == 1);
  CHECK(mid_hits.load() == 2);

  REQUIRE(RemoveBreakpoint(*entry_bp).has_value());
  REQUIRE(RemoveBreakpoint(*mid_bp).has_value());
}

TEST_CASE("Stage 10: relocated RIP-relative instruction and one-byte site",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;

  const auto rip_code = CodeRipRelative();
  const auto rip_address = fixture.AddPage(rip_code);
  std::atomic<int> hits{0};
  auto rip_bp =
      BreakpointBuilder{}
          .source(rip_address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([&hits](const Reg& /*context*/) -> void
                                     { hits.fetch_add(1); }))
          .build();
  REQUIRE(rip_bp.has_value());
  REQUIRE(EnableBreakpoint(*rip_bp).has_value());
  CHECK(CallVoid(rip_address) == 12345);
  CHECK(hits.load() == 1);
  REQUIRE(RemoveBreakpoint(*rip_bp).has_value());

  const auto one_code = CodeOneByte();
  const auto one_address = fixture.AddPage(one_code);
  std::atomic<std::uint64_t> entry_rsp{0};
  auto one_bp =
      BreakpointBuilder{}
          .source(one_address)  // the one-byte push rbp
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([&entry_rsp](const RegRsp& rsp) -> void
                                     { entry_rsp.store(rsp.value()); }))
          .build();
  REQUIRE(one_bp.has_value());
  REQUIRE(EnableBreakpoint(*one_bp).has_value());
  CHECK(CallInt(one_address, 77) == 77);
  CHECK((entry_rsp.load() % 16) == 8);
  REQUIRE(RemoveBreakpoint(*one_bp).has_value());
}

//------------------------------------------------------------------------------
// Concurrency, nesting and lifetime
//------------------------------------------------------------------------------

TEST_CASE("Stage 10: concurrent threads receive their own context",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeAdd();
  const auto address = fixture.AddPage(code);

  std::atomic<int> hits{0};
  std::atomic<int> mismatches{0};
  auto bp = BreakpointBuilder{}
                .source(address)
                .trigger_with_software_breakpoint()
                .target(CreateRegisterHook(
                    [&hits](RegRcxMutable& rcx) -> void
                    {
                      hits.fetch_add(1);
                      rcx = rcx.value() + 1;
                    }))
                .build();
  REQUIRE(bp.has_value());
  REQUIRE(EnableBreakpoint(*bp).has_value());

  constexpr int kThreads = 4;
  constexpr int kCallsPerThread = 200;
  std::array<std::thread, kThreads> workers{};
  for (int thread_index = 0; thread_index < kThreads; ++thread_index)
  {
    workers[static_cast<std::size_t>(thread_index)] = std::thread(
        [address, thread_index, &mismatches]() -> void
        {
          for (int call = 0; call < kCallsPerThread; ++call)
          {
            const int a = (thread_index * 1000) + call;
            const int b = 3;
            if (CallAdd(address, a, b) != (a + 1) + b)
            {
              mismatches.fetch_add(1);
            }
          }
        });
  }
  for (auto& worker : workers) { worker.join(); }

  CHECK(mismatches.load() == 0);
  CHECK(hits.load() == kThreads * kCallsPerThread);
  REQUIRE(RemoveBreakpoint(*bp).has_value());
}

TEST_CASE("Stage 10: a callback may re-enter its own breakpoint",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeAdd();
  const auto address = fixture.AddPage(code);

  auto depth = std::make_shared<std::atomic<int>>(0);
  auto inner_result = std::make_shared<std::atomic<int>>(-1);
  std::atomic<int> hits{0};
  auto bp = BreakpointBuilder{}
                .source(address)
                .trigger_with_software_breakpoint()
                .target(CreateRegisterHook(
                    [depth, inner_result, &hits,
                     address](const Reg& /*context*/) -> void
                    {
                      hits.fetch_add(1);
                      if (depth->fetch_add(1) == 0)
                      {
                        inner_result->store(CallAdd(address, 3, 4));
                      }
                      depth->fetch_sub(1);
                    }))
                .build();
  REQUIRE(bp.has_value());
  REQUIRE(EnableBreakpoint(*bp).has_value());

  CHECK(CallAdd(address, 20, 22) == 42);
  CHECK(hits.load() == 2);
  CHECK(inner_result->load() == 7);
  REQUIRE(RemoveBreakpoint(*bp).has_value());
}

TEST_CASE("Stage 10: removal is deferred while a hit is in flight",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeAdd();
  const auto address = fixture.AddPage(code);

  struct LifeToken
  {
    LifeToken() = default;
    LifeToken(const LifeToken&) = default;
    auto operator=(const LifeToken&) -> LifeToken& = default;
    LifeToken(LifeToken&&) = default;
    auto operator=(LifeToken&&) -> LifeToken& = default;

    std::atomic<bool>* destroyed = nullptr;
    ~LifeToken() { destroyed->store(true); }
  };

  std::atomic<bool> destroyed{false};
  std::atomic<bool> entered{false};
  std::atomic<bool> release{false};
  std::atomic<int> result{0};

  auto token = std::make_shared<LifeToken>();
  token->destroyed = &destroyed;
  auto bp = BreakpointBuilder{}
                .source(address)
                .trigger_with_software_breakpoint()
                .target(CreateRegisterHook(
                    [token, &entered, &release](const Reg& /*context*/) -> void
                    {
                      entered.store(true);
                      while (!release.load()) { std::this_thread::yield(); }
                    }))
                .build();
  token.reset();
  REQUIRE(bp.has_value());
  REQUIRE(EnableBreakpoint(*bp).has_value());

  std::thread caller([address, &result]() -> void
                     { result.store(CallAdd(address, 20, 22)); });
  REQUIRE(WaitFor(entered));

  // The callback is still running: the site is disarmed but reclamation is
  // deferred, and the bundle must not be destroyed.
  auto deferred = RemoveBreakpoint(*bp);
  REQUIRE_FALSE(deferred.has_value());
  CHECK(deferred.error().Code() == ErrorCode::ReclamationDeferred);
  CHECK_FALSE(destroyed.load());

  release.store(true);
  caller.join();
  CHECK(result.load() == 42);

  REQUIRE(RemoveBreakpoint(*bp).has_value());
  CHECK(destroyed.load());
  CHECK(CallAdd(address, 20, 22) == 42);
}

//------------------------------------------------------------------------------
// Exception integration (PRD §12 Stage 10 acceptance criteria)
//------------------------------------------------------------------------------

#ifdef _WIN32

TEST_CASE("Stage 10: unrelated exceptions and foreign int3 pass through",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeAdd();
  const auto address = fixture.AddPage(code);
  const auto foreign_code = CodeForeignInt3();
  const auto foreign_address = fixture.AddPage(foreign_code);

  std::atomic<int> hits{0};
  auto bp =
      BreakpointBuilder{}
          .source(address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([&hits](const Reg& /*context*/) -> void
                                     { hits.fetch_add(1); }))
          .build();
  REQUIRE(bp.has_value());
  REQUIRE(EnableBreakpoint(*bp).has_value());

  // Appended after the breakpoint handler, so the breakpoint handler sees
  // every exception first and must forward what it does not own.
  const VehRegistration trailing(&TrailingVeh, 0);
  REQUIRE(trailing.handle != nullptr);

  g_foreign_site.store(foreign_address);
  g_foreign_seen.store(0);
  CHECK(CallVoid(foreign_address) == 7);
  CHECK(g_foreign_seen.load() == 1);

  g_custom_seen.store(0);
  const auto argument = std::uintptr_t{1234};
  ::RaiseException(kCustomExceptionCode, 0, 1,
                   reinterpret_cast<const ULONG_PTR*>(&argument));  // NOLINT
  CHECK(g_custom_seen.load() == 1);

  // The real breakpoint still dispatches after the unrelated traffic.
  CHECK(CallAdd(address, 20, 22) == 42);
  CHECK(hits.load() == 1);
  REQUIRE(RemoveBreakpoint(*bp).has_value());
}

TEST_CASE("Stage 10: an earlier handler observes and the breakpoint still runs",
          "[breakpoint][stage10]")  // NOLINT
{
  RequireSoftwareBreakpointCapability();
  Fixture fixture;
  const auto code = CodeAdd();
  const auto address = fixture.AddPage(code);

  std::atomic<int> hits{0};
  auto bp =
      BreakpointBuilder{}
          .source(address)
          .trigger_with_software_breakpoint()
          .target(CreateRegisterHook([&hits](const Reg& /*context*/) -> void
                                     { hits.fetch_add(1); }))
          .build();
  REQUIRE(bp.has_value());
  REQUIRE(EnableBreakpoint(*bp).has_value());

  g_preceding_site.store(address);
  g_preceding_seen.store(0);
  // First-in-chain: runs before the breakpoint handler. Forwarding the
  // exception must not stop the later handler from dispatching.
  const VehRegistration preceding(&PrecedingVeh, 1);
  REQUIRE(preceding.handle != nullptr);

  CHECK(CallAdd(address, 20, 22) == 42);
  CHECK(g_preceding_seen.load() == 1);
  CHECK(hits.load() == 1);
  REQUIRE(RemoveBreakpoint(*bp).has_value());
}

#else

TEST_CASE("Stage 10: exception integration requires the Windows backend",
          "[breakpoint][stage10]")  // NOLINT
{ SKIP("Windows exception integration is not available"); }

#endif  // _WIN32