//==============================================================================
// Stage 11 tests: Windows x64 hardware breakpoints (PRD §6.8, §12 Stage 11;
// ADR-0010).
//
// Real-backend tests against per-thread debug registers (DR0-DR3/DR7). No
// bytes are patched and no trampoline is created: Execute triggers before the
// instruction executes (Rip = site, RF applied on resume), Write/ReadWrite
// trigger after the access (Rip = next instruction). Scope is explicit
// CurrentThread only; new threads do not inherit breakpoints, and lifecycle
// calls may come from any thread or handle an exited owner gracefully.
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

auto CallAdd(std::uintptr_t address, int a, int b) -> int
{
  // NOLINTNEXTLINE(performance-no-int-to-ptr)
  auto* fn = reinterpret_cast<int (*)(int, int)>(address);
  return fn(a, b);
}

template <typename T>
auto AddressOf(volatile T& value) -> std::uintptr_t
{
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
  return reinterpret_cast<std::uintptr_t>(const_cast<T*>(&value));
}

alignas(8) volatile std::uint8_t g_data_byte = 0;
alignas(8) volatile std::uint16_t g_data_word = 0;
alignas(8) volatile std::uint32_t g_data_dword = 0;
alignas(8) volatile std::uint64_t g_data_qword = 0;
alignas(8) volatile std::uint64_t g_data_rw = 0;
alignas(8) std::array<volatile std::uint8_t, 5> g_slots{};
alignas(8) volatile std::uint64_t g_thread_data = 0;
alignas(8) volatile std::uint64_t g_cross_data = 0;
alignas(8) volatile std::uint64_t g_inflight_data = 0;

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
    detail::BreakpointRegistryInstance().ResetForTesting();
#ifdef _WIN32
    // Test-only safety net: if an assertion aborted a test before removal,
    // clear this thread's debug registers so a later case cannot inherit
    // stale state inside the same test process.
    HANDLE thread = ::OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE,
                                 ::GetCurrentThreadId());
    if (thread != nullptr)
    {
      CONTEXT context{};
      context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
      if (::GetThreadContext(thread, &context) != 0)
      {
        context.Dr0 = 0;
        context.Dr1 = 0;
        context.Dr2 = 0;
        context.Dr3 = 0;
        context.Dr6 = 0;
        context.Dr7 = 0;
        (void)::SetThreadContext(thread, &context);
      }
      (void)::CloseHandle(thread);
    }
#endif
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

auto RequireHardwareBreakpointCapability() -> void
{
  if (!HasCapability(Capability::HardwareBreakpoint))
  {
    SKIP("hardware breakpoints are not advertised on this configuration");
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

std::atomic<int> g_fake_single_step_seen{0};

auto TrailingSingleStepVeh(EXCEPTION_POINTERS* info) -> LONG
{
  if (info == nullptr || info->ExceptionRecord == nullptr)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  if (info->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  g_fake_single_step_seen.fetch_add(1);
  return EXCEPTION_CONTINUE_EXECUTION;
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

TEST_CASE("Stage 11: capability and hardware breakpoint lifecycle",
          "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  const Fixture fixture;

  std::atomic<int> hits{0};
  auto built =
      BreakpointBuilder{}
          .source(AddressOf(g_data_qword))
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(8)
          .target(CreateRegisterHook([&hits](const Reg& /*context*/) -> void
                                     { hits.fetch_add(1); }))
          .build();
  REQUIRE(built.has_value());
  const auto id = *built;
  CHECK(id == AddressOf(g_data_qword));

  // Build reserves the id without touching debug registers.
  g_data_qword = 1;
  CHECK(hits.load() == 0);

  REQUIRE(EnableBreakpoint(id).has_value());
  g_data_qword = 2;
  CHECK(hits.load() == 1);

  auto again = EnableBreakpoint(id);
  REQUIRE_FALSE(again.has_value());
  CHECK(again.error().Code() == ErrorCode::BreakpointAlreadyEnabled);

  REQUIRE(DisableBreakpoint(id).has_value());
  g_data_qword = 3;
  CHECK(hits.load() == 1);
  auto disable_again = DisableBreakpoint(id);
  REQUIRE_FALSE(disable_again.has_value());
  CHECK(disable_again.error().Code() == ErrorCode::BreakpointNotEnabled);

  REQUIRE(EnableBreakpoint(id).has_value());
  g_data_qword = 4;
  CHECK(hits.load() == 2);

  REQUIRE(RemoveBreakpoint(id).has_value());
  g_data_qword = 5;
  CHECK(hits.load() == 2);

  auto enable_removed = EnableBreakpoint(id);
  REQUIRE_FALSE(enable_removed.has_value());
  CHECK(enable_removed.error().Code() == ErrorCode::BreakpointNotFound);
  auto remove_removed = RemoveBreakpoint(id);
  REQUIRE_FALSE(remove_removed.has_value());
  CHECK(remove_removed.error().Code() == ErrorCode::BreakpointNotFound);
}

TEST_CASE("Stage 11: build validates hardware mode, scope, size and alignment",
          "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  const Fixture fixture;

  const auto data = AddressOf(g_data_qword);

  auto all_threads =
      BreakpointBuilder{}
          .source(data)
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::AllThreads)
          .breakpoint_size(8)
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(all_threads.has_value());
  CHECK(all_threads.error().Code() == ErrorCode::BreakpointScopeUnsupported);

  // Thread scope must be explicit: the unset default is AllThreads.
  auto unset_scope =
      BreakpointBuilder{}
          .source(data)
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .breakpoint_size(8)
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(unset_scope.has_value());
  CHECK(unset_scope.error().Code() == ErrorCode::BreakpointScopeUnsupported);

  auto unsafe =
      BreakpointBuilder{}
          .source(data)
          .trigger_with_hardware_breakpoint()
          .thread_scope(ThreadScope::CurrentThread)
          .unsafe()
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(unsafe.has_value());
  CHECK(unsafe.error().Code() == ErrorCode::BreakpointScopeUnsupported);

  auto no_address =
      BreakpointBuilder{}
          .trigger_with_hardware_breakpoint()
          .thread_scope(ThreadScope::CurrentThread)
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(no_address.has_value());
  CHECK(no_address.error().Code() == ErrorCode::BreakpointInvalid);

  auto no_target = BreakpointBuilder{}
                       .source(data)
                       .trigger_with_hardware_breakpoint()
                       .thread_scope(ThreadScope::CurrentThread)
                       .build();
  REQUIRE_FALSE(no_target.has_value());
  CHECK(no_target.error().Code() == ErrorCode::NotConfigured);

  auto bad_execute_size =
      BreakpointBuilder{}
          .source(data)
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Execute)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(2)
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(bad_execute_size.has_value());
  CHECK(bad_execute_size.error().Code() == ErrorCode::BreakpointInvalid);

  auto bad_data_size =
      BreakpointBuilder{}
          .source(data)
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(3)
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(bad_data_size.has_value());
  CHECK(bad_data_size.error().Code() == ErrorCode::BreakpointInvalid);

  auto unaligned =
      BreakpointBuilder{}
          .source(data + 1)
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(8)
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(unaligned.has_value());
  CHECK(unaligned.error().Code() == ErrorCode::BreakpointInvalid);

  // Duplicate site reservation across trigger kinds.
  auto first =
      BreakpointBuilder{}
          .source(data)
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(8)
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE(first.has_value());
  auto duplicate =
      BreakpointBuilder{}
          .source(data)
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(8)
          .target(CreateRegisterHook([](const Reg& /*context*/) -> void {}))
          .build();
  REQUIRE_FALSE(duplicate.has_value());
  CHECK(duplicate.error().Code() == ErrorCode::BreakpointAlreadyExists);
  REQUIRE(RemoveBreakpoint(*first).has_value());
}

TEST_CASE(
    "Stage 11: execute breakpoint fires before the instruction and "
    "applies register edits",
    "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  Fixture fixture;
  const auto address = fixture.AddPage(CodeAdd());

  std::atomic<int> hits{0};
  std::atomic<std::uint64_t> seen_rip{0};
  auto built = BreakpointBuilder{}
                   .source(address)
                   .trigger_with_hardware_breakpoint()
                   .breakpoint_type(BreakpointType::Execute)
                   .thread_scope(ThreadScope::CurrentThread)
                   .breakpoint_size(1)
                   .target(CreateRegisterHook(
                       [&hits, &seen_rip](RegMutable& reg) -> void
                       {
                         hits.fetch_add(1);
                         seen_rip.store(reg.rip().value());
                         reg.rcx() = reg.rcx().value() + 10;
                       }))
                   .build();
  REQUIRE(built.has_value());
  const auto id = *built;

  CHECK(CallAdd(address, 2, 3) == 5);
  CHECK(hits.load() == 0);

  REQUIRE(EnableBreakpoint(id).has_value());
  CHECK(CallAdd(address, 2, 3) == 15);
  CHECK(hits.load() == 1);
  CHECK(seen_rip.load() == address);
  CHECK(CallAdd(address, 1, 1) == 12);
  CHECK(hits.load() == 2);
  CHECK(seen_rip.load() == address);

  REQUIRE(RemoveBreakpoint(id).has_value());
  CHECK(CallAdd(address, 2, 3) == 5);
  CHECK(hits.load() == 2);
}

TEST_CASE("Stage 11: write breakpoints support 1, 2, 4 and 8 byte widths",
          "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  const Fixture fixture;

  std::array<std::atomic<int>, 4> hits{};
  for (auto& value : hits) { value.store(0); }

  const std::array<std::uintptr_t, 4> addresses{
      AddressOf(g_data_byte), AddressOf(g_data_word), AddressOf(g_data_dword),
      AddressOf(g_data_qword)};
  const std::array<std::size_t, 4> sizes{1, 2, 4, 8};
  std::array<BreakpointId, 4> ids{};

  for (std::size_t index = 0; index < ids.size(); ++index)
  {
    auto built = BreakpointBuilder{}
                     .source(addresses[index])
                     .trigger_with_hardware_breakpoint()
                     .breakpoint_type(BreakpointType::Write)
                     .thread_scope(ThreadScope::CurrentThread)
                     .breakpoint_size(sizes[index])
                     .target(CreateRegisterHook(
                         [&hits, index](const Reg& /*context*/) -> void
                         { hits[index].fetch_add(1); }))
                     .build();
    REQUIRE(built.has_value());
    ids[index] = *built;
    REQUIRE(EnableBreakpoint(ids[index]).has_value());
  }

  // All four slots are active on this thread; each write hits only its own
  // breakpoint.
  g_data_byte = 1;
  CHECK(hits[0].load() == 1);
  CHECK(hits[1].load() == 0);
  g_data_word = 2;
  CHECK(hits[1].load() == 1);
  CHECK(hits[2].load() == 0);
  g_data_dword = 3;
  CHECK(hits[2].load() == 1);
  CHECK(hits[3].load() == 0);
  g_data_qword = 4;
  CHECK(hits[3].load() == 1);
  CHECK(g_data_qword == 4);

  for (const auto id : ids) { REQUIRE(RemoveBreakpoint(id).has_value()); }
}

TEST_CASE("Stage 11: read/write breakpoint fires on reads and writes",
          "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  const Fixture fixture;

  std::atomic<int> hits{0};
  auto built =
      BreakpointBuilder{}
          .source(AddressOf(g_data_rw))
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::ReadWrite)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(8)
          .target(CreateRegisterHook([&hits](const Reg& /*context*/) -> void
                                     { hits.fetch_add(1); }))
          .build();
  REQUIRE(built.has_value());
  REQUIRE(EnableBreakpoint(*built).has_value());

  g_data_rw = 10;  // write
  CHECK(hits.load() == 1);
  const volatile auto observed = g_data_rw;  // read
  CHECK(observed == 10);
  CHECK(hits.load() == 2);

  REQUIRE(RemoveBreakpoint(*built).has_value());
  g_data_rw = 20;
  (void)g_data_rw;
  CHECK(hits.load() == 2);
}

TEST_CASE("Stage 11: slot exhaustion and slot reuse on one thread",
          "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  const Fixture fixture;

  std::array<std::atomic<int>, 5> hits{};
  for (auto& value : hits) { value.store(0); }
  std::array<BreakpointId, 5> ids{};

  for (std::size_t index = 0; index < ids.size(); ++index)
  {
    auto built = BreakpointBuilder{}
                     .source(AddressOf(g_slots[index]))
                     .trigger_with_hardware_breakpoint()
                     .breakpoint_type(BreakpointType::Write)
                     .thread_scope(ThreadScope::CurrentThread)
                     .breakpoint_size(1)
                     .target(CreateRegisterHook(
                         [&hits, index](const Reg& /*context*/) -> void
                         { hits[index].fetch_add(1); }))
                     .build();
    REQUIRE(built.has_value());
    ids[index] = *built;
  }

  for (std::size_t index = 0; index < 4; ++index)
  {
    REQUIRE(EnableBreakpoint(ids[index]).has_value());
    g_slots[index] = static_cast<std::uint8_t>(index + 1);
    CHECK(hits[index].load() == 1);
  }

  auto exhausted = EnableBreakpoint(ids[4]);
  REQUIRE_FALSE(exhausted.has_value());
  CHECK(exhausted.error().Code() == ErrorCode::BreakpointSlotExhausted);

  REQUIRE(DisableBreakpoint(ids[0]).has_value());
  g_slots[0] = 99;
  CHECK(hits[0].load() == 1);

  REQUIRE(EnableBreakpoint(ids[4]).has_value());
  g_slots[4] = 44;
  CHECK(hits[4].load() == 1);

  for (const auto id : ids) { REQUIRE(RemoveBreakpoint(id).has_value()); }
}

TEST_CASE(
    "Stage 11: per-thread scope, no inheritance, and exited owner "
    "cleanup",
    "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  Fixture fixture;
  const auto address = fixture.AddPage(CodeAdd());

  // Main thread arms Execute; a newly created thread does not inherit it.
  std::atomic<int> execute_hits{0};
  auto execute_bp = BreakpointBuilder{}
                        .source(address)
                        .trigger_with_hardware_breakpoint()
                        .breakpoint_type(BreakpointType::Execute)
                        .thread_scope(ThreadScope::CurrentThread)
                        .breakpoint_size(1)
                        .target(CreateRegisterHook(
                            [&execute_hits](const Reg& /*context*/) -> void
                            { execute_hits.fetch_add(1); }))
                        .build();
  REQUIRE(execute_bp.has_value());
  REQUIRE(EnableBreakpoint(*execute_bp).has_value());

  std::atomic<int> child_result{0};
  std::thread child([address, &child_result]() -> void
                    { child_result.store(CallAdd(address, 2, 3)); });
  child.join();
  CHECK(child_result.load() == 5);
  CHECK(execute_hits.load() == 0);
  CHECK(CallAdd(address, 4, 5) == 9);
  CHECK(execute_hits.load() == 1);
  REQUIRE(RemoveBreakpoint(*execute_bp).has_value());

  // Enabling on a worker thread arms that worker only; the main thread writes
  // the same data site without hitting. The worker then exits while the
  // breakpoint is still enabled; RemoveBreakpoint handles the exited owner.
  std::atomic<int> data_hits{0};
  auto data_bp = BreakpointBuilder{}
                     .source(AddressOf(g_thread_data))
                     .trigger_with_hardware_breakpoint()
                     .breakpoint_type(BreakpointType::Write)
                     .thread_scope(ThreadScope::CurrentThread)
                     .breakpoint_size(8)
                     .target(CreateRegisterHook(
                         [&data_hits](const Reg& /*context*/) -> void
                         { data_hits.fetch_add(1); }))
                     .build();
  REQUIRE(data_bp.has_value());
  const auto data_id = *data_bp;

  std::atomic<bool> ready{false};
  std::atomic<bool> go{false};
  std::atomic<bool> enabled{false};
  std::thread worker(
      [data_id, &ready, &go, &enabled]() -> void
      {
        enabled.store(EnableBreakpoint(data_id).has_value());
        ready.store(true);
        while (!go.load()) { std::this_thread::yield(); }
        g_thread_data = 11;
      });
  REQUIRE(WaitFor(ready));
  CHECK(enabled.load());

  g_thread_data = 22;  // main thread is not armed
  CHECK(data_hits.load() == 0);
  go.store(true);
  worker.join();
  CHECK(data_hits.load() == 1);
  CHECK(g_thread_data == 11);

  // Enabling another hardware breakpoint after the worker exited reaps the
  // exited owner's stale slot wiring; the exited entry is still removable.
  std::atomic<int> main_hits{0};
  auto main_bp = BreakpointBuilder{}
                     .source(AddressOf(g_cross_data))
                     .trigger_with_hardware_breakpoint()
                     .breakpoint_type(BreakpointType::Write)
                     .thread_scope(ThreadScope::CurrentThread)
                     .breakpoint_size(8)
                     .target(CreateRegisterHook(
                         [&main_hits](const Reg& /*context*/) -> void
                         { main_hits.fetch_add(1); }))
                     .build();
  REQUIRE(main_bp.has_value());
  REQUIRE(EnableBreakpoint(*main_bp).has_value());
  g_cross_data = 33;
  CHECK(main_hits.load() == 1);
  REQUIRE(RemoveBreakpoint(*main_bp).has_value());

  REQUIRE(RemoveBreakpoint(data_id).has_value());
}

TEST_CASE("Stage 11: a callback can disable its own breakpoint",
          "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  const Fixture fixture;

  std::atomic<int> hits{0};
  std::atomic<int> disable_code{-1};
  BreakpointId target_id = kInvalidBreakpointId;
  auto built =
      BreakpointBuilder{}
          .source(AddressOf(g_data_dword))
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(4)
          .target(CreateRegisterHook(
              [&hits, &disable_code, &target_id](const Reg& /*context*/) -> void
              {
                hits.fetch_add(1);
                auto disabled = DisableBreakpoint(target_id);
                disable_code.store(
                    disabled.has_value()
                        ? 0
                        : static_cast<int>(disabled.error().Code()));
              }))
          .build();
  REQUIRE(built.has_value());
  target_id = *built;
  REQUIRE(EnableBreakpoint(target_id).has_value());

  g_data_dword = 1;
  CHECK(hits.load() == 1);
  CHECK(disable_code.load() == 0);

  // The handler's debug-register reconciliation makes the disarm stick.
  g_data_dword = 2;
  CHECK(hits.load() == 1);

  // Re-enabling after the self-disable arms the slot again.
  REQUIRE(EnableBreakpoint(target_id).has_value());
  g_data_dword = 3;
  CHECK(hits.load() == 2);
  REQUIRE(RemoveBreakpoint(target_id).has_value());
}

TEST_CASE("Stage 11: disable from another thread disarms the owner",
          "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  const Fixture fixture;

  std::atomic<int> hits{0};
  auto built =
      BreakpointBuilder{}
          .source(AddressOf(g_cross_data))
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(8)
          .target(CreateRegisterHook([&hits](const Reg& /*context*/) -> void
                                     { hits.fetch_add(1); }))
          .build();
  REQUIRE(built.has_value());
  const auto id = *built;
  REQUIRE(EnableBreakpoint(id).has_value());

  std::atomic<bool> disabled{false};
  std::thread remover([id, &disabled]() -> void
                      { disabled.store(DisableBreakpoint(id).has_value()); });
  remover.join();
  CHECK(disabled.load());

  g_cross_data = 1;
  CHECK(hits.load() == 0);

  // Re-enable on the main thread after the cross-thread disarm.
  REQUIRE(EnableBreakpoint(id).has_value());
  g_cross_data = 2;
  CHECK(hits.load() == 1);
  REQUIRE(RemoveBreakpoint(id).has_value());
}

TEST_CASE("Stage 11: removal while a hardware hit is in flight is deferred",
          "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  const Fixture fixture;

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
  std::atomic<int> deferred_code{0};
  std::atomic<bool> deferred_set{false};

  auto token = std::make_shared<LifeToken>();
  token->destroyed = &destroyed;
  auto built =
      BreakpointBuilder{}
          .source(AddressOf(g_inflight_data))
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(8)
          .target(CreateRegisterHook(
              [token, &entered, &release](const Reg& /*context*/) -> void
              {
                entered.store(true);
                while (!release.load()) { std::this_thread::yield(); }
              }))
          .build();
  token.reset();
  REQUIRE(built.has_value());
  const auto id = *built;
  REQUIRE(EnableBreakpoint(id).has_value());

  std::thread remover(
      [id, &entered, &release, &deferred_code, &deferred_set]() -> void
      {
        if (!WaitFor(entered)) { return; }
        auto removed = RemoveBreakpoint(id);
        if (removed.has_value()) { deferred_code.store(0); }
        else
        {
          deferred_code.store(static_cast<int>(removed.error().Code()));
        }
        deferred_set.store(true);
        release.store(true);
      });

  g_inflight_data = 123;  // triggers the callback on this thread
  remover.join();
  CHECK(deferred_set.load());
  CHECK(deferred_code.load() ==
        static_cast<int>(ErrorCode::ReclamationDeferred));
  CHECK_FALSE(destroyed.load());

  REQUIRE(RemoveBreakpoint(id).has_value());
  CHECK(destroyed.load());
  g_inflight_data = 456;
  CHECK(g_inflight_data == 456);
}

#ifdef _WIN32

TEST_CASE("Stage 11: unrelated single-step exceptions pass through",
          "[breakpoint][stage11][hardware]")  // NOLINT
{
  RequireHardwareBreakpointCapability();
  const Fixture fixture;

  std::atomic<int> hits{0};
  auto built =
      BreakpointBuilder{}
          .source(AddressOf(g_data_dword))
          .trigger_with_hardware_breakpoint()
          .breakpoint_type(BreakpointType::Write)
          .thread_scope(ThreadScope::CurrentThread)
          .breakpoint_size(4)
          .target(CreateRegisterHook([&hits](const Reg& /*context*/) -> void
                                     { hits.fetch_add(1); }))
          .build();
  REQUIRE(built.has_value());
  REQUIRE(EnableBreakpoint(*built).has_value());

  const VehRegistration trailing(&TrailingSingleStepVeh, 0);
  REQUIRE(trailing.handle != nullptr);

  // Raise a single-step on a fresh thread: it inherits no debug registers,
  // so DR6 reports no owned breakpoint bit and the exception must pass
  // through our handler to the trailing handler.
  g_fake_single_step_seen.store(0);
  std::thread raiser(
      []() -> void { ::RaiseException(EXCEPTION_SINGLE_STEP, 0, 0, nullptr); });
  raiser.join();
  CHECK(g_fake_single_step_seen.load() == 1);
  CHECK(hits.load() == 0);

  // The owned hardware breakpoint still dispatches after the foreign step,
  // and the claimed hit does not reach the trailing handler.
  g_data_dword = 77;
  CHECK(hits.load() == 1);
  CHECK(g_fake_single_step_seen.load() == 1);
  REQUIRE(RemoveBreakpoint(*built).has_value());
}

#else

TEST_CASE("Stage 11: exception integration requires the Windows backend",
          "[breakpoint][stage11][hardware]")  // NOLINT
{ SKIP("Windows exception integration is not available"); }

#endif  // _WIN32
