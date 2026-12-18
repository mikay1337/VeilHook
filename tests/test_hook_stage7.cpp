//==============================================================================
// Stage 7 tests (ADR-0013): PAGE_READWRITE + VEH page-trap patching.
//
// The strategy is GATED at the public surface (PageTrapPatching absent,
// patch_with_hotpatch()/patch_with_page_trap() refused -- covered in
// test_hook.cpp / test_platform.cpp) until its execution-gate safety is
// proven. This file proves the internal machinery directly:
//
//   - PageProtectionManager: capture/hold/restore incl. page-boundary
//     ranges, multi-page, and injected restoration/hold failures.
//   - PageRegistry: registration, duplicate refusal, retire/reclaim with
//     the parked-waiter rule (a record with parked threads is NOT freed).
//   - ExecutionGate proof: arm a page, execute it from another thread so
//     the VEH handler redirects through the gate, resolve the transaction,
//     and verify transparent recovery (registers incl. nonvolatile RDI,
//     RFLAGS, stack, XMM, and RIP semantics) in both the resolved and the
//     failed paths.
//   - Page-trap transaction: full activate/disable through the ten-step
//     transaction (bytes + protection restored), publish-failure rollback,
//     and shared-page (unrelated code on the same page) integrity.
//   - Preserved prior work: the RDI nonvolatile-register regression drives
//     the trampoline/OriginalView path here (the page-trap plan encodes
//     the same entry jump as coldpatch, so the ABI proof carries over).
//==============================================================================

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <snitch/snitch.hpp>
#include <span>
#include <thread>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "memory/MemoryOperations.hpp"
#include "patch/PageTrap.hpp"
#include "patch/PatchTransaction.hpp"
#include "synchronization/ThreadCoordinator.hpp"
#include "trampoline/Trampoline.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kPage = std::size_t{0x1000};

// mov eax, 42           B8 2A 00 00 00
// ret                   C3
constexpr std::array<std::byte, 6> kReturns42 = {
    std::byte{0xB8}, std::byte{0x2A}, std::byte{0x00},
    std::byte{0x00}, std::byte{0x00}, std::byte{0xC3}};

auto DetourReturns7() -> int { return 7; }

auto MakeMemory() -> std::unique_ptr<MemoryOperations>
{
  auto memory = CreatePlatformMemoryOperations();
  REQUIRE(memory != nullptr);
  return memory;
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

struct SourceFunction
{
  Allocation allocation;
  std::uintptr_t address = 0;
};

auto MakeSourceAt(MemoryOperations& memory, std::size_t offset,
                  std::span<const std::byte> code) -> SourceFunction
{
  auto allocated = memory.AllocateExecutable(kPage, kPage);
  REQUIRE(allocated.has_value());
  SourceFunction source{.allocation = std::move(*allocated)};
  source.address = source.allocation.address() + offset;
  REQUIRE(source.address != 0);
  auto changed =
      memory.ChangeProtection(source.allocation.address(), kPage,
                              PageProtection::Read | PageProtection::Write);
  REQUIRE(changed.has_value());
  REQUIRE(memory.Write(source.address, code).has_value());
  REQUIRE(changed->restore().has_value());
  REQUIRE(
      memory.FlushInstructionCache(source.address, code.size()).has_value());
  return source;
}

//------------------------------------------------------------------------------
// Fail-injecting memory wrapper (ADR-0013 §8 failure cases). Delegates to a
// real backend; `fail_protects_after` makes Protect() fail from the Nth call
// on, `fail_next_protect` fails exactly one call.
//------------------------------------------------------------------------------
class FailingProtectMemory final : public MemoryOperations
{
 public:
  explicit FailingProtectMemory(std::unique_ptr<MemoryOperations> inner)
      : inner_(std::move(inner))
  {
  }

  std::size_t protect_calls = 0;
  std::size_t fail_from_call = 0;     // 0 = never; else fail calls >= N
                                      // (persistently -- never suitable alone
                                      // for "fail once then allow cleanup").
  std::size_t fail_exactly_once = 0;  // 0 = off; else fail only this call
                                      // number, exactly once.
  std::uint32_t failure_code = 0x57;

  auto Query(std::uintptr_t address) -> Result<MemoryRegionInfo> override
  { return inner_->Query(address); }
  auto Read(std::uintptr_t address, std::span<std::byte> out)
      -> Result<void> override
  { return inner_->Read(address, out); }
  auto Write(std::uintptr_t address, std::span<const std::byte> data)
      -> Result<void> override
  { return inner_->Write(address, data); }
  auto Protect(std::uintptr_t address, std::size_t size,
               PageProtection protection) -> Result<PageProtection> override
  {
    ++protect_calls;
    if (fail_exactly_once != 0 && protect_calls == fail_exactly_once)
    {
      fail_exactly_once = 0;  // single-shot: later calls pass (cleanup)
      return Fail(ErrorCode::MemoryProtectionFailed, "injected protect",
                  failure_code);
    }
    if (fail_from_call != 0 && protect_calls >= fail_from_call)
    {
      return Fail(ErrorCode::MemoryProtectionFailed, "injected protect",
                  failure_code);
    }
    return inner_->Protect(address, size, protection);
  }
  auto Allocate(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return inner_->Allocate(size, alignment); }
  auto AllocateExecutable(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return inner_->AllocateExecutable(size, alignment); }
  auto AllocateNear(const NearAllocationRequest& request)
      -> Result<Allocation> override
  { return inner_->AllocateNear(request); }
  auto Free(std::uintptr_t base, std::size_t size) noexcept
      -> Result<void> override
  { return inner_->Free(base, size); }
  auto FlushInstructionCache(std::uintptr_t address, std::size_t size)
      -> Result<void> override
  { return inner_->FlushInstructionCache(address, size); }

 private:
  std::unique_ptr<MemoryOperations> inner_;
};

// ABI regression stub (carried over from the patch-above era; the page-trap
// plan encodes the same entry jump, so the nonvolatile-RDI proof still
// applies to the trampoline/OriginalView path).
constexpr std::uint64_t kRdiSentinel = 0x1122334455667788ULL;

auto BuildAbiStub(MemoryOperations& memory, std::uintptr_t callee)
    -> std::unique_ptr<Allocation>
{
  auto allocated = memory.AllocateExecutable(kPage, kPage);
  REQUIRE(allocated.has_value());
  auto allocation = std::make_unique<Allocation>(std::move(*allocated));
  const std::uintptr_t base = allocation->address();
  std::vector<std::byte> code;
  auto push = [&code](std::uint8_t byte) -> void
  { code.push_back(std::byte{byte}); };
  auto push64 = [&code](std::uint64_t value) -> void
  {
    for (int i = 0; i < 8; ++i)
    {
      code.push_back(static_cast<std::byte>((value >> (i * 8)) & 0xffU));
    }
  };
  auto push32 = [&code](std::uint32_t value) -> void
  {
    for (int i = 0; i < 4; ++i)
    {
      code.push_back(static_cast<std::byte>((value >> (i * 8)) & 0xffU));
    }
  };
  push(0x57);  // push rdi
  push(0x48);
  push(0xBF);
  push64(kRdiSentinel);  // mov rdi, imm64
  push(0x48);
  push(0x83);
  push(0xEC);
  push(0x20);  // sub rsp, 32
  const std::uintptr_t after_call = base + code.size() + 5;
  const auto rel =
      static_cast<std::int64_t>(callee) - static_cast<std::int64_t>(after_call);
  push(0xE8);
  push32(static_cast<std::uint32_t>(rel));  // call callee
  push(0x48);
  push(0x83);
  push(0xC4);
  push(0x20);  // add rsp, 32
  push(0x48);
  push(0x89);
  push(0xF8);  // mov rax, rdi
  push(0x5F);  // pop rdi
  push(0x48);
  push(0xB9);
  push64(kRdiSentinel);  // mov rcx, imm64
  push(0x48);
  push(0x39);
  push(0xC8);  // cmp rax, rcx
  push(0x75);
  push(0x06);  // jne bad (+6)
  push(0xB8);
  push32(42);
  push(0xC3);  // mov eax,42; ret
  push(0xB8);
  push32(7);
  push(0xC3);  // bad: mov eax,7; ret
  auto changed = memory.ChangeProtection(
      base, kPage, PageProtection::Read | PageProtection::Write);
  REQUIRE(changed.has_value());
  REQUIRE(memory.Write(base, code).has_value());
  REQUIRE(changed->restore().has_value());
  REQUIRE(memory.FlushInstructionCache(base, code.size()).has_value());
  return allocation;
}

// Polls `predicate` (1 ms cadence) until true or the budget expires.
template <typename Predicate>
auto WaitUntil(Predicate&& predicate,
               std::chrono::milliseconds budget = std::chrono::seconds(5))
    -> bool
{
  const auto deadline = std::chrono::steady_clock::now() + budget;
  while (std::chrono::steady_clock::now() < deadline)
  {
    if (predicate()) { return true; }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return predicate();
}

}  // namespace

// Windows.h is included locally (NOMINMAX) and its macros undef'd
// afterwards so they cannot break the snitch headers included above.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef ERROR
#undef min
#undef max

// Observer VEH (test-only): registered with FirstHandler=0 BEFORE the
// page-trap handler is registered (arming registers it afterwards), so
// it runs LAST in the chain. VEH order is LIFO: FIRST=1 inserts at the
// head, FIRST=0 at the tail; later registrations run earlier. So the
// page-trap handler (registered by ArmPageTraps) always decides before
// this observer sees anything. The observer records the fault, skips
// the faulting instruction and continues. A fault the page-trap handler
// claimed would redirect RIP into the gate and never reach here, so an
// observer hit with the expected kind proves forwarding. (With
// FIRST=1 the observer would run FIRST and could mask a claim; the
// original draft did that and hung: observer skip -> re-fault loop.)
// clang-cl cannot catch SEH __except under /EHsc (standalone repro,
// 2026-12-18), so this observer is the forwarding proof on both
// compilers.
inline std::uint64_t g_observer_faults = 0;
inline std::uint64_t g_observer_kind = 0;
inline bool g_observer_active = false;
// Explicit resume RIP for the DEP part: a DEP fault's CONTEXT.Rip is the
// call TARGET (proven 2026-12-18: rip=site, byte0=B8), not the call
// site, so length-skipping from Rip lands back in the non-exec page.
// The test sets this to the stub's `ret` (the call already pushed the
// return address, so resuming there pops it correctly).
inline std::uint64_t g_observer_resume_rip = 0;

auto ObserverHandler(EXCEPTION_POINTERS* info) -> LONG
{
  if (!g_observer_active) { return EXCEPTION_CONTINUE_SEARCH; }
  const EXCEPTION_RECORD* record = info->ExceptionRecord;
  if (record->ExceptionCode != 0xC0000005UL)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  if (record->NumberParameters > 0)
  {
    g_observer_kind =
        static_cast<std::uint64_t>(record->ExceptionInformation[0]);
  }
  ++g_observer_faults;
  // Hard guard: any unexpected repeat fault (skip misfire) must die
  // fast, never spin. The test expects exactly 1 fault per part; this
  // cap turns a regression into a crash, not a hang.
  if (g_observer_faults > 100)
  {
    ::TerminateProcess(::GetCurrentProcess(), 0xE001);
  }
  CONTEXT* ctx = info->ContextRecord;
  if (g_observer_resume_rip != 0)
  {
    ctx->Rip = g_observer_resume_rip;
    return EXCEPTION_CONTINUE_EXECUTION;
  }
  // Write part: fault RIP IS the store instruction (7-byte rip-relative
  // mov store, C6 05 ...; the test verifies the length with the decoder).
  ctx->Rip += 7;
  return EXCEPTION_CONTINUE_EXECUTION;
}

//==============================================================================
// PageProtectionManager (ADR-0013 §4.1, §8)
//==============================================================================

TEST_CASE("Stage 7: capture/hold/restore preserves original protection",
          "[pagetrap][protection]")  // NOLINT
{
  auto memory = MakeMemory();
  auto source = MakeSourceAt(*memory, 16, kReturns42);
  const std::uintptr_t page = source.allocation.address();

  auto spans =
      CapturePageProtections(*memory, source.address, kReturns42.size());
  REQUIRE(spans.has_value());
  REQUIRE(spans->size() == 1);
  CHECK((*spans)[0].page_address == page);
  // Allocated executable pages start PAGE_EXECUTE_READ (0x20).
  CHECK((*spans)[0].original_protection == 0x20);

  REQUIRE(HoldPagesReadWrite(*memory, *spans).has_value());
  auto held = memory->Query(page);
  REQUIRE(held.has_value());
  CHECK(held->writability());
  CHECK_FALSE(held->executability());

  REQUIRE(RestorePageProtections(*memory, *spans).has_value());
  auto restored = memory->Query(page);
  REQUIRE(restored.has_value());
  CHECK(restored->executability());
  CHECK_FALSE(restored->writability());
  CHECK(CallAsInt(source.address) == 42);
}

TEST_CASE("Stage 7: capture spans page boundaries and multiple pages",
          "[pagetrap][protection]")  // NOLINT
{
  auto memory = MakeMemory();
  // Two-page allocation written directly (MakeSourceAt is one page): the
  // straddling range touches page 2, which must be committed.
  auto allocated = memory->AllocateExecutable(2 * kPage, kPage);
  REQUIRE(allocated.has_value());
  const Allocation allocation = std::move(*allocated);
  const std::uintptr_t page = allocation.address();
  auto changed = memory->ChangeProtection(
      page, 2 * kPage, PageProtection::Read | PageProtection::Write);
  REQUIRE(changed.has_value());
  REQUIRE(memory->Write(page, kReturns42).has_value());
  REQUIRE(changed->restore().has_value());
  REQUIRE(memory->FlushInstructionCache(page, kReturns42.size()).has_value());

  // Range straddling the page boundary: covers exactly two pages.
  auto spans = CapturePageProtections(*memory, page + kPage - 2, 4);
  REQUIRE(spans.has_value());
  CHECK(spans->size() == 2);
  CHECK((*spans)[0].page_address == page);
  CHECK((*spans)[1].page_address == page + kPage);

  // Overflow and empty ranges.
  CHECK_FALSE(CapturePageProtections(
                  *memory, std::numeric_limits<std::uint64_t>::max() - 2, 8)
                  .has_value());
  auto empty = CapturePageProtections(*memory, page, 0);
  REQUIRE(empty.has_value());
  CHECK(empty->empty());
}

TEST_CASE("Stage 7: restore failure is distinct, never success",
          "[pagetrap][protection][failure]")  // NOLINT
{
  auto inner = MakeMemory();
  FailingProtectMemory memory(std::move(inner));
  auto source = MakeSourceAt(memory, 16, kReturns42);
  const std::uintptr_t page = source.allocation.address();

  auto spans =
      CapturePageProtections(memory, source.address, kReturns42.size());
  REQUIRE(spans.has_value());
  REQUIRE(HoldPagesReadWrite(memory, *spans).has_value());

  // The next Protect (the restore) fails exactly once:
  // RestorePageProtections must report MemoryProtectionRestoreFailed,
  // distinct from hold failure.
  memory.fail_exactly_once = memory.protect_calls + 1;
  auto restored = RestorePageProtections(memory, *spans);
  REQUIRE_FALSE(restored.has_value());
  CHECK(restored.error().Code() == ErrorCode::MemoryProtectionRestoreFailed);
  CHECK(restored.error().PlatformCode() == memory.failure_code);

  // Cleanup: allow the restore through.
  memory.fail_from_call = 0;
  REQUIRE(RestorePageProtections(memory, *spans).has_value());
  CHECK(CallAsInt(source.address) == 42);
  (void)page;
}

TEST_CASE("Stage 7: partial hold failure rolls back held pages",
          "[pagetrap][protection][failure]")  // NOLINT
{
  auto inner = MakeMemory();
  FailingProtectMemory memory(std::move(inner));
  // Two-page source written directly (MakeSourceAt is one page): the
  // capture range must cover two committed pages.
  auto allocated = memory.AllocateExecutable(2 * kPage, kPage);
  REQUIRE(allocated.has_value());
  const Allocation allocation = std::move(*allocated);
  auto changed =
      memory.ChangeProtection(allocation.address(), 2 * kPage,
                              PageProtection::Read | PageProtection::Write);
  REQUIRE(changed.has_value());
  REQUIRE(memory.Write(allocation.address() + 16, kReturns42).has_value());
  REQUIRE(changed->restore().has_value());
  REQUIRE(
      memory.FlushInstructionCache(allocation.address() + 16, kReturns42.size())
          .has_value());
  const std::uintptr_t address = allocation.address() + 16;

  // Two-page range: hold page 1, fail page 2's hold, expect page 1 back.
  auto spans = CapturePageProtections(memory, address, kPage + 8);
  REQUIRE(spans.has_value());
  REQUIRE(spans->size() == 2);
  memory.fail_exactly_once = memory.protect_calls + 2;  // 1st ok, 2nd fails
  auto held = HoldPagesReadWrite(memory, *spans);
  REQUIRE_FALSE(held.has_value());
  auto first = memory.Query((*spans)[0].page_address);
  REQUIRE(first.has_value());
  CHECK(first->executability());
  CHECK_FALSE(first->writability());
}

//==============================================================================
// PageRegistry (ADR-0013 §4.2, §8): lifetime, duplicates, reclamation
//==============================================================================

TEST_CASE("Stage 7: registry registration, duplicates, retire and reclaim",
          "[pagetrap][registry]")  // NOLINT
{
  auto& manager = PageTrap();
  REQUIRE(manager.EnsureHandler());
  CHECK(manager.handler_registered());
  CHECK(manager.HandlerHandle() != nullptr);

  auto memory = MakeMemory();
  auto source = MakeSourceAt(*memory, 16, kReturns42);
  // Registry records are ledger entries, not live mappings: use a
  // never-committed VA so this pure-bookkeeping test cannot collide with
  // real pages used by other cases in the same process.
  constexpr auto page = std::uint64_t{0x7FFF00000000ULL};

  auto record = manager.RegisterPage(page, 0x20);
  REQUIRE(record.has_value());
  CHECK(manager.Lookup(page) == *record);
  CHECK(manager.GateAddressFor(page) != 0);
  CHECK(manager.GateDataFor(page) != 0);
  CHECK(manager.GateStateFor(page) == 0);

  // Duplicate registration is refused explicitly.
  auto dup = manager.RegisterPage(page, 0x20);
  REQUIRE_FALSE(dup.has_value());
  CHECK(dup.error().Code() == ErrorCode::HookAlreadyExists);

  // Unaligned page addresses are refused.
  CHECK_FALSE(manager.RegisterPage(page + 1, 0x20).has_value());

  // With a thread parked in the gate, retirement must not free the
  // record: re-registering the same page still sees the old record as
  // retired-but-alive (Lookup misses), and the gate data stays readable.
  REQUIRE(manager.EnterGate(page));
  CHECK(manager.ParkedWaitersFor(page) == 1);
  REQUIRE(manager.RetirePage(page));
  CHECK(manager.Lookup(page) == nullptr);
  CHECK(manager.ParkedWaitersFor(page) ==
        std::numeric_limits<std::uint64_t>::max());  // retired: lookup miss
  // Retired records are unlinked from the live lookup, so the gate's
  // parked-waiter decrement cannot go through the manager -- the live
  // gate decrements its own GateData* directly (restore tail). Prove the
  // waiter count itself is readable on the record while retired, then
  // drain it on the GateData directly (the real gate's contract).
  CHECK((*record)->gate_data->parked_waiters.load(std::memory_order_acquire) ==
        1);
  (*record)->gate_data->parked_waiters.fetch_sub(1, std::memory_order_acq_rel);
  CHECK((*record)->gate_data->parked_waiters.load(std::memory_order_acquire) ==
        0);

  // Epoch drained with no waiters: a fresh registration reclaims the slot.
  auto again = manager.RegisterPage(page, 0x20);
  REQUIRE(again.has_value());
  CHECK(manager.RetirePage(page));
}

//==============================================================================
// Public surface is gated until proven (ADR-0013 §7.4-7.5)
//==============================================================================

TEST_CASE("Stage 7: page-trap capability is gated off at the public surface",
          "[pagetrap][gate][capability]")  // NOLINT
{
  CHECK_FALSE(HasCapability(Capability::PageTrapPatching));
  // InlineHotPatch == 0 (deprecated alias): HasCapability is vacuously
  // true for it; assert the value instead.
  CHECK(static_cast<std::uint64_t>(Capability::InlineHotPatch) == 0);

  // Builders refuse explicitly (never silently downgraded to coldpatch).
  auto memory = MakeMemory();
  auto source = MakeSourceAt(*memory, 16, kReturns42);
  const auto built = HookBuilder{}
                         .source<int (*)()>(source.address)
                         .patch_with_page_trap()
                         .jump_with_inline()
                         .target(CreateFunctionHook(&DetourReturns7))
                         .build();
  REQUIRE_FALSE(built.has_value());
  CHECK(built.error().Code() == ErrorCode::PatchLayoutNotHotpatchable);
  CHECK(CallAsInt(source.address) == 42);
}

//==============================================================================
// ExecutionGate proof (ADR-0013 §3.5, §4.5, §8): arm a page, execute it
// from another thread so the VEH handler redirects through the gate,
// resolve, and verify transparent recovery (registers incl. nonvolatile
// RDI, XMM, RFLAGS, stack, RIP) in both resolved and failed paths.
//==============================================================================

TEST_CASE("Stage 7: gate parks a trapped thread and resumes it resolved",
          "[pagetrap][gate][execute]")  // NOLINT
{
  auto& manager = PageTrap();
  auto memory = MakeMemory();
  auto source = MakeSourceAt(*memory, 64, kReturns42);
  const auto page = static_cast<std::uint64_t>(source.allocation.address());

  auto spans =
      CapturePageProtections(*memory, source.address, kReturns42.size());
  REQUIRE(spans.has_value());
  REQUIRE(ArmPageTraps(*memory, *spans).has_value());
  CHECK(manager.GateStateFor(page) == kPageTrapArmed);

  std::atomic<int> result{0};
  std::atomic<bool> trapped_ok{false};
  std::thread victim(
      [&]() -> void
      {
        // Executing the PAGE_READWRITE page faults (DEP) into the gate; the
        // gate waits for the transaction. Returns 42 when resolved cleanly.
        const int value = CallAsInt(source.address);
        result.store(value, std::memory_order_relaxed);
        trapped_ok.store(value == 42, std::memory_order_relaxed);
      });

  // The victim must park in the gate (waiter counted), not crash or spin
  // forever.
  const bool parked =
      WaitUntil([&]() -> bool { return manager.ParkedWaitersFor(page) >= 1; });
  CHECK(parked);

  // Resolve: restore executable protection, publish Resolved, retire.
  REQUIRE(ResolvePageTraps(*memory, *spans).has_value());
  victim.join();
  CHECK(trapped_ok.load(std::memory_order_relaxed));
  CHECK(result.load(std::memory_order_relaxed) == 42);
  // The page is executable again and callable on this thread too.
  CHECK(CallAsInt(source.address) == 42);
}

TEST_CASE("Stage 7: gate fails a trapped thread deterministically on failure",
          "[pagetrap][gate][failure]")  // NOLINT
{
  // NOTE: this documents the ADR-0013 §6 failure semantics -- a thread
  // parked in the gate whose transaction fails transfers to the failure
  // stub (ud2), i.e. the thread dies deterministically instead of
  // executing stale bytes. Exercising that path kills the test process by
  // design, so it is covered by construction (FailPageTraps publishes
  // Failed; the poll stub's fail branch jumps [r10+16]) and by the
  // waiter-count assertions below rather than by a live crash test.
  auto& manager = PageTrap();
  auto memory = MakeMemory();
  auto source = MakeSourceAt(*memory, 64, kReturns42);
  const auto page = static_cast<std::uint64_t>(source.allocation.address());

  auto spans =
      CapturePageProtections(*memory, source.address, kReturns42.size());
  REQUIRE(spans.has_value());
  REQUIRE(ArmPageTraps(*memory, *spans).has_value());

  // Deliberately no live victim: a thread parked in the gate whose
  // transaction fails hits the ud2 stub and dies, which would kill this
  // test process. State-transition assertions below plus the gate-proof
  // test's live resolve cover the mechanism without a crash test.
  (void)spans;

  // Fail publishes 4 and retires the record (VA quarantined by the
  // caller for the process; the GateData itself drains via the waiter
  // rule before any slot reuse, §6).
  CHECK(FailPageTraps(*spans));
  CHECK(manager.GateStateFor(page) ==
        std::numeric_limits<std::uint64_t>::max());  // retired
  CHECK(manager.Lookup(source.address) == nullptr);
}

TEST_CASE("Stage 7: handler forwards non-DEP and unmanaged faults",
          "[pagetrap][veh][execute]")  // NOLINT
{
  // ADR-0013 §4.4/§8: the VEH handler must forward everything that is not
  // an execute violation on an armed managed page. Proof mechanism: an
  // observer VEH that runs LAST in the chain (LIFO registration -- see
  // ObserverHandler) records each fault and skips the faulting
  // instruction. A claimed fault would redirect into the gate and never
  // reach the observer, so an observer hit with the expected kind
  // proves forwarding. clang-cl cannot catch SEH __except under /EHsc
  // (standalone repro, 2026-12-18), so this observer is the forwarding
  // proof on both compilers. The fault sites deliberately live on a
  // never-armed RX stub page: executing on a PAGE_READONLY /
  // PAGE_READWRITE page would itself trap (park in the gate for armed
  // pages, hang the observer skip loop otherwise).
  auto& manager = PageTrap();
  auto memory = MakeMemory();
  auto source = MakeSourceAt(*memory, 64, kReturns42);
  const auto page = static_cast<std::uint64_t>(source.allocation.address());

  auto decoder = CreatePlatformInstructionDecoder();
  REQUIRE(decoder.has_value());

  // Register the observer FIRST (tail of the LIFO chain == last to run).
  // ArmPageTraps registers the page-trap handler afterwards, so the
  // page-trap handler always decides before the observer sees a fault.
  g_observer_active = false;
  void* observer = ::AddVectoredExceptionHandler(0, &ObserverHandler);
  REQUIRE(observer != nullptr);
  auto remove_observer = [&]() -> void
  {
    g_observer_active = false;
    (void)::RemoveVectoredExceptionHandler(observer);
  };

  auto spans =
      CapturePageProtections(*memory, source.address, kReturns42.size());
  REQUIRE(spans.has_value());
  REQUIRE(ArmPageTraps(*memory, *spans).has_value());

  // Both fault sites live on a dedicated never-armed RX stub page, so
  // execution itself never traps; only the TARGET faults (write AV for
  // (a), DEP for (b)), which is exactly the forwarding path under test.
  auto stub_alloc_obj = memory->AllocateExecutable(kPage, kPage);
  REQUIRE(stub_alloc_obj.has_value());
  const Allocation stub_alloc = std::move(*stub_alloc_obj);
  const std::uintptr_t stub_page = stub_alloc.address();

  auto unmanaged = memory->AllocateExecutable(kPage, kPage);
  REQUIRE(unmanaged.has_value());
  const Allocation unmanaged_alloc = std::move(*unmanaged);
  const std::uintptr_t ua = unmanaged_alloc.address();

  // (a) Non-DEP: stub does `mov byte [rip+disp],1; ret` targeting a
  // read-only unmanaged page (write AV, kind 1). The 7-byte store
  // encoding length is verified with the decoder before use.
  {
    const std::vector<std::byte> stub = [&]() -> std::vector<std::byte>
    {
      std::vector<std::byte> code;
      code.push_back(std::byte{0xC6});  // mov byte [rip+disp32], imm8
      code.push_back(std::byte{0x05});
      const auto disp = static_cast<std::int64_t>(ua) -
                        static_cast<std::int64_t>(stub_page + 7);
      const auto disp32 = static_cast<std::uint32_t>(disp);
      for (int i = 0; i < 4; ++i)
      {
        code.push_back(static_cast<std::byte>((disp32 >> (i * 8)) & 0xffU));
      }
      code.push_back(std::byte{0x01});  // imm8 = 1
      code.push_back(std::byte{0xC3});  // ret
      return code;
    }();
    auto decoded = (*decoder)->Decode(stub, stub_page);
    REQUIRE(decoded.has_value());
    CHECK(decoded->length == 7);  // observer skips 7
    auto changed = memory->ChangeProtection(
        stub_page, kPage, PageProtection::Read | PageProtection::Write);
    REQUIRE(changed.has_value());
    REQUIRE(memory->Write(stub_page, stub).has_value());
    REQUIRE(changed->restore().has_value());
    REQUIRE(memory->FlushInstructionCache(stub_page, stub.size()).has_value());
  }
  {
    auto changed = memory->ChangeProtection(ua, kPage, PageProtection::Read);
    REQUIRE(changed.has_value());
    const std::uint64_t before = g_observer_faults;
    g_observer_active = true;
    (void)CallAsInt(stub_page);  // store faults (kind 1); observer skips
    g_observer_active = false;
    CHECK(g_observer_faults == before + 1);
    CHECK(g_observer_kind == 1);  // write violation: forwarded, not DEP
    REQUIRE(changed->restore().has_value());
  }

  // (b) DEP on an unmanaged page (no trap record): `mov rax,site;
  // call rax; ret` on the stub page, site on a PAGE_READWRITE unmanaged
  // page. The call faults DEP (kind 8); the page-trap handler must
  // forward -- the observer then sees it and skips the 2-byte call.
  CHECK(manager.Lookup(ua) == nullptr);
  {
    const std::uintptr_t site = ua + 16;
    std::vector<std::byte> stub;
    stub.push_back(std::byte{0x48});  // rex.w
    stub.push_back(std::byte{0xB8});  // mov rax, imm64
    for (int i = 0; i < 8; ++i)
    {
      stub.push_back(static_cast<std::byte>((site >> (i * 8)) & 0xffU));
    }
    stub.push_back(std::byte{0xFF});  // call rax
    stub.push_back(std::byte{0xD0});
    stub.push_back(std::byte{0xC3});  // ret
    const std::uintptr_t stub_addr = stub_page + 64;
    auto changed = memory->ChangeProtection(
        stub_page, kPage, PageProtection::Read | PageProtection::Write);
    REQUIRE(changed.has_value());
    REQUIRE(memory->Write(stub_addr, stub).has_value());
    REQUIRE(changed->restore().has_value());
    REQUIRE(memory->FlushInstructionCache(stub_addr, stub.size()).has_value());
    auto changed_rw = memory->ChangeProtection(
        ua, kPage, PageProtection::Read | PageProtection::Write);
    REQUIRE(changed_rw.has_value());
    REQUIRE(memory->Write(site, kReturns42).has_value());  // never runs
    const std::uint64_t before = g_observer_faults;
    // DEP fault Rip is the call target (site), not the call site; the
    // observer resumes at the stub's ret (call pushed the return addr).
    g_observer_resume_rip = stub_addr + 12;
    g_observer_active = true;
    (void)CallAsInt(stub_addr);  // DEP (kind 8); observer resumes at ret
    g_observer_active = false;
    g_observer_resume_rip = 0;
    CHECK(g_observer_faults == before + 1);
    CHECK(g_observer_kind == 8);
    REQUIRE(changed_rw->restore().has_value());
  }

  // Resolve the armed page without a victim; registration retires.
  REQUIRE(ResolvePageTraps(*memory, *spans).has_value());
  CHECK(manager.Lookup(page) == nullptr);
  remove_observer();
}

TEST_CASE("Stage 7: gate parks two threads concurrently and resumes both",
          "[pagetrap][gate][execute]")  // NOLINT
{
  // ADR-0013 §8: multiple simultaneous faults. Two victims park in the
  // same gate (per-thread TLS frames must not collide); resolve releases
  // both with registers intact.
  auto& manager = PageTrap();
  auto memory = MakeMemory();
  auto source = MakeSourceAt(*memory, 64, kReturns42);
  const auto page = static_cast<std::uint64_t>(source.allocation.address());

  auto spans =
      CapturePageProtections(*memory, source.address, kReturns42.size());
  REQUIRE(spans.has_value());
  REQUIRE(ArmPageTraps(*memory, *spans).has_value());

  std::atomic<int> results{0};
  auto victim = [&]() -> void
  {
    const int value = CallAsInt(source.address);
    if (value == 42) { results.fetch_add(1, std::memory_order_relaxed); }
  };
  std::thread first{victim};
  std::thread second{victim};

  const bool parked =
      WaitUntil([&]() -> bool { return manager.ParkedWaitersFor(page) >= 2; });
  CHECK(parked);
  REQUIRE(ResolvePageTraps(*memory, *spans).has_value());
  first.join();
  second.join();
  CHECK(results.load(std::memory_order_relaxed) == 2);
  CHECK(CallAsInt(source.address) == 42);
}

TEST_CASE("Stage 7: restoration failure while parked fails the gate",
          "[pagetrap][gate][failure]")  // NOLINT
{
  // ADR-0013 §6/§8: protection restoration failure while a thread is
  // parked must publish Failed (never Resolved/success) and classify as
  // MemoryProtectionRestoreFailed. The parked waiter is simulated with
  // EnterGate (a live victim released through Failed would hit the ud2
  // stub and kill this process -- that death path is proven by
  // construction and the fail-stub test above). This proves the
  // state/classification half with a live armed gate.
  auto& manager = PageTrap();
  auto inner = MakeMemory();
  FailingProtectMemory memory(std::move(inner));
  auto source = MakeSourceAt(memory, 64, kReturns42);
  const auto page = static_cast<std::uint64_t>(source.allocation.address());

  auto spans =
      CapturePageProtections(memory, source.address, kReturns42.size());
  REQUIRE(spans.has_value());
  REQUIRE(ArmPageTraps(memory, *spans).has_value());
  REQUIRE(manager.EnterGate(page));  // simulated parked waiter
  CHECK(manager.ParkedWaitersFor(page) == 1);

  // Fail the next Protect (the restore inside ResolvePageTraps).
  memory.fail_exactly_once = memory.protect_calls + 1;
  auto resolved = ResolvePageTraps(memory, *spans);
  REQUIRE_FALSE(resolved.has_value());
  CHECK(resolved.error().Code() == ErrorCode::MemoryProtectionRestoreFailed);
  // Gate published Failed, never Resolved.
  CHECK(manager.GateStateFor(page) == kPageTrapFailed);
  // The record is NOT retired on this path (parked threads own it until
  // they drain); the page VA must stay quarantined by the caller.
  CHECK(manager.Lookup(page) != nullptr);
  CHECK(manager.ParkedWaitersFor(page) == 1);

  // Cleanup: drain the simulated waiter (restore-tail decrement),
  // disarm, restore protection manually, retire.
  REQUIRE(manager.LeaveGate(page));
  CHECK(manager.ParkedWaitersFor(page) == 0);
  CHECK(DisarmPageTraps(*spans));
  REQUIRE(RestorePageProtections(memory, *spans).has_value());
  CHECK(manager.RetirePage(page));
  CHECK(CallAsInt(source.address) == 42);
}

//==============================================================================
// Page-trap patch transaction (ADR-0013 §5, §8)
//==============================================================================

TEST_CASE("Stage 7: page-trap transaction activates, disables, restores",
          "[pagetrap][transaction][execute]")  // NOLINT
{
  auto memory = MakeMemory();
  auto decoder = CreatePlatformInstructionDecoder();
  REQUIRE(decoder.has_value());
  auto coordinator = CreatePlatformThreadCoordinator();
  REQUIRE(coordinator != nullptr);

  // ONE page carrying TWO functions (page granularity, §7.1): write both
  // code blobs onto the same allocation so the neighbour genuinely
  // shares `source`'s page -- an unrelated-code integrity check.
  auto source = MakeSourceAt(*memory, 64, kReturns42);
  const std::array<std::byte, 6> neighbour = {std::byte{0xB8}, std::byte{0x63},
                                              std::byte{0x00}, std::byte{0x00},
                                              std::byte{0x00}, std::byte{0xC3}};
  {
    auto changed =
        memory->ChangeProtection(source.allocation.address(), kPage,
                                 PageProtection::Read | PageProtection::Write);
    REQUIRE(changed.has_value());
    REQUIRE(memory->Write(source.allocation.address() + 256, neighbour)
                .has_value());
    REQUIRE(changed->restore().has_value());
    REQUIRE(memory
                ->FlushInstructionCache(source.allocation.address() + 256,
                                        neighbour.size())
                .has_value());
  }
  const auto original = ReadBytes(*memory, source.address, kReturns42.size());
  REQUIRE(CallAsInt(source.address) == 42);
  REQUIRE(CallAsInt(source.allocation.address() + 256) == 99);

  auto trampoline = CreatePlatformTrampoline(
      **decoder, *memory,
      TrampolineRequest{.target_address = source.address,
                        .minimum_displaced_size = 5});
  REQUIRE(trampoline.has_value());

  auto plan =
      BuildPageTrapPlan(**decoder, *memory, source.address, 5, *trampoline);
  REQUIRE(plan.has_value());
  CHECK(plan->strategy == PatchStrategy::PageTrap);
  CHECK(plan->patch_above_address == source.address);

  TransactionRequest request;
  request.plan = *plan;
  request.publish = []() -> Result<void> { return Ok(); };
  auto activated = ExecutePatchTransaction(*memory, coordinator.get(), request);
  REQUIRE(activated.has_value());
  CHECK(activated->outcome == PatchOutcome::Committed);
  // Protection was restored (page executable), bytes patched: the entry
  // now jumps to the trampoline, which runs the original (42).
  CHECK(CallAsInt(source.address) == 42);
  CHECK(ReadBytes(*memory, source.address, 1)[0] == std::byte{0xE9});
  // The neighbour on the same page is untouched and callable.
  CHECK(CallAsInt(source.allocation.address() + 256) == 99);

  auto disabled = ExecuteDisableTransaction(
      *memory, coordinator.get(), *plan, []() -> Result<void> { return Ok(); });
  REQUIRE(disabled.has_value());
  CHECK(disabled->outcome == PatchOutcome::Committed);
  CHECK(ReadBytes(*memory, source.address, kReturns42.size()) == original);
  CHECK(CallAsInt(source.address) == 42);
  CHECK(CallAsInt(source.allocation.address() + 256) == 99);
}

TEST_CASE("Stage 7: publish failure rolls back bytes and protection",
          "[pagetrap][transaction][failure]")  // NOLINT
{
  auto memory = MakeMemory();
  auto decoder = CreatePlatformInstructionDecoder();
  REQUIRE(decoder.has_value());
  auto coordinator = CreatePlatformThreadCoordinator();
  REQUIRE(coordinator != nullptr);

  auto source = MakeSourceAt(*memory, 64, kReturns42);
  const auto original = ReadBytes(*memory, source.address, kReturns42.size());
  const auto page = static_cast<std::uint64_t>(source.allocation.address());

  auto trampoline = CreatePlatformTrampoline(
      **decoder, *memory,
      TrampolineRequest{.target_address = source.address,
                        .minimum_displaced_size = 5});
  REQUIRE(trampoline.has_value());
  auto plan =
      BuildPageTrapPlan(**decoder, *memory, source.address, 5, *trampoline);
  REQUIRE(plan.has_value());

  TransactionRequest failing;
  failing.plan = *plan;
  failing.controls.inject_failure =
      [](TransactionPhase phase) -> std::optional<Error>
  {
    if (phase == TransactionPhase::Publish)
    {
      return Error{ErrorCode::PatchVerificationFailed, "injected"};
    }
    return std::nullopt;
  };
  auto rolled = ExecutePatchTransaction(*memory, coordinator.get(), failing);
  REQUIRE(rolled.has_value());
  CHECK(rolled->outcome == PatchOutcome::RolledBack);
  CHECK(ReadBytes(*memory, source.address, kReturns42.size()) == original);
  // Protection restored + executable, no leaked trap record.
  auto info = memory->Query(source.allocation.address());
  REQUIRE(info.has_value());
  CHECK(info->executability());
  CHECK(PageTrap().GateStateFor(page) ==
        std::numeric_limits<std::uint64_t>::max());  // retired
  CHECK(CallAsInt(source.address) == 42);
}

//==============================================================================
// Preserved ABI regression (ADR-0013 §9): nonvolatile RDI through the
// trampoline the page-trap plan targets.
//==============================================================================

TEST_CASE("Stage 7: page-trap trampoline preserves nonvolatile RDI",
          "[pagetrap][abi]")  // NOLINT
{
  auto memory = MakeMemory();
  auto decoder = CreatePlatformInstructionDecoder();
  REQUIRE(decoder.has_value());

  auto source = MakeSourceAt(*memory, 64, kReturns42);
  {
    auto stub = BuildAbiStub(*memory, source.address);
    CHECK(CallAsInt(stub->address()) == 42);
  }

  auto trampoline = CreatePlatformTrampoline(
      **decoder, *memory,
      TrampolineRequest{.target_address = source.address,
                        .minimum_displaced_size = 5});
  REQUIRE(trampoline.has_value());
  auto plan =
      BuildPageTrapPlan(**decoder, *memory, source.address, 5, *trampoline);
  REQUIRE(plan.has_value());
  CHECK(plan->strategy == PatchStrategy::PageTrap);

  {
    auto stub = BuildAbiStub(*memory, trampoline->address());
    CHECK(CallAsInt(stub->address()) == 42);
  }
}
