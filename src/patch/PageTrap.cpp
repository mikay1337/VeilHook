//==============================================================================
// Stage 7 page-trap support implementation (ADR-0013, Proposed).
//
// Lock-free page registry + PageProtectionManager helpers + the
// arm/resolve/fail transaction integration. The VEH handler itself and the
// execution-gate code generation live in the Windows platform backend
// (src/platform/windows/Win32PageTrap.cpp), which owns the OS surface.
//
// Threading notes (ADR-0013 §4.2-4.4, §7.2-7.3):
//   - The VEH handler path (Lookup, gate redirect) never allocates, never
//     locks, and never calls Win32 beyond editing the faulting context.
//   - Registration/retirement run on patching threads under the registry
//     mutex; publication is via release stores on the record pointer.
//   - Records are retired by state word and reclaimed by epoch: in-flight
//     handler invocations bracket themselves with EnterHandler/LeaveHandler;
//     a retired record's memory returns to the free list only once no
//     invocation that started before its retirement is still in flight.
//   - The manager is leaked (never destroyed) so the handler code/data can
//     never dangle after module unload (ADR-0013 §10.8).
//==============================================================================

#include "patch/PageTrap.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"

namespace VeilHook
{

// Platform-backend seams (defined in Win32PageTrap.cpp, the supported
// configuration; declared here at namespace scope so the mangled names
// match the definitions -- block-scope `extern` inside a member would
// declare GLOBAL names and fail to link).
auto RegisterPageTrapHandler(PageTrapManager& manager) noexcept -> bool;
auto BuildPageTrapGateArenas(PageTrapManager& manager) -> Result<void>;

namespace
{

constexpr auto kPageSize = std::uint64_t{0x1000};

// Maximum simultaneously managed pages (one record each). The registry is
// a fixed lock-free array; exceeding it is an explicit failure, never a
// silent fallback (ADR-0013 §7.5).
constexpr auto kMaxManagedPages = std::size_t{256};

// Registry slot states.
constexpr auto kSlotEmpty = std::uint64_t{0};
constexpr auto kSlotLive = std::uint64_t{1};
constexpr auto kSlotRetired = std::uint64_t{2};

// Lock-free publication cell.
struct RegistrySlot
{
  std::atomic<PageTrapRecord*> record{nullptr};
  std::atomic<std::uint64_t> state{kSlotEmpty};
  std::atomic<std::uint64_t> retire_epoch{0};
};

// Maps the memory backend's project protection vocabulary to Win32 PAGE_*
// bits (and back). Kept in this TU so the transaction path never sees
// Win32 constants; the platform backend maps the same way for Protect().
// Mirrors the Win32 backend's To/FromWin32Protection exactly (including
// the NOCACHE/WRITECOMBINE/GUARD modifier bits) so capture and restore are
// exact inverses for every protection the backend can report. The Win32
// values: NOACCESS 0x01, READONLY 0x02, READWRITE 0x04, WRITECOPY 0x08,
// EXECUTE 0x10, EXECUTE_READ 0x20, EXECUTE_READWRITE 0x40,
// EXECUTE_WRITECOPY 0x80; modifiers GUARD 0x100, NOCACHE 0x200,
// WRITECOMBINE 0x400.
auto ProjectToWin32Protection(PageProtection protection) noexcept
    -> std::uint64_t
{
  const bool read = HasProtection(protection, PageProtection::Read);
  const bool write = HasProtection(protection, PageProtection::Write);
  const bool exec = HasProtection(protection, PageProtection::Execute);
  const bool cow = HasProtection(protection, PageProtection::CopyOnWrite);
  std::uint64_t base = 0x01;  // PAGE_NOACCESS
  if (exec)
  {
    if (write && cow) { base = 0x80; }  // PAGE_EXECUTE_WRITECOPY
    else if (write) { base = 0x40; }    // PAGE_EXECUTE_READWRITE
    else if (read) { base = 0x20; }     // PAGE_EXECUTE_READ
    else
    {
      base = 0x10;
    }  // PAGE_EXECUTE
  }
  else
  {
    if (write && cow) { base = 0x08; }  // PAGE_WRITECOPY
    else if (write) { base = 0x04; }    // PAGE_READWRITE
    else if (read) { base = 0x02; }     // PAGE_READONLY
  }
  if (HasProtection(protection, PageProtection::NoCache)) { base |= 0x200; }
  if (HasProtection(protection, PageProtection::WriteCombine))
  {
    base |= 0x400;
  }
  if (HasProtection(protection, PageProtection::Guard)) { base |= 0x100; }
  return base;
}

auto Win32ToProjectProtection(std::uint64_t win32) noexcept -> PageProtection
{
  PageProtection result = PageProtection::None;
  switch (win32 & 0xFFU)
  {
    case 0x80:
      result = PageProtection::Read | PageProtection::Write |
               PageProtection::Execute | PageProtection::CopyOnWrite;
      break;  // EXECUTE_WRITECOPY
    case 0x40:
      result = PageProtection::Read | PageProtection::Write |
               PageProtection::Execute;  // EXECUTE_READWRITE
      break;
    case 0x20: result = PageProtection::Read | PageProtection::Execute; break;
    case 0x10: result = PageProtection::Execute; break;  // EXECUTE
    case 0x08:
      result = PageProtection::Read | PageProtection::Write |
               PageProtection::CopyOnWrite;
      break;  // WRITECOPY
    case 0x04: result = PageProtection::Read | PageProtection::Write; break;
    case 0x02: result = PageProtection::Read; break;
    default: result = PageProtection::None; break;  // NOACCESS / unknown
  }
  if ((win32 & 0x200U) != 0) { result = result | PageProtection::NoCache; }
  if ((win32 & 0x400U) != 0) { result = result | PageProtection::WriteCombine; }
  if ((win32 & 0x100U) != 0) { result = result | PageProtection::Guard; }
  return result;
}

auto PageOf(std::uint64_t address) noexcept -> std::uint64_t
{ return address & ~(kPageSize - 1); }

}  // namespace

//==============================================================================
// PageTrapManager
//==============================================================================

struct PageTrapManager::Impl
{
  std::mutex mutex;  // Registration/retirement only; never the VEH path.
  std::array<RegistrySlot, kMaxManagedPages> slots{};

  // Handler in-flight counter for epoch reclamation (see header).
  std::atomic<std::uint64_t> active_invocations{0};
  std::atomic<std::uint64_t> invocation_sequence{0};
};

PageTrapManager::PageTrapManager() noexcept : impl_(std::make_unique<Impl>()) {}

auto PageTrapManager::Instance() -> PageTrapManager&
{
  // Leaked function-local singleton: never destroyed (see header).
  static auto* const instance = new PageTrapManager();  // NOLINT
  return *instance;
}

auto PageTrap() -> PageTrapManager& { return PageTrapManager::Instance(); }

auto PageTrapManager::EnterHandler() noexcept -> void
{
  impl_->invocation_sequence.fetch_add(1, std::memory_order_relaxed);
  impl_->active_invocations.fetch_add(1, std::memory_order_acq_rel);
}

auto PageTrapManager::LeaveHandler() noexcept -> void
{ impl_->active_invocations.fetch_sub(1, std::memory_order_acq_rel); }

auto PageTrapManager::EnsureHandler() noexcept -> bool
{
  if (handler_registered_.load(std::memory_order_acquire)) { return true; }
  // Implemented in the Windows platform backend (Win32PageTrap.cpp),
  // which calls AddVectoredExceptionHandler and, on success, calls
  // SetHandlerRegistered. This TU stays Windows.h-free.
  return RegisterPageTrapHandler(*this);
}

auto PageTrapManager::GateStubAddresses() const noexcept
    -> std::pair<std::uint64_t, std::uint64_t>
{
  return {gate_poll_entry_.load(std::memory_order_acquire),
          gate_failure_entry_.load(std::memory_order_acquire)};
}

auto PageTrapManager::SetGateStubAddresses(std::uint64_t poll_entry,
                                           std::uint64_t failure_entry) noexcept
    -> void
{
  gate_poll_entry_.store(poll_entry, std::memory_order_release);
  gate_failure_entry_.store(failure_entry, std::memory_order_release);
}

auto PageTrapManager::RegisterPage(std::uint64_t page_address,
                                   std::uint64_t original_protection)
    -> Result<PageTrapRecord*>
{
  if ((page_address & (kPageSize - 1)) != 0)
  {
    return Fail(ErrorCode::MemoryRangeInvalid,
                "page-trap page address is not page-aligned");
  }
  const std::scoped_lock lock(impl_->mutex);

  if (!EnsureHandler())
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "page-trap VEH handler is unavailable");
  }

  // Build the gate arenas on first registration (platform backend).
  if (gate_poll_entry_.load(std::memory_order_acquire) == 0)
  {
    if (auto built = BuildPageTrapGateArenas(*this); !built)
    {
      return std::unexpected(built.error());
    }
  }

  // Reclaim retired slots: safe only once (a) no handler invocation is in
  // flight -- active == 0, not a stale snapshot comparison: an invocation
  // that entered before a from-scratch-snapshot check could still be in
  // flight when the check passes, so the only safe predicate is the
  // quiescent state itself -- and (b) no thread is parked in the gate
  // polling the GateData. Both conditions are required; the reclaimer
  // holds the registry mutex, and a new invocation can only see the
  // record while it is still Live (handler lookups skip retired slots),
  // so active == 0 + parked == 0 proves no reader can still touch it.
  const std::uint64_t active =
      impl_->active_invocations.load(std::memory_order_acquire);
  RegistrySlot* free_slot = nullptr;
  for (auto& slot : impl_->slots)
  {
    const std::uint64_t state = slot.state.load(std::memory_order_acquire);
    if (state == kSlotLive)
    {
      const PageTrapRecord* existing =
          slot.record.load(std::memory_order_acquire);
      if (existing != nullptr && existing->page_address == page_address)
      {
        return Fail(ErrorCode::HookAlreadyExists,
                    "page is already managed by the page-trap registry");
      }
      continue;
    }
    if (state == kSlotRetired)
    {
      // NOLINTNEXTLINE(misc-const-correctness) -- `stale` is deleted below.
      PageTrapRecord* stale = slot.record.load(std::memory_order_acquire);
      const PageTrapRecord* stale_view = stale;
      const bool drained = stale_view != nullptr && active == 0 &&
                           stale_view->gate_data != nullptr &&
                           stale_view->gate_data->parked_waiters.load(
                               std::memory_order_acquire) == 0;
      if (drained)
      {
        delete stale->gate_data;
        delete stale;
        slot.record.store(nullptr, std::memory_order_release);
        slot.state.store(kSlotEmpty, std::memory_order_release);
        if (free_slot == nullptr) { free_slot = &slot; }
      }
      continue;
    }
    if (state == kSlotEmpty && free_slot == nullptr) { free_slot = &slot; }
  }
  if (free_slot == nullptr)
  {
    return Fail(ErrorCode::MemoryAllocationFailed,
                "page-trap registry is full");
  }

  const auto [poll_entry, failure_entry] = GateStubAddresses();
  if (poll_entry == 0 || failure_entry == 0)
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "execution gate is unavailable");
  }

  auto* gate_data = new GateData();
  gate_data->state_word.store(0, std::memory_order_relaxed);
  gate_data->original_protection = original_protection;
  gate_data->failure_stub = failure_entry;
  gate_data->fault_rip.store(0, std::memory_order_relaxed);
  gate_data->parked_waiters.store(0, std::memory_order_relaxed);

  auto* record = new PageTrapRecord();
  record->page_address = page_address;
  record->gate_address = poll_entry;
  record->gate_data = gate_data;
  record->state_word.store(0, std::memory_order_relaxed);
  record->original_protection = original_protection;

  free_slot->record.store(record, std::memory_order_release);
  free_slot->state.store(kSlotLive, std::memory_order_release);
  return record;
}

auto PageTrapManager::RetirePage(std::uint64_t page_address) noexcept -> bool
{
  const std::scoped_lock lock(impl_->mutex);
  for (auto& slot : impl_->slots)
  {
    if (slot.state.load(std::memory_order_acquire) != kSlotLive) { continue; }
    const PageTrapRecord* record = slot.record.load(std::memory_order_acquire);
    if (record == nullptr || record->page_address != page_address) { continue; }
    slot.retire_epoch.store(
        impl_->active_invocations.load(std::memory_order_relaxed),
        std::memory_order_release);
    slot.state.store(kSlotRetired, std::memory_order_release);
    return true;
  }
  return false;
}

auto PageTrapManager::Lookup(std::uint64_t address) const noexcept
    -> PageTrapRecord*
{
  const std::uint64_t page = PageOf(address);
  for (const auto& slot : impl_->slots)
  {
    if (slot.state.load(std::memory_order_acquire) != kSlotLive) { continue; }
    PageTrapRecord* record =
        slot.record.load(std::memory_order_acquire);  // NOLINT
    if (record != nullptr && record->page_address == page) { return record; }
  }
  return nullptr;
}

auto PageTrapManager::GateAddressFor(std::uint64_t page_address) const noexcept
    -> std::uint64_t
{
  // Lookup takes a full address; the page itself is aligned, so it works.
  const PageTrapRecord* record = Lookup(page_address);
  return record != nullptr ? record->gate_address : 0;
}

auto PageTrapManager::GateDataFor(std::uint64_t page_address) const noexcept
    -> std::uint64_t
{
  const PageTrapRecord* record = Lookup(page_address);
  return record != nullptr ? reinterpret_cast<std::uint64_t>(record->gate_data)
                           : 0;
}

auto PageTrapManager::SetGateState(std::uint64_t page_address,
                                   std::uint64_t state) const noexcept -> bool
{
  PageTrapRecord* record = Lookup(page_address);  // NOLINT
  if (record == nullptr || record->gate_data == nullptr) { return false; }
  record->gate_data->state_word.store(state, std::memory_order_release);
  record->state_word.store(state, std::memory_order_release);
  return true;
}

auto PageTrapManager::GateStateFor(std::uint64_t page_address) const noexcept
    -> std::uint64_t
{
  const PageTrapRecord* record = Lookup(page_address);
  if (record == nullptr || record->gate_data == nullptr)
  {
    return std::numeric_limits<std::uint64_t>::max();
  }
  return record->gate_data->state_word.load(std::memory_order_acquire);
}

auto PageTrapManager::EnterGate(std::uint64_t page_address) const noexcept
    -> bool
{
  PageTrapRecord* record = Lookup(page_address);  // NOLINT
  if (record == nullptr || record->gate_data == nullptr) { return false; }
  record->gate_data->parked_waiters.fetch_add(1, std::memory_order_acq_rel);
  return true;
}

auto PageTrapManager::LeaveGate(std::uint64_t page_address) const noexcept
    -> bool
{
  PageTrapRecord* record = Lookup(page_address);  // NOLINT
  if (record == nullptr || record->gate_data == nullptr) { return false; }
  record->gate_data->parked_waiters.fetch_sub(1, std::memory_order_acq_rel);
  return true;
}

auto PageTrapManager::ParkedWaitersFor(
    std::uint64_t page_address) const noexcept -> std::uint64_t
{
  const PageTrapRecord* record = Lookup(page_address);
  if (record == nullptr || record->gate_data == nullptr)
  {
    return std::numeric_limits<std::uint64_t>::max();
  }
  return record->gate_data->parked_waiters.load(std::memory_order_acquire);
}

auto PageTrapManager::RegisteredPageCount() const noexcept -> std::size_t
{
  std::size_t count = 0;
  for (const auto& slot : impl_->slots)
  {
    if (slot.state.load(std::memory_order_acquire) == kSlotLive) { ++count; }
  }
  return count;
}

//==============================================================================
// PageProtectionManager (ADR-0013 §4.1)
//==============================================================================

auto CapturePageProtections(MemoryOperations& memory, std::uint64_t address,
                            std::size_t size)
    -> Result<std::vector<PageProtectionSpan>>
{
  std::vector<PageProtectionSpan> spans;
  if (size == 0) { return spans; }
  if (address > std::numeric_limits<std::uint64_t>::max() -
                    static_cast<std::uint64_t>(size))
  {
    return Fail(ErrorCode::MemoryRangeInvalid, "patch range overflows");
  }
  const std::uint64_t first_page = PageOf(address);
  const std::uint64_t last_page = PageOf(address + size - 1);
  for (std::uint64_t page = first_page;; page += kPageSize)
  {
    auto info = memory.Query(static_cast<std::uintptr_t>(page));
    if (!info) { return std::unexpected(info.error()); }
    if (info->state != PageState::Committed)
    {
      return Fail(ErrorCode::MemoryProtectionFailed,
                  "page-trap page is not committed");
    }
    if (HasProtection(info->protection, PageProtection::Guard))
    {
      return Fail(ErrorCode::MemoryProtectionFailed,
                  "page-trap page is guarded");
    }
    spans.push_back(PageProtectionSpan{
        .page_address = page,
        .original_protection = ProjectToWin32Protection(info->protection)});
    if (page == last_page) { break; }
  }
  return spans;
}

auto HoldPagesReadWrite(MemoryOperations& memory,
                        std::span<const PageProtectionSpan> spans)
    -> Result<void>
{
  std::vector<PageProtectionSpan> held;
  held.reserve(spans.size());
  for (const auto& span : spans)
  {
    auto changed =
        memory.Protect(static_cast<std::uintptr_t>(span.page_address),
                       static_cast<std::size_t>(kPageSize),
                       PageProtection::Read | PageProtection::Write);
    if (!changed)
    {
      bool restore_failed = false;
      std::uint32_t platform_code = 0;
      for (const auto& done : held)
      {
        auto restored =
            memory.Protect(static_cast<std::uintptr_t>(done.page_address),
                           static_cast<std::size_t>(kPageSize),
                           Win32ToProjectProtection(done.original_protection));
        if (!restored)
        {
          if (!restore_failed)
          {
            platform_code = restored.error().PlatformCode();
          }
          restore_failed = true;
        }
      }
      if (restore_failed)
      {
        return Fail(ErrorCode::MemoryProtectionRestoreFailed,
                    "rollback of partial page hold failed", platform_code);
      }
      return std::unexpected(changed.error());
    }
    // Verify by query-back: the page must now be writable.
    auto info = memory.Query(static_cast<std::uintptr_t>(span.page_address));
    if (!info || !info->writability())
    {
      // The current span's Protect() succeeded above, so its protection
      // may already have changed even though verification failed: it must
      // be included in the rollback set, not just `held`.
      bool restore_failed = false;
      std::uint32_t platform_code = 0;
      auto rollback_span = [&](const PageProtectionSpan& done) -> void
      {
        auto restored =
            memory.Protect(static_cast<std::uintptr_t>(done.page_address),
                           static_cast<std::size_t>(kPageSize),
                           Win32ToProjectProtection(done.original_protection));
        if (!restored)
        {
          if (!restore_failed)
          {
            platform_code = restored.error().PlatformCode();
          }
          restore_failed = true;
        }
      };
      rollback_span(span);
      for (const auto& done : held) { rollback_span(done); }
      if (restore_failed)
      {
        return Fail(ErrorCode::MemoryProtectionRestoreFailed,
                    "rollback of partial page hold failed", platform_code);
      }
      return Fail(ErrorCode::MemoryProtectionFailed,
                  "page-trap page did not become writable");
    }
    held.push_back(span);
  }
  return Ok();
}

auto RestorePageProtections(MemoryOperations& memory,
                            std::span<const PageProtectionSpan> spans)
    -> Result<void>
{
  for (const auto& span : spans)
  {
    auto changed =
        memory.Protect(static_cast<std::uintptr_t>(span.page_address),
                       static_cast<std::size_t>(kPageSize),
                       Win32ToProjectProtection(span.original_protection));
    if (!changed)
    {
      return Fail(ErrorCode::MemoryProtectionRestoreFailed,
                  "page-trap protection restoration failed",
                  changed.error().PlatformCode());
    }
    auto info = memory.Query(static_cast<std::uintptr_t>(span.page_address));
    if (!info)
    {
      return Fail(ErrorCode::MemoryProtectionRestoreFailed,
                  "page-trap protection query-back failed",
                  info.error().PlatformCode());
    }
    if (ProjectToWin32Protection(info->protection) != span.original_protection)
    {
      return Fail(ErrorCode::MemoryProtectionRestoreFailed,
                  "page-trap protection restoration mismatch");
    }
  }
  return Ok();
}

//==============================================================================
// Page-trap transaction helpers (ADR-0013 §4.6, §5)
//==============================================================================

auto ArmPageTraps(MemoryOperations& memory,
                  std::span<const PageProtectionSpan> spans) -> Result<void>
{
  auto& manager = PageTrap();
  // Register every page first (handler + gate must exist before any trap
  // can occur), then arm every gate, THEN hold every page. Arming before
  // holding matters on multi-page ranges: a thread executing a page held
  // by an earlier Protect() while a later page is still executable must
  // still park and wait for the resolve -- never see a disarmed (0) gate,
  // which the poll stub would spin on forever. (During hold, the armed
  // gate makes early-page faults park; later-page execution simply runs
  // pre-trap bytes until held -- the caller coordinates threads for the
  // commit window itself.) On failure, every record registered by this
  // call is retired.
  for (const auto& span : spans)
  {
    if (auto registered =
            manager.RegisterPage(span.page_address, span.original_protection);
        !registered)
    {
      // Roll back pages already registered in this call.
      for (const auto& done : spans)
      {
        if (done.page_address == span.page_address) { break; }
        (void)manager.RetirePage(done.page_address);
      }
      return std::unexpected(registered.error());
    }
  }
  for (const auto& span : spans)
  {
    (void)manager.SetGateState(span.page_address, kPageTrapArmed);
  }
  if (auto held = HoldPagesReadWrite(memory, spans); !held)
  {
    // A thread may already be parked in the gate (an early page faulted
    // during the hold). Fail the gates so parked threads hit the
    // deterministic failure stub -- never Resolved (we did not restore
    // protection) and never leave them spinning on Armed forever.
    // FailPageTraps retires the records; HoldPagesReadWrite has already
    // rolled back (and, on its own failure, verified) whatever it held.
    (void)FailPageTraps(spans);
    return std::unexpected(held.error());
  }
  return Ok();
}

auto ResolvePageTraps(MemoryOperations& memory,
                      std::span<const PageProtectionSpan> spans) -> Result<void>
{
  auto& manager = PageTrap();
  if (auto restored = RestorePageProtections(memory, spans); !restored)
  {
    for (const auto& span : spans)
    {
      (void)manager.SetGateState(span.page_address, kPageTrapFailed);
    }
    return std::unexpected(restored.error());
  }
  for (const auto& span : spans)
  {
    (void)manager.SetGateState(span.page_address, kPageTrapResolved);
    (void)manager.RetirePage(span.page_address);
  }
  return Ok();
}

auto DisarmPageTraps(std::span<const PageProtectionSpan> spans) noexcept -> bool
{
  auto& manager = PageTrap();
  bool any = false;
  for (const auto& span : spans)
  {
    any = manager.SetGateState(span.page_address, 0) || any;
  }
  return any;
}

auto FailPageTraps(std::span<const PageProtectionSpan> spans) noexcept -> bool
{
  auto& manager = PageTrap();
  bool any = false;
  for (const auto& span : spans)
  {
    any = manager.SetGateState(span.page_address, kPageTrapFailed) || any;
    // Retire so lookup stops claiming the page (the process quarantines
    // the VA independently), but keep the GateData alive until parked
    // threads drain via the epoch+waiter reclamation rule.
    any = manager.RetirePage(span.page_address) || any;
  }
  return any;
}

auto ArmPageTrap(MemoryOperations& memory, std::uint64_t page_address,
                 std::uint64_t original_protection) -> Result<void>
{
  const std::array<PageProtectionSpan, 1> spans{
      PageProtectionSpan{.page_address = page_address,
                         .original_protection = original_protection}};
  return ArmPageTraps(memory, spans);
}

auto ResolvePageTrap(MemoryOperations& memory, std::uint64_t page_address,
                     std::uint64_t original_protection) -> Result<void>
{
  const std::array<PageProtectionSpan, 1> spans{
      PageProtectionSpan{.page_address = page_address,
                         .original_protection = original_protection}};
  return ResolvePageTraps(memory, spans);
}

}  // namespace VeilHook
