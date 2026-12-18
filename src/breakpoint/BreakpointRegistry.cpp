//==============================================================================
// Stage 10-11 breakpoint registry and lifecycle (PRD §6.8, §12 Stages 10-11;
// ADR-0010). Software uses 0xCC traps plus a trampoline; hardware programs
// per-thread debug registers (CurrentThread scope only, no patch/trampoline).
//
// Entry states:
//   Prepared    -- reserved by build(); for software the trampoline is
//                  prepared and the site is unpatched; for hardware no debug
//                  register has been touched.
//   Enabled     -- software: the 0xCC byte is written, verified and published;
//                  hardware: the owning thread's DR slot is programmed and
//                  published.
//   Retired     -- Disable/Remove disarmed the trigger and retired the slot
//                  from handler lookup; ownership is retained until the
//                  handler epoch (and, for software, the trampoline range)
//                  are proven quiescent (RemoveBreakpoint retries
//                  reclamation).
//   Quarantined -- an indeterminate disarm/program/coordination outcome;
//                  ownership is retained and never silently released.
//
// Locking: every public transition holds the registry mutex for its whole
// duration; the mutex is never held across a user callback (callbacks run on
// the faulting thread through the VEH handler). The handler path never
// touches this mutex: it reads the fixed slot array lock-free and brackets
// itself with EnterHandler/LeaveHandler (Stage 7 epoch pattern; the fence
// pairing with Remove is described in EnterHandler and Remove).
//==============================================================================

#include "breakpoint/BreakpointRegistry.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

#include "VeilHook/Breakpoint.hpp"
#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "memory/MemoryOperations.hpp"
#include "synchronization/ThreadCoordinator.hpp"
#include "trampoline/Trampoline.hpp"

namespace VeilHook::detail
{

namespace
{

constexpr auto kInt3Byte = std::uint8_t{0xCC};
// The 0xCC replaces the first byte of one instruction. The trampoline is
// built with minimum_displaced_size = 1, so the relocation planner extends to
// the end of that first instruction.
constexpr auto kSoftBreakpointDisplacedSize = std::size_t{1};
// Maximum simultaneously registered software breakpoints (one slot each).
// The registry is a fixed lock-free array; exceeding it is an explicit
// failure (BreakpointSlotExhausted), never a silent fallback.
constexpr auto kMaxBreakpoints = std::size_t{256};

// Deleter holder for the Stage 9 register bundle (function-pointer deleter,
// mirroring HookRegistry entry ownership; a moved-from entry holds a null
// pointer and the deleter is a no-op).
struct BundleDeleter
{
  void (*fn)(void*) noexcept = nullptr;

  auto operator()(void* pointer) const noexcept -> void
  {
    if (fn != nullptr && pointer != nullptr) { fn(pointer); }
  }
};

struct BreakpointEntry
{
  enum class State : std::uint8_t
  {
    Prepared,
    Enabled,
    Retired,
    Quarantined,
  };

  BreakpointId id = kInvalidBreakpointId;
  State state = State::Prepared;
  std::optional<Trampoline> trampoline;
  // Heap-owned publication record: its address is stable across vector
  // moves/reallocations, so the handler never reads a stale pointer.
  std::unique_ptr<BreakpointSlot> slot;
  std::size_t registry_index = 0;
  std::unique_ptr<void, BundleDeleter> bundle;
  std::size_t instruction_length = 0;

  // Hardware-only fields. The owning-thread handle is kept while enabled and
  // released on disable/remove/reset. `hardware_slot` is the DR0-DR3 index
  // while enabled, -1 when not armed.
  TriggerKind trigger = TriggerKind::Software;
  BreakpointType hardware_type = BreakpointType::Execute;
  std::uint8_t hardware_size = 1;
  HardwareThreadIdentity hardware_owner{};
  std::int8_t hardware_slot = -1;
};

// Writes one byte under an explicit protection guard (change -> write ->
// restore -> flush), mirroring WriteStubBytes in HookRegistry.cpp. The caller
// holds thread coordination for the site range.
auto WriteSiteByte(MemoryOperations& memory, std::uintptr_t address,
                   std::uint8_t value) -> Result<void>
{
  const std::array<std::byte, 1> bytes{std::byte{value}};
  auto changed = memory.ChangeProtection(
      address, bytes.size(), PageProtection::Read | PageProtection::Write);
  if (!changed) { return std::unexpected(changed.error()); }
  auto guard = std::move(*changed);
  auto written = memory.Write(address, bytes);
  if (!written)
  {
    // Best effort: the guard destructor still attempts restoration and
    // records any failure on the backend (MemoryOperations contract).
    return std::unexpected(written.error());
  }
  if (auto restored = guard.restore(); !restored)
  {
    return std::unexpected(restored.error());
  }
  if (auto flushed = memory.FlushInstructionCache(address, bytes.size());
      !flushed)
  {
    return std::unexpected(flushed.error());
  }
  return Ok();
}

// Reads the current first byte at `address` through the memory backend.
auto ReadSiteByte(MemoryOperations& memory, std::uintptr_t address)
    -> Result<std::uint8_t>
{
  std::array<std::byte, 1> bytes{};
  auto read = memory.Read(address, bytes);
  if (!read) { return std::unexpected(read.error()); }
  return static_cast<std::uint8_t>(bytes[0]);
}

// Decodes exactly one instruction at `site`, extending the byte window only
// as the decoder reports truncation (so it never reads past a page boundary
// unnecessarily). Any decoder failure (other than truncation, which extends
// the window up to the x64 maximum) is reported as an unsupported breakpoint
// instruction.
auto DecodeSiteInstruction(MemoryOperations& memory,
                           InstructionDecoder& decoder, std::uintptr_t site)
    -> Result<DecodedInstruction>
{
  std::array<std::byte, kMaxInstructionLength> bytes{};
  std::size_t size = 1;
  auto first = memory.Read(site, std::span<std::byte>(bytes.data(), size));
  if (!first) { return std::unexpected(first.error()); }

  for (;;)
  {
    auto decoded =
        decoder.Decode(std::span<const std::byte>(bytes.data(), size), site);
    if (decoded) { return *decoded; }
    if (decoded.error().Code() != ErrorCode::DecodeTruncated ||
        size >= kMaxInstructionLength)
    {
      return Fail(ErrorCode::BreakpointUnsupportedInstruction,
                  "breakpoint site instruction could not be decoded");
    }
    auto next = memory.Read(site + size, std::span<std::byte>(&bytes[size], 1));
    if (!next) { return std::unexpected(next.error()); }
    ++size;
  }
}

auto LifecycleErrorFor(const void* entry) noexcept -> Error
{
  if (entry == nullptr)
  {
    return Error{ErrorCode::BreakpointNotFound,
                 "no breakpoint is registered for the id"};
  }
  return Error{ErrorCode::BreakpointStateIndeterminate,
               "breakpoint is quarantined after an indeterminate outcome"};
}

}  // namespace

struct BreakpointRegistry::Impl
{
  std::mutex mutex;
  std::array<BreakpointRegistrySlot, kMaxBreakpoints> slots{};
  std::vector<BreakpointEntry> entries;
  // Handler epoch counter: incremented by every VEH invocation that could
  // touch a slot and decremented when the redirect decision is complete.
  mutable std::atomic<std::uint64_t> active_invocations{0};

  // Handler registration state (set by the platform backend).
  mutable std::atomic<void*> handler_handle{nullptr};
  mutable std::atomic<bool> handler_registered{false};

  std::unique_ptr<MemoryOperations> memory_override;
  std::unique_ptr<InstructionDecoder> decoder_override;
  std::unique_ptr<ThreadCoordinator> coordinator_override;
  std::unique_ptr<HardwareBreakpointBackend> hardware_override;

  BreakpointRegistry* owner = nullptr;

  ~Impl()
  {
    for (auto& entry : entries)
    {
      if (entry.hardware_owner.handle != nullptr &&
          hardware_override != nullptr)
      {
        hardware_override->ReleaseThread(entry.hardware_owner);
      }
    }
  }

  Impl() = default;
  Impl(const Impl&) = delete;
  auto operator=(const Impl&) -> Impl& = delete;
  Impl(Impl&&) = delete;
  auto operator=(Impl&&) -> Impl& = delete;

  [[nodiscard]] auto Find(BreakpointId id) noexcept -> BreakpointEntry*
  {
    for (auto& entry : entries)
    {
      if (entry.id == id) { return &entry; }
    }
    return nullptr;
  }

  [[nodiscard]] auto Memory() noexcept -> MemoryOperations&
  {
    if (memory_override == nullptr)
    {
      memory_override = CreatePlatformMemoryOperations();
    }
    return *memory_override;
  }

  [[nodiscard]] auto Decoder() -> Result<InstructionDecoder*>
  {
    if (decoder_override == nullptr)
    {
      auto created = CreatePlatformInstructionDecoder();
      if (!created) { return std::unexpected(created.error()); }
      decoder_override = std::move(*created);
    }
    return decoder_override.get();
  }

  [[nodiscard]] auto Coordinator() noexcept -> ThreadCoordinator&
  {
    if (coordinator_override == nullptr)
    {
      coordinator_override = CreatePlatformThreadCoordinator();
    }
    return *coordinator_override;
  }

  [[nodiscard]] auto Hardware() -> HardwareBreakpointBackend&
  {
    if (hardware_override == nullptr)
    {
      hardware_override = CreatePlatformHardwareBreakpointBackend();
    }
    return *hardware_override;
  }

  auto CollectHardwareProgramLocked(HardwareBreakpointBackend& hardware,
                                    std::uint64_t owner_tid,
                                    const BreakpointEntry* skip,
                                    const BreakpointEntry* candidate,
                                    std::int8_t candidate_slot,
                                    HardwareDebugProgram& program) -> void
  {
    program = HardwareDebugProgram{};
    for (auto& entry : entries)
    {
      if (entry.trigger != TriggerKind::Hardware ||
          entry.state != BreakpointEntry::State::Enabled)
      {
        continue;
      }
      if (&entry == skip) { continue; }
      if (entry.hardware_slot < 0 ||
          entry.hardware_slot >=
              static_cast<std::int8_t>(kHardwareDebugRegisterCount))
      {
        continue;
      }
      if (entry.hardware_owner.handle == nullptr ||
          entry.hardware_owner.thread_id != owner_tid ||
          hardware.IsThreadExited(entry.hardware_owner))
      {
        continue;
      }
      program.slots[static_cast<std::size_t>(
          static_cast<unsigned char>(entry.hardware_slot))] =
          HardwareDebugSlot{.enabled = true,
                            .address = entry.slot->site_address,
                            .type = entry.hardware_type,
                            .size = entry.hardware_size};
    }
    if (candidate != nullptr && candidate_slot >= 0 &&
        candidate_slot < static_cast<std::int8_t>(kHardwareDebugRegisterCount))
    {
      program.slots[static_cast<std::size_t>(
          static_cast<unsigned char>(candidate_slot))] =
          HardwareDebugSlot{.enabled = true,
                            .address = candidate->slot->site_address,
                            .type = candidate->hardware_type,
                            .size = candidate->hardware_size};
    }
  }

  auto ReapExitedHardwareOwnersLocked(HardwareBreakpointBackend& hardware)
      -> void
  {
    // An exited thread's debug registers are gone. Clear the lock-free slot
    // wiring so a later thread-id reuse can neither allocate the stale slot
    // nor match the stale callback; the entry stays Enabled so a following
    // Disable/Remove reports a graceful disarm rather than an unexpected
    // state transition.
    for (auto& entry : entries)
    {
      if (entry.trigger != TriggerKind::Hardware ||
          entry.state != BreakpointEntry::State::Enabled ||
          entry.hardware_owner.handle == nullptr ||
          !hardware.IsThreadExited(entry.hardware_owner))
      {
        continue;
      }
      hardware.ReleaseThread(entry.hardware_owner);
      if (entry.slot != nullptr)
      {
        entry.slot->armed.store(false, std::memory_order_release);
        entry.slot->dispatching.store(false, std::memory_order_release);
        entry.slot->owner_thread_id.store(0, std::memory_order_release);
        entry.slot->hardware_slot.store(-1, std::memory_order_release);
      }
      entry.hardware_slot = -1;
    }
  }

  auto EnableHardwareLocked(BreakpointEntry& entry) -> Result<void>
  {
    auto& hardware = Hardware();
    ReapExitedHardwareOwnersLocked(hardware);
    auto captured = hardware.CaptureCurrentThread();
    if (!captured) { return std::unexpected(captured.error()); }
    HardwareThreadIdentity thread_owner = *captured;

    std::array<bool, kHardwareDebugRegisterCount> used{};
    for (auto& other : entries)
    {
      if (&other == &entry || other.trigger != TriggerKind::Hardware ||
          other.state != BreakpointEntry::State::Enabled)
      {
        continue;
      }
      if (other.hardware_slot < 0 ||
          other.hardware_slot >=
              static_cast<std::int8_t>(kHardwareDebugRegisterCount))
      {
        continue;
      }
      if (other.hardware_owner.handle == nullptr ||
          other.hardware_owner.thread_id != thread_owner.thread_id ||
          hardware.IsThreadExited(other.hardware_owner))
      {
        continue;
      }
      used[static_cast<std::size_t>(
          static_cast<unsigned char>(other.hardware_slot))] = true;
    }

    std::int8_t slot = -1;
    for (std::size_t index = 0; index < used.size(); ++index)
    {
      if (!used[index])
      {
        slot = static_cast<std::int8_t>(index);
        break;
      }
    }
    if (slot < 0)
    {
      hardware.ReleaseThread(thread_owner);
      return Fail(ErrorCode::BreakpointSlotExhausted,
                  "all four hardware debug registers on this thread are in "
                  "use");
    }

    HardwareDebugProgram program{};
    CollectHardwareProgramLocked(hardware, thread_owner.thread_id, nullptr,
                                 &entry, slot, program);

    // Publish the slot wiring before programming DR0-DR7: once
    // SetThreadContext returns, the CPU can raise our single-step exception,
    // and the handler must already recognize the slot.
    entry.hardware_owner = thread_owner;
    entry.hardware_slot = slot;
    entry.slot->owner_thread_id.store(thread_owner.thread_id,
                                      std::memory_order_release);
    entry.slot->hardware_slot.store(slot, std::memory_order_release);
    entry.slot->dispatching.store(true, std::memory_order_release);
    entry.slot->armed.store(true, std::memory_order_release);

    auto programmed = hardware.ProgramThread(thread_owner, program);
    if (!programmed)
    {
      entry.slot->armed.store(false, std::memory_order_release);
      entry.slot->dispatching.store(false, std::memory_order_release);
      entry.slot->hardware_slot.store(-1, std::memory_order_release);
      entry.slot->owner_thread_id.store(0, std::memory_order_release);
      entry.hardware_owner = {};
      entry.hardware_slot = -1;
      hardware.ReleaseThread(thread_owner);
      return std::unexpected(programmed.error());
    }

    entry.state = BreakpointEntry::State::Enabled;
    return Ok();
  }

  auto DisableHardwareLocked(BreakpointEntry& entry) -> Result<void>
  {
    auto& slot = *entry.slot;
    auto& hardware = Hardware();

    // Stop dispatching new callbacks first. A hit that races the debug
    // register clear is still claimed via the armed slot and skips the
    // callback (disable-window semantics).
    slot.dispatching.store(false, std::memory_order_release);

    if (entry.hardware_owner.handle == nullptr)
    {
      slot.armed.store(false, std::memory_order_release);
      slot.owner_thread_id.store(0, std::memory_order_release);
      slot.hardware_slot.store(-1, std::memory_order_release);
      entry.hardware_slot = -1;
      entry.state = BreakpointEntry::State::Prepared;
      return Ok();
    }

    if (hardware.IsThreadExited(entry.hardware_owner))
    {
      // An exited thread no longer has debug registers; reclaim cleanly.
      hardware.ReleaseThread(entry.hardware_owner);
      slot.armed.store(false, std::memory_order_release);
      slot.owner_thread_id.store(0, std::memory_order_release);
      slot.hardware_slot.store(-1, std::memory_order_release);
      entry.hardware_slot = -1;
      entry.state = BreakpointEntry::State::Prepared;
      return Ok();
    }

    HardwareDebugProgram program{};
    CollectHardwareProgramLocked(hardware, entry.hardware_owner.thread_id,
                                 &entry, nullptr, -1, program);
    auto programmed = hardware.ProgramThread(entry.hardware_owner, program);
    if (!programmed)
    {
      entry.state = BreakpointEntry::State::Quarantined;
      return std::unexpected(programmed.error());
    }

    hardware.ReleaseThread(entry.hardware_owner);
    slot.armed.store(false, std::memory_order_release);
    slot.owner_thread_id.store(0, std::memory_order_release);
    slot.hardware_slot.store(-1, std::memory_order_release);
    entry.hardware_slot = -1;
    entry.state = BreakpointEntry::State::Prepared;
    return Ok();
  }

  auto DisableLocked(BreakpointEntry& entry) -> Result<void>
  {
    if (entry.trigger == TriggerKind::Hardware)
    {
      return DisableHardwareLocked(entry);
    }
    auto& memory = Memory();
    const auto site = static_cast<std::uintptr_t>(entry.id);

    // Stop dispatching new callbacks first. Hits that race the restore are
    // still claimed (`armed` stays true) and redirected through the
    // trampoline with the unmodified context.
    entry.slot->dispatching.store(false, std::memory_order_release);

    const InstructionRange site_range{.begin = site, .size = 1};
    auto session = Coordinator().BeginCoordination(
        std::span<const InstructionRange>{&site_range, 1});
    if (!session)
    {
      // No byte change happened: restore the dispatch flag for a retry.
      entry.slot->dispatching.store(true, std::memory_order_release);
      return std::unexpected(session.error());
    }

    auto written = WriteSiteByte(memory, site, entry.slot->original_byte);
    auto verify = ReadSiteByte(memory, site);
    auto released = session->Release();

    if (!written)
    {
      // Decide from the observed byte whether the site is still ours or
      // whether the failure left it indeterminate.
      if (verify && *verify == entry.slot->original_byte)
      {
        entry.slot->armed.store(false, std::memory_order_release);
        if (released)
        {
          entry.state = BreakpointEntry::State::Prepared;
          return std::unexpected(written.error());
        }
      }
      else if (verify && *verify == kInt3Byte && released)
      {
        entry.slot->dispatching.store(true, std::memory_order_release);
        return std::unexpected(written.error());
      }
      entry.state = BreakpointEntry::State::Quarantined;
      return Fail(ErrorCode::BreakpointStateIndeterminate,
                  "breakpoint disarm write outcome is indeterminate");
    }

    if (!verify || *verify != entry.slot->original_byte)
    {
      if (verify && *verify == kInt3Byte && released)
      {
        entry.slot->dispatching.store(true, std::memory_order_release);
        return Fail(ErrorCode::MemoryWriteFailed,
                    "breakpoint disarm verification failed; site still "
                    "armed");
      }
      entry.state = BreakpointEntry::State::Quarantined;
      return Fail(ErrorCode::BreakpointStateIndeterminate,
                  "breakpoint disarm verification failed; state is "
                  "indeterminate");
    }

    // The original byte is back under coordination (no thread is executing
    // at the site), so the exception is no longer ours to claim.
    entry.slot->armed.store(false, std::memory_order_release);
    if (!released)
    {
      entry.state = BreakpointEntry::State::Quarantined;
      return Fail(ErrorCode::BreakpointStateIndeterminate,
                  "thread coordination release failed during disarm; "
                  "state is indeterminate");
    }
    entry.state = BreakpointEntry::State::Prepared;
    return Ok();
  }

  auto BuildHardware(const BreakpointBuildRequest& request,
                     std::unique_ptr<void, BundleDeleter> bundle)
      -> Result<BreakpointId>
  {
    if (!HasCapability(Capability::HardwareBreakpoint))
    {
      return Fail(ErrorCode::BreakpointScopeUnsupported,
                  "hardware breakpoints are not available in this "
                  "configuration");
    }
    if (request.safety == SafetyMode::Unsafe)
    {
      return Fail(ErrorCode::BreakpointScopeUnsupported,
                  "unsafe mode is not supported for hardware breakpoints "
                  "in this stage");
    }
    if (request.thread_scope != ThreadScope::CurrentThread)
    {
      return Fail(ErrorCode::BreakpointScopeUnsupported,
                  "hardware breakpoints support only "
                  "ThreadScope::CurrentThread; process-wide/all-thread scope "
                  "is not implemented");
    }
    if (request.site_address == 0)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint site address is required");
    }
    if (request.register_bundle == nullptr ||
        request.destroy_register_bundle == nullptr)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint register-context bundle has not been "
                  "configured");
    }
    if (request.callback_address == 0)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint callback has not been configured");
    }

    const auto size = request.breakpoint_size;
    if (request.breakpoint_type == BreakpointType::Execute)
    {
      if (size != 1)
      {
        return Fail(ErrorCode::BreakpointInvalid,
                    "hardware execute breakpoints require a 1-byte size");
      }
    }
    else if (size != 1 && size != 2 && size != 4 && size != 8)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "hardware data breakpoints support only 1, 2, 4 or 8 "
                  "byte sizes");
    }
    if (size > 1 && (request.site_address % size) != 0)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "hardware data breakpoint site must be naturally aligned "
                  "to its size");
    }

    if (owner == nullptr || !owner->EnsureHandler())
    {
      return Fail(ErrorCode::BreakpointHandlerConflict,
                  "breakpoint VEH handler could not be registered");
    }

    const auto id = static_cast<BreakpointId>(request.site_address);
    if (Find(id) != nullptr)
    {
      return Fail(ErrorCode::BreakpointAlreadyExists,
                  "a breakpoint already owns this site address in this "
                  "runtime instance");
    }

    std::optional<std::size_t> slot_index;
    for (std::size_t i = 0; i < slots.size(); ++i)
    {
      if (slots[i].state.load(std::memory_order_acquire) ==
          kBreakpointSlotEmpty)
      {
        slot_index = i;
        break;
      }
    }
    if (!slot_index.has_value())
    {
      return Fail(ErrorCode::BreakpointSlotExhausted,
                  "breakpoint registry is full");
    }

    BreakpointEntry entry;
    entry.id = id;
    entry.state = BreakpointEntry::State::Prepared;
    entry.trigger = TriggerKind::Hardware;
    entry.hardware_type = request.breakpoint_type;
    entry.hardware_size = static_cast<std::uint8_t>(size);
    entry.slot = std::make_unique<BreakpointSlot>();
    entry.slot->site_address = request.site_address;
    entry.slot->register_bundle = request.register_bundle;
    entry.slot->callback_address = request.callback_address;
    entry.slot->trigger = TriggerKind::Hardware;
    entry.slot->hardware_type = request.breakpoint_type;
    entry.slot->hardware_size = static_cast<std::uint8_t>(size);
    entry.slot->armed.store(false, std::memory_order_relaxed);
    entry.slot->dispatching.store(false, std::memory_order_relaxed);
    entry.registry_index = *slot_index;
    entry.bundle = std::move(bundle);
    entry.instruction_length = 0;

    entries.insert(
        std::ranges::lower_bound(entries, id, {}, &BreakpointEntry::id),
        std::move(entry));
    const BreakpointEntry* stored = Find(id);
    if (stored == nullptr || stored->slot == nullptr)
    {
      return Fail(ErrorCode::InternalInvariantViolated,
                  "breakpoint entry vanished during build");
    }

    auto& cell = slots[stored->registry_index];
    cell.record.store(stored->slot.get(), std::memory_order_release);
    cell.state.store(kBreakpointSlotLive, std::memory_order_release);
    return id;
  }

  auto Build(const BreakpointBuildRequest& request,
             std::unique_ptr<void, BundleDeleter> bundle)
      -> Result<BreakpointId>
  {
    if (request.trigger == TriggerKind::Hardware)
    {
      return BuildHardware(request, std::move(bundle));
    }
    if (!HasCapability(Capability::SoftwareBreakpoint))
    {
      return Fail(ErrorCode::BreakpointScopeUnsupported,
                  "software breakpoints are not available in this "
                  "configuration");
    }
    if (request.safety == SafetyMode::Unsafe)
    {
      return Fail(ErrorCode::BreakpointScopeUnsupported,
                  "unsafe mode is not supported for software breakpoints "
                  "in this stage");
    }
    if (request.site_address == 0)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint site address is required");
    }
    if (request.register_bundle == nullptr ||
        request.destroy_register_bundle == nullptr)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint register-context bundle has not been "
                  "configured");
    }
    if (request.callback_address == 0)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint callback has not been configured");
    }

    // The VEH handler must exist before any 0xCC byte can be armed.
    // Registration is idempotent and serialized by the registry mutex.
    if (owner == nullptr || !owner->EnsureHandler())
    {
      return Fail(ErrorCode::BreakpointHandlerConflict,
                  "software breakpoint VEH handler could not be registered");
    }

    const auto id = static_cast<BreakpointId>(request.site_address);

    // Atomic reservation: exactly one build wins per site per runtime
    // instance, even while the winner is only Prepared or Disabled.
    if (Find(id) != nullptr)
    {
      return Fail(ErrorCode::BreakpointAlreadyExists,
                  "a breakpoint already owns this site address in this "
                  "runtime instance");
    }

    auto& memory = Memory();
    auto decoder = Decoder();
    if (!decoder) { return std::unexpected(decoder.error()); }
    InstructionDecoder& decoder_ref = **decoder;

    auto first_byte = ReadSiteByte(memory, request.site_address);
    if (!first_byte) { return std::unexpected(first_byte.error()); }
    if (*first_byte == kInt3Byte)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint site already contains a 0xCC byte");
    }

    auto decoded =
        DecodeSiteInstruction(memory, decoder_ref, request.site_address);
    if (!decoded) { return std::unexpected(decoded.error()); }
    if (!decoded->supported)
    {
      return Fail(ErrorCode::BreakpointUnsupportedInstruction,
                  "breakpoint site instruction is not supported");
    }
    if (decoded->branch.kind != BranchKind::None)
    {
      return Fail(ErrorCode::BreakpointUnsupportedInstruction,
                  "breakpoint site is a control-transfer instruction; the "
                  "trampoline executes only straight-line relocated code "
                  "(ADR-0010 §2)");
    }
    const auto instruction_length = std::size_t{decoded->length};
    const auto site_end = request.site_address + instruction_length;

    // Overlap with existing breakpoints' displaced ranges in either
    // direction (a 0xCC byte must never sit inside another site's
    // relocated instruction).
    for (const auto& existing : entries)
    {
      if (existing.trigger != TriggerKind::Software) { continue; }
      const auto other_begin = static_cast<std::uintptr_t>(existing.id);
      const auto other_end = other_begin + existing.instruction_length;
      if (request.site_address < other_end && other_begin < site_end)
      {
        return Fail(ErrorCode::BreakpointAlreadyExists,
                    "breakpoint site overlaps another breakpoint's "
                    "displaced range");
      }
    }

    // Find a free lock-free slot cell.
    std::optional<std::size_t> slot_index;
    for (std::size_t i = 0; i < slots.size(); ++i)
    {
      if (slots[i].state.load(std::memory_order_acquire) ==
          kBreakpointSlotEmpty)
      {
        slot_index = i;
        break;
      }
    }
    if (!slot_index.has_value())
    {
      return Fail(ErrorCode::BreakpointSlotExhausted,
                  "software breakpoint registry is full");
    }

    // Build the one-instruction trampoline. Never modifies the site.
    auto trampoline = CreatePlatformTrampoline(
        decoder_ref, memory,
        TrampolineRequest{
            .target_address = request.site_address,
            .minimum_displaced_size = kSoftBreakpointDisplacedSize});
    if (!trampoline)
    {
      const auto code = trampoline.error().Code();
      if (code == ErrorCode::RelocationUnsupportedPattern ||
          code == ErrorCode::UnsupportedInstruction)
      {
        return Fail(ErrorCode::BreakpointUnsupportedInstruction,
                    "breakpoint site instruction cannot be relocated");
      }
      return std::unexpected(trampoline.error());
    }
    if (trampoline->displaced_size() != instruction_length)
    {
      return Fail(ErrorCode::InternalInvariantViolated,
                  "trampoline displaced size does not match the decoded "
                  "instruction length");
    }

    BreakpointEntry entry;
    entry.id = id;
    entry.state = BreakpointEntry::State::Prepared;
    entry.trampoline.emplace(std::move(*trampoline));
    entry.slot = std::make_unique<BreakpointSlot>();
    // The Stage 9 control block records the trampoline entry for diagnostics
    // and any future call-original path (the breakpoint handler does not use
    // it: the slot carries its own copy).
    static_cast<RegisterHookBundleBase*>(request.register_bundle)
        ->control.trampoline_entry = entry.trampoline->address();
    entry.slot->site_address = request.site_address;
    entry.slot->trampoline_entry = entry.trampoline->address();
    entry.slot->register_bundle = request.register_bundle;
    entry.slot->callback_address = request.callback_address;
    entry.slot->original_byte = *first_byte;
    entry.slot->armed.store(false, std::memory_order_relaxed);
    entry.slot->dispatching.store(false, std::memory_order_relaxed);
    entry.registry_index = *slot_index;
    entry.bundle = std::move(bundle);
    entry.instruction_length = instruction_length;

    // Publish the slot cell after the entry is in the vector: the
    // heap-owned slot address is stable across vector moves.
    entries.insert(
        std::ranges::lower_bound(entries, id, {}, &BreakpointEntry::id),
        std::move(entry));
    const BreakpointEntry* stored = Find(id);
    if (stored == nullptr || stored->slot == nullptr)
    {
      return Fail(ErrorCode::InternalInvariantViolated,
                  "breakpoint entry vanished during build");
    }

    auto& cell = slots[stored->registry_index];
    cell.record.store(stored->slot.get(), std::memory_order_release);
    cell.state.store(kBreakpointSlotLive, std::memory_order_release);
    return id;
  }

  auto Enable(BreakpointId id) -> Result<void>
  {
    if (id == kInvalidBreakpointId)
    {
      return Fail(ErrorCode::BreakpointInvalid, "breakpoint id is invalid");
    }
    auto* entry = Find(id);
    if (entry == nullptr)
    {
      return std::unexpected(LifecycleErrorFor(nullptr));
    }
    if (entry->state == BreakpointEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }
    if (entry->state == BreakpointEntry::State::Retired)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint is pending removal");
    }
    if (entry->state == BreakpointEntry::State::Enabled)
    {
      return Fail(ErrorCode::BreakpointAlreadyEnabled,
                  "breakpoint is already enabled");
    }
    if (entry->trigger == TriggerKind::Hardware)
    {
      return EnableHardwareLocked(*entry);
    }

    auto& memory = Memory();
    const auto site = static_cast<std::uintptr_t>(entry->id);

    // The site must still hold the captured original byte; refuse rather
    // than clobber unknown foreign state.
    auto current = ReadSiteByte(memory, site);
    if (!current) { return std::unexpected(current.error()); }
    if (*current != entry->slot->original_byte)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint site byte no longer matches the captured "
                  "original byte; refusing to arm");
    }
    auto info = memory.Query(site);
    if (!info) { return std::unexpected(info.error()); }
    if (!info->executability())
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint site is not committed executable memory");
    }

    const InstructionRange site_range{.begin = site, .size = 1};
    auto session = Coordinator().BeginCoordination(
        std::span<const InstructionRange>{&site_range, 1});
    if (!session) { return std::unexpected(session.error()); }

    auto written = WriteSiteByte(memory, site, kInt3Byte);
    auto verify = ReadSiteByte(memory, site);
    if (!written)
    {
      auto released = session->Release();
      if (verify && *verify == entry->slot->original_byte && released)
      {
        return std::unexpected(written.error());
      }
      entry->state = BreakpointEntry::State::Quarantined;
      return Fail(ErrorCode::BreakpointStateIndeterminate,
                  "breakpoint arm write outcome is indeterminate; the site "
                  "may hold 0xCC");
    }
    if (!verify || *verify != kInt3Byte)
    {
      auto released = session->Release();
      if (verify && *verify == entry->slot->original_byte && released)
      {
        return Fail(ErrorCode::MemoryWriteFailed,
                    "breakpoint arm byte did not verify");
      }
      entry->state = BreakpointEntry::State::Quarantined;
      return Fail(ErrorCode::BreakpointStateIndeterminate,
                  "breakpoint arm verification failed; state is "
                  "indeterminate");
    }

    // Publish the dispatch flags before releasing coordination: any thread
    // resumed onto the 0xCC must find the slot claimable.
    entry->slot->dispatching.store(true, std::memory_order_release);
    entry->slot->armed.store(true, std::memory_order_release);

    auto released = session->Release();
    if (!released)
    {
      entry->state = BreakpointEntry::State::Quarantined;
      return Fail(ErrorCode::BreakpointStateIndeterminate,
                  "thread coordination release failed after arming; state "
                  "is indeterminate");
    }
    entry->state = BreakpointEntry::State::Enabled;
    return Ok();
  }

  auto Disable(BreakpointId id) -> Result<void>
  {
    if (id == kInvalidBreakpointId)
    {
      return Fail(ErrorCode::BreakpointInvalid, "breakpoint id is invalid");
    }
    auto* entry = Find(id);
    if (entry == nullptr)
    {
      return std::unexpected(LifecycleErrorFor(nullptr));
    }
    if (entry->state == BreakpointEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }
    if (entry->state == BreakpointEntry::State::Retired)
    {
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint is pending removal");
    }
    if (entry->state != BreakpointEntry::State::Enabled)
    {
      return Fail(ErrorCode::BreakpointNotEnabled, "breakpoint is not enabled");
    }
    return DisableLocked(*entry);
  }

  auto Remove(BreakpointId id) -> Result<void>
  {
    if (id == kInvalidBreakpointId)
    {
      return Fail(ErrorCode::BreakpointInvalid, "breakpoint id is invalid");
    }
    auto* entry = Find(id);
    if (entry == nullptr)
    {
      return std::unexpected(LifecycleErrorFor(nullptr));
    }
    if (entry->state == BreakpointEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }

    if (entry->state == BreakpointEntry::State::Enabled)
    {
      auto disabled = DisableLocked(*entry);
      if (!disabled) { return disabled; }
      entry = Find(id);
      if (entry == nullptr)
      {
        return Fail(ErrorCode::BreakpointNotFound,
                    "breakpoint vanished during removal");
      }
    }

    if (entry->state == BreakpointEntry::State::Prepared)
    {
      // Retire from handler lookup first. A handler that already matched
      // this slot completes against the still-allocated entry; the fence
      // pairing below decides whether any such invocation is in flight.
      auto& cell = slots[entry->registry_index];
      cell.state.store(kBreakpointSlotRetired, std::memory_order_release);
      cell.record.store(nullptr, std::memory_order_release);
      entry->state = BreakpointEntry::State::Retired;
    }

    if (entry->state != BreakpointEntry::State::Retired)
    {
      return Fail(ErrorCode::InternalInvariantViolated,
                  "unexpected breakpoint state during removal");
    }

    // Dekker fence pairing with EnterHandler: either this load observes the
    // handler's increment (and reclamation defers), or the handler's Lookup
    // observes the Retired state above and cannot match the slot.
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (active_invocations.load(std::memory_order_acquire) != 0)
    {
      return Fail(ErrorCode::ReclamationDeferred,
                  "breakpoint handler still in flight; retry "
                  "RemoveBreakpoint after in-flight hits drain");
    }

    // Handler epoch is quiescent, but a thread redirected by an earlier hit
    // may still be executing the relocated instruction inside the trampoline.
    // Coordinate the trampoline range so reclamation can never free code
    // under a running thread.
    if (entry->trampoline.has_value() && entry->trampoline->size() != 0)
    {
      const InstructionRange trampoline_range{
          .begin = static_cast<std::uint64_t>(entry->trampoline->address()),
          .size = entry->trampoline->size()};
      auto session = Coordinator().BeginCoordination(
          std::span<const InstructionRange>{&trampoline_range, 1});
      if (!session)
      {
        return Fail(ErrorCode::ReclamationDeferred,
                    "breakpoint trampoline may still be executing; "
                    "reclamation deferred");
      }
      auto released = session->Release();
      if (!released)
      {
        return Fail(ErrorCode::ReclamationDeferred,
                    "could not prove breakpoint trampoline quiescence; "
                    "reclamation deferred");
      }
    }

    // Reclaim: release the trampoline allocation, the Stage 9 bundle and the
    // slot record, returning the cell to Empty.
    const auto registry_index = entry->registry_index;
    const auto position = std::ranges::find(entries, id, &BreakpointEntry::id);
    if (position != entries.end()) { entries.erase(position); }
    auto& cell = slots[registry_index];
    cell.record.store(nullptr, std::memory_order_release);
    cell.state.store(kBreakpointSlotEmpty, std::memory_order_release);
    return Ok();
  }

  [[nodiscard]] auto Lookup(std::uintptr_t address) const noexcept
      -> BreakpointSlot*
  {
    for (const auto& slot : slots)
    {
      if (slot.state.load(std::memory_order_acquire) != kBreakpointSlotLive)
      {
        continue;
      }
      BreakpointSlot* record =
          slot.record.load(std::memory_order_acquire);  // NOLINT
      if (record != nullptr && record->trigger == TriggerKind::Software &&
          record->site_address == address)
      {
        return record;
      }
    }
    return nullptr;
  }

  [[nodiscard]] auto LookupHardware(
      std::uint64_t thread_id, std::uint64_t dr6,
      std::span<BreakpointSlot*> matches) const noexcept -> std::size_t
  {
    std::size_t count = 0;
    for (const auto& cell : slots)
    {
      if (cell.state.load(std::memory_order_acquire) != kBreakpointSlotLive)
      {
        continue;
      }
      BreakpointSlot* record =
          cell.record.load(std::memory_order_acquire);  // NOLINT
      if (record == nullptr || record->trigger != TriggerKind::Hardware ||
          !record->armed.load(std::memory_order_acquire))
      {
        continue;
      }
      if (record->owner_thread_id.load(std::memory_order_acquire) != thread_id)
      {
        continue;
      }
      const auto debug_slot =
          record->hardware_slot.load(std::memory_order_acquire);
      if (debug_slot < 0 ||
          debug_slot >= static_cast<std::int8_t>(kHardwareDebugRegisterCount))
      {
        continue;
      }
      if ((dr6 & (std::uint64_t{1} << debug_slot)) == 0) { continue; }
      if (count < matches.size()) { matches[count] = record; }
      ++count;
    }
    return count;
  }

  auto BuildHardwareProgram(std::uint64_t thread_id,
                            HardwareDebugProgram& program) const noexcept
      -> void
  {
    program = HardwareDebugProgram{};
    for (const auto& cell : slots)
    {
      if (cell.state.load(std::memory_order_acquire) != kBreakpointSlotLive)
      {
        continue;
      }
      const BreakpointSlot* record =
          cell.record.load(std::memory_order_acquire);  // NOLINT
      if (record == nullptr || record->trigger != TriggerKind::Hardware ||
          !record->armed.load(std::memory_order_acquire) ||
          !record->dispatching.load(std::memory_order_acquire))
      {
        continue;
      }
      if (record->owner_thread_id.load(std::memory_order_acquire) != thread_id)
      {
        continue;
      }
      const auto debug_slot =
          record->hardware_slot.load(std::memory_order_acquire);
      if (debug_slot < 0 ||
          debug_slot >= static_cast<std::int8_t>(kHardwareDebugRegisterCount))
      {
        continue;
      }
      program.slots[static_cast<std::size_t>(static_cast<unsigned char>(
          debug_slot))] = HardwareDebugSlot{.enabled = true,
                                            .address = record->site_address,
                                            .type = record->hardware_type,
                                            .size = record->hardware_size};
    }
  }

  auto EnterHandler() const noexcept -> void
  {
    active_invocations.fetch_add(1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_seq_cst);
  }

  auto LeaveHandler() const noexcept -> void
  { active_invocations.fetch_sub(1, std::memory_order_release); }
};

namespace
{

template <typename Fn>
auto Guarded(Fn&& fn) -> decltype(fn())
{
  try
  {
    return fn();
  }
  catch (...)
  {
    if constexpr (std::is_void_v<decltype(fn())>) { return; }
    else
    {
      return std::unexpected(
          Error{ErrorCode::InternalInvariantViolated,
                "breakpoint registry operation could not allocate state"});
    }
  }
}

}  // namespace

BreakpointRegistry::BreakpointRegistry() : impl_(std::make_unique<Impl>())
{ impl_->owner = this; }

BreakpointRegistry::~BreakpointRegistry() = default;

auto BreakpointRegistry::Build(const BreakpointBuildRequest& request) noexcept
    -> Result<BreakpointId>
{
  return Guarded(
      [&]() -> Result<BreakpointId>
      {
        if (request.register_bundle != nullptr &&
            request.destroy_register_bundle == nullptr)
        {
          return Fail(ErrorCode::BreakpointInvalid,
                      "breakpoint register-context bundle has no deleter");
        }
        // Ownership of the bundle is taken at entry: every failure path below
        // (including an allocation exception) destroys it exactly once, and
        // BreakpointBuilder unconditionally relinquishes its pointer.
        auto owned = std::unique_ptr<void, BundleDeleter>{
            request.register_bundle,
            BundleDeleter{request.destroy_register_bundle}};
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Build(request, std::move(owned));
      });
}

auto BreakpointRegistry::Enable(BreakpointId id) noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Enable(id);
      });
}

auto BreakpointRegistry::Disable(BreakpointId id) noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Disable(id);
      });
}

auto BreakpointRegistry::Remove(BreakpointId id) noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Remove(id);
      });
}

auto BreakpointRegistry::Lookup(std::uintptr_t address) const noexcept
    -> BreakpointSlot*
{ return impl_->Lookup(address); }

auto BreakpointRegistry::LookupHardware(
    std::uint64_t thread_id, std::uint64_t dr6,
    std::span<BreakpointSlot*> matches) const noexcept -> std::size_t
{ return impl_->LookupHardware(thread_id, dr6, matches); }

auto BreakpointRegistry::BuildHardwareProgram(
    std::uint64_t thread_id, HardwareDebugProgram& program) const noexcept
    -> void
{ impl_->BuildHardwareProgram(thread_id, program); }

auto BreakpointRegistry::EnterHandler() const noexcept -> void
{ impl_->EnterHandler(); }

auto BreakpointRegistry::LeaveHandler() const noexcept -> void
{ impl_->LeaveHandler(); }

auto BreakpointRegistry::handler_registered() const noexcept -> bool
{ return impl_->handler_registered.load(std::memory_order_acquire); }

auto BreakpointRegistry::HandlerHandle() const noexcept -> void*
{ return impl_->handler_handle.load(std::memory_order_acquire); }

auto BreakpointRegistry::SetHandlerRegistered(void* handle) const noexcept
    -> void
{
  impl_->handler_handle.store(handle, std::memory_order_release);
  impl_->handler_registered.store(handle != nullptr, std::memory_order_release);
}

auto BreakpointRegistry::EnsureHandler() noexcept -> bool
{
  if (impl_->handler_registered.load(std::memory_order_acquire))
  {
    return true;
  }
  return RegisterSoftwareBreakpointHandler(*this);
}

void BreakpointRegistry::SetBackendsForTesting(
    std::unique_ptr<MemoryOperations> memory,
    std::unique_ptr<InstructionDecoder> decoder,
    std::unique_ptr<ThreadCoordinator> coordinator)
{
  const std::scoped_lock seam_lock(impl_->mutex);
  impl_->memory_override = std::move(memory);
  impl_->decoder_override = std::move(decoder);
  impl_->coordinator_override = std::move(coordinator);
}

void BreakpointRegistry::SetHardwareBackendForTesting(
    std::unique_ptr<HardwareBreakpointBackend> backend)
{
  const std::scoped_lock seam_lock(impl_->mutex);
  impl_->hardware_override = std::move(backend);
}

void BreakpointRegistry::ResetForTesting() noexcept
{
  Guarded(
      [&]() -> void
      {
        const std::scoped_lock seam_lock(impl_->mutex);
        if (impl_->hardware_override != nullptr)
        {
          for (auto& entry : impl_->entries)
          {
            if (entry.hardware_owner.handle != nullptr)
            {
              impl_->hardware_override->ReleaseThread(entry.hardware_owner);
            }
          }
        }
        impl_->entries.clear();
        for (auto& cell : impl_->slots)
        {
          cell.record.store(nullptr, std::memory_order_release);
          cell.state.store(kBreakpointSlotEmpty, std::memory_order_release);
        }
        impl_->memory_override.reset();
        impl_->decoder_override.reset();
        impl_->coordinator_override.reset();
        impl_->hardware_override.reset();
      });
}

auto BreakpointRegistryInstance() noexcept -> BreakpointRegistry&
{
  // Leaked function-local singleton: never destroyed, so the VEH handler
  // never points into freed code (ADR-0010 §4, Stage 7 pattern).
  static auto* const instance = new BreakpointRegistry();  // NOLINT
  return *instance;
}

}  // namespace VeilHook::detail

namespace VeilHook
{

VEILHOOK_API auto EnableBreakpoint(BreakpointId id) noexcept -> Result<void>
{ return detail::BreakpointRegistryInstance().Enable(id); }

VEILHOOK_API auto DisableBreakpoint(BreakpointId id) noexcept -> Result<void>
{ return detail::BreakpointRegistryInstance().Disable(id); }

VEILHOOK_API auto RemoveBreakpoint(BreakpointId id) noexcept -> Result<void>
{ return detail::BreakpointRegistryInstance().Remove(id); }

namespace detail
{

VEILHOOK_API auto BuildBreakpoint(BreakpointBuildRequest request) noexcept
    -> Result<BreakpointId>
{ return BreakpointRegistryInstance().Build(request); }

}  // namespace detail

}  // namespace VeilHook
