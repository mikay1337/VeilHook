//==============================================================================
// Stage 10 software-breakpoint registry and lifecycle (PRD §6.8, §12 Stage
// 10; ADR-0010).
//
// Entry states:
//   Prepared    -- reserved by build(); trampoline prepared; site unpatched.
//   Enabled     -- the 0xCC byte is written, verified and published.
//   Retired     -- Disable/Remove restored the original byte and retired the
//                  slot from handler lookup; ownership is retained until the
//                  handler epoch and trampoline range are proven quiescent
//                  (RemoveBreakpoint retries reclamation).
//   Quarantined -- an indeterminate byte-write/coordination outcome;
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

  BreakpointRegistry* owner = nullptr;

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

  auto DisableLocked(BreakpointEntry& entry) -> Result<void>
  {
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

  auto Build(const BreakpointBuildRequest& request,
             std::unique_ptr<void, BundleDeleter> bundle)
      -> Result<BreakpointId>
  {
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
      if (record != nullptr && record->site_address == address)
      {
        return record;
      }
    }
    return nullptr;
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

void BreakpointRegistry::ResetForTesting() noexcept
{
  Guarded(
      [&]() -> void
      {
        const std::scoped_lock seam_lock(impl_->mutex);
        impl_->entries.clear();
        for (auto& cell : impl_->slots)
        {
          cell.record.store(nullptr, std::memory_order_release);
          cell.state.store(kBreakpointSlotEmpty, std::memory_order_release);
        }
        impl_->memory_override.reset();
        impl_->decoder_override.reset();
        impl_->coordinator_override.reset();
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
