//==============================================================================
// Stage 5 hook registry and lifecycle (PRD §6.7, §8; ADR-0005, ADR-0008,
// ADR-0012).
//
// Build prepares everything (trampoline, detached detour stub, patch plan)
// and atomically reserves the HookId without touching the target. Enable
// and disable run the Stage 4 transactions; publication happens only in
// the transaction's Publish step. Verified rollback releases the
// reservation; an indeterminate outcome quarantines the entry.
//
// Locking: every public transition holds the registry mutex for its whole
// duration (ADR-0012: concurrent lifecycle calls for one hook serialize;
// only one build/enable transaction may own an address). Internal helpers
// that assume the lock is held are named *Locked and never re-lock. Remove
// of an enabled hook runs the disable transaction inline instead of calling
// the public Disable (which would re-lock).
//
// Noexcept facade (mirrors MemoryOperations::ChangeProtection): HookRegistry
// methods are noexcept; Impl bodies may allocate (vectors, pairs) and are
// wrapped by try/catch(...) converting resource exhaustion into
// InternalInvariantViolated. Early cleanup relies on Allocation/Trampoline/
// ProtectionGuard destructors, which record release failures on the backend;
// GetOriginal/Enable/Disable/Remove allocate nothing beyond these guards on
// the success path, so a caught failure cannot leave a half-registered entry.
//==============================================================================

#include "hook/HookRegistry.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "instruction/relocation/Relocation.hpp"
#include "memory/MemoryOperations.hpp"

namespace VeilHook::detail
{

namespace
{

constexpr auto kColdPatchJumpSize = std::size_t{5};
constexpr auto kStubAlignment = std::size_t{16};

auto FitsRel32(std::uint64_t from_end, std::uint64_t target) noexcept -> bool
{
  const auto delta = target - from_end;
  return delta <= static_cast<std::uint64_t>(kX64MaxRel32Displacement) ||
         delta >= kX64MinRel32AsUnsigned;
}

auto SaturatingSub(std::uint64_t lhs, std::uint64_t rhs) noexcept
    -> std::uint64_t
{ return lhs < rhs ? 0 : lhs - rhs; }

auto SaturatingAddSigned(std::uint64_t base, std::int64_t delta) noexcept
    -> std::uint64_t
{
  if (delta >= 0)
  {
    return (base > std::numeric_limits<std::uint64_t>::max() -
                       static_cast<std::uint64_t>(delta))
               ? std::numeric_limits<std::uint64_t>::max()
               : base + static_cast<std::uint64_t>(delta);
  }
  const auto magnitude =
      static_cast<std::uint64_t>(-(delta + 1)) + std::uint64_t{1};
  return SaturatingSub(base, magnitude);
}

// Builds the detached detour stub: an absolute jump to the callback. The
// stub lives in near memory so the target's rel32 patch jump can reach it;
// the callback itself may be anywhere. Layout (MSVC x64 ABI):
//   mov rax, imm64     ; 48 B8 <callback address>
//   jmp rax            ; FF E0
// The patch is a jmp, so the callback observes the same stack and register
// state the original function would have seen, apart from rax (clobbered
// by the stub's mov). Stage 6 removes even that clobber.
//
// Cleanup on every error path is RAII: Allocation/ProtectionGuard destructors
// record release failures on the backend (MemoryOperations). An allocation
// failure here cannot leak silently -- the backend records it.
auto BuildDetourStub(MemoryOperations& memory, std::uint64_t target_address,
                     std::uintptr_t callback_address)
    -> Result<std::pair<Allocation, std::uintptr_t>>
{
  constexpr std::array<std::byte, 12> kStubTemplate{
      std::byte{0x48}, std::byte{0xB8}, std::byte{0},    std::byte{0},
      std::byte{0},    std::byte{0},    std::byte{0},    std::byte{0},
      std::byte{0},    std::byte{0},    std::byte{0xFF}, std::byte{0xE0}};

  if (callback_address == 0)
  {
    return Fail(ErrorCode::RelocationFailed,
                "detour callback address is required");
  }

  const auto patch_base = target_address + kColdPatchJumpSize;
  const auto low =
      std::max(SaturatingAddSigned(patch_base, kX64MinRel32Displacement),
               std::uint64_t{0x10000});
  auto high = SaturatingAddSigned(patch_base, kX64MaxRel32Displacement);
  high = std::min(high, std::numeric_limits<std::uint64_t>::max() - 1);
  if (low > high)
  {
    return Fail(ErrorCode::MemoryNearAllocationFailed,
                "no detour stub address satisfies rel32 reachability");
  }

  NearAllocationRequest request{};
  request.anchor = static_cast<std::uintptr_t>(target_address);
  request.lowest_address = static_cast<std::uintptr_t>(low);
  request.highest_address_exclusive = static_cast<std::uintptr_t>(high + 1);
  request.size = kStubTemplate.size();
  request.alignment = kStubAlignment;

  auto allocated = memory.AllocateNear(request);
  if (!allocated) { return std::unexpected(allocated.error()); }
  auto allocation = std::move(*allocated);
  const auto stub_address = static_cast<std::uint64_t>(allocation.address());
  if (stub_address == 0 || !FitsRel32(patch_base, stub_address) ||
      allocation.size() < kStubTemplate.size())
  {
    return Fail(ErrorCode::MemoryNearAllocationFailed,
                "detour stub is outside the rel32 reachable range");
  }

  std::array<std::byte, 12> stub = kStubTemplate;
  std::memcpy(stub.data() + 2, &callback_address, sizeof(callback_address));

  auto changed =
      memory.ChangeProtection(allocation.address(), stub.size(),
                              PageProtection::Read | PageProtection::Write);
  if (!changed) { return std::unexpected(changed.error()); }
  auto guard = std::move(*changed);
  auto written = memory.Write(allocation.address(), stub);
  if (!written) { return std::unexpected(written.error()); }
  if (auto restored = guard.restore(); !restored)
  {
    return std::unexpected(restored.error());
  }
  if (auto flushed =
          memory.FlushInstructionCache(allocation.address(), stub.size());
      !flushed)
  {
    return std::unexpected(flushed.error());
  }
  const auto entry_address = allocation.address();
  return std::pair<Allocation, std::uintptr_t>{std::move(allocation),
                                               entry_address};
}

// Retargets the Stage 4 plan's replacement jump (built against the
// trampoline) at the detour stub, which then jumps to the callback.
auto RetargetPlanToStub(PatchPlan& plan, std::uintptr_t stub_address)
    -> Result<void>
{
  if (stub_address == 0)
  {
    return Fail(ErrorCode::RelocationFailed, "detour stub address is zero");
  }
  const auto from_end = plan.target_address + kColdPatchJumpSize;
  const auto stub = static_cast<std::uint64_t>(stub_address);
  if (!FitsRel32(from_end, stub))
  {
    return Fail(ErrorCode::RelocationOutOfRange,
                "detour stub is not reachable by a rel32 coldpatch jump");
  }
  // FitsRel32 already proved the displacement fits int32; copy only the
  // 4 displacement bytes of the 5-byte jump (beyond the 0xE9 opcode).
  const auto displacement = static_cast<std::int32_t>(stub - from_end);
  plan.replacement_bytes.assign(kColdPatchJumpSize, std::byte{0});
  plan.replacement_bytes[0] = std::byte{0xE9};
  std::memcpy(plan.replacement_bytes.data() + 1, &displacement,
              sizeof(displacement));
  plan.trampoline_address = stub;
  return Ok();
}

auto LifecycleErrorFor(const HookEntry* entry) noexcept -> Error
{
  if (entry == nullptr)
  {
    return Error{ErrorCode::HookNotFound, "no hook is registered for the id"};
  }
  return Error{ErrorCode::HookInvalid,
               "hook is quarantined after an indeterminate outcome"};
}

// Runs the disable transaction for an enabled entry. Caller holds the
// registry lock. On a committed unpatch the entry is Prepared (the sink
// runs in the transaction's Publish step); a verified rollback leaves it
// Enabled with the caller's error; an indeterminate outcome quarantines.
auto DisableLocked(HookEntry& entry, MemoryOperations& memory,
                   ThreadCoordinator& coordinator) -> Result<void>
{
  const PublicationSink unpublish = [&]() -> Result<void>
  {
    entry.state = HookEntry::State::Prepared;
    return Ok();
  };
  auto result =
      ExecuteDisableTransaction(memory, &coordinator, entry.plan, unpublish);
  if (!result) { return std::unexpected(result.error()); }
  if (result->outcome == PatchOutcome::Committed)
  {
    // Disable success is reported with the RolledBack terminal phase and
    // an empty error (PatchTransaction.cpp). Committed cannot occur for a
    // disable, but treat it as success defensively.
    return Ok();
  }
  if (result->outcome == PatchOutcome::Indeterminate)
  {
    entry.state = HookEntry::State::Quarantined;
    return std::unexpected(result->error);
  }
  // RolledBack: either a committed unpatch (empty error) or a genuine
  // rollback that restored the patched bytes (error set, still Enabled).
  if (result->error.IsOk())
  {
    entry.state = HookEntry::State::Prepared;
    return Ok();
  }
  return std::unexpected(result->error);
}

}  // namespace

struct HookRegistry::Impl
{
  std::mutex mutex;
  // Sorted by HookId for deterministic batch order (ADR-0012 §4).
  std::vector<HookEntry> entries;

  std::unique_ptr<MemoryOperations> memory_override;
  std::unique_ptr<InstructionDecoder> decoder_override;
  std::unique_ptr<ThreadCoordinator> coordinator_override;

  [[nodiscard]] auto Find(HookId id) -> HookEntry*
  {
    for (auto& entry : entries)
    {
      if (entry.id == id) { return &entry; }
    }
    return nullptr;
  }

  [[nodiscard]] auto Find(HookId id) const -> const HookEntry*
  {
    for (const auto& entry : entries)
    {
      if (entry.id == id) { return &entry; }
    }
    return nullptr;
  }

  auto Erase(HookId id) -> void
  {
    std::erase_if(entries, [id](const HookEntry& entry) -> bool
                  { return entry.id == id; });
  }

  auto Memory() -> MemoryOperations&
  {
    if (memory_override == nullptr)
    {
      memory_override = CreatePlatformMemoryOperations();
    }
    return *memory_override;
  }

  auto Decoder() -> Result<InstructionDecoder*>
  {
    if (decoder_override == nullptr)
    {
      auto created = CreatePlatformInstructionDecoder();
      if (!created) { return std::unexpected(created.error()); }
      decoder_override = std::move(*created);
    }
    return decoder_override.get();
  }

  auto Coordinator() -> ThreadCoordinator&
  {
    if (coordinator_override == nullptr)
    {
      coordinator_override = CreatePlatformThreadCoordinator();
    }
    return *coordinator_override;
  }

  auto Build(const HookBuildRequest& request) -> Result<HookId>
  {
    if (!HasCapability(Capability::FunctionHook))
    {
      return Fail(ErrorCode::UnsupportedCapability,
                  "function hooking is not available in this configuration");
    }
    if (request.safety == SafetyMode::Unsafe)
    {
      return Fail(ErrorCode::UnsupportedCapability,
                  "unsafe mode is not part of the stage 5 documented subset");
    }
    if (request.patch == PatchKind::Hotpatch)
    {
      return Fail(ErrorCode::PatchLayoutNotHotpatchable,
                  "hotpatch layout is not proven in this stage (stage 7)");
    }
    if (request.redirect != RedirectKind::InlineJump)
    {
      return Fail(ErrorCode::PatchStrategyUnavailable,
                  "unsupported redirect strategy in this stage");
    }
    if (request.target_address == 0)
    {
      return Fail(ErrorCode::SourceNull, "hook source address is required");
    }
    if (request.callback_address == 0)
    {
      return Fail(ErrorCode::NotConfigured,
                  "hook target callback has not been configured");
    }

    const auto id = static_cast<HookId>(request.target_address);

    // Atomic reservation (ADR-0012 §3.1): exactly one build wins per address
    // per runtime instance, even while the winner is only prepared/disabled.
    if (Find(id) != nullptr)
    {
      return Fail(ErrorCode::HookAlreadyExists,
                  "a hook already owns this target address in this runtime "
                  "instance");
    }

    auto& memory = Memory();
    auto decoder = Decoder();
    if (!decoder) { return std::unexpected(decoder.error()); }
    // Decoder() returns an InstructionDecoder* (Result<T&> is illegal);
    // dereference it once for the backend factories below.
    InstructionDecoder& decoder_ref = **decoder;

    auto trampoline = CreatePlatformTrampoline(
        decoder_ref, memory,
        TrampolineRequest{.target_address = request.target_address,
                          .minimum_displaced_size = kColdPatchJumpSize});
    if (!trampoline) { return std::unexpected(trampoline.error()); }

    auto stub = BuildDetourStub(memory, request.target_address,
                                request.callback_address);
    if (!stub) { return std::unexpected(stub.error()); }

    auto plan = BuildColdPatchPlan(decoder_ref, memory, request.target_address,
                                   kColdPatchJumpSize, *trampoline,
                                   PatchStrategy::ColdPatch);
    if (!plan) { return std::unexpected(plan.error()); }
    if (auto retargeted = RetargetPlanToStub(*plan, stub->second); !retargeted)
    {
      return std::unexpected(retargeted.error());
    }

    HookEntry entry;
    entry.id = id;
    entry.state = HookEntry::State::Prepared;
    entry.trampoline.emplace(std::move(*trampoline));
    entry.detour_allocation.emplace(std::move(stub->first));
    entry.detour_address = stub->second;
    entry.plan = std::move(*plan);
    entry.callable_storage = request.callable_storage;
    entry.destroy_callable_storage = request.destroy_callable_storage;

    // Insert sorted by id so batch order is deterministic (the range
    // projection is HookEntry::id, since entries are keyed by it).
    const auto position =
        std::ranges::lower_bound(entries, id, {}, &HookEntry::id);
    entries.insert(position, std::move(entry));
    return id;
  }

  auto Enable(HookId id) -> Result<void>
  {
    if (id == kInvalidHookId)
    {
      return Fail(ErrorCode::HookInvalid, "hook id is invalid");
    }
    auto* entry = Find(id);
    if (entry == nullptr || entry->state == HookEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }
    if (entry->state == HookEntry::State::Enabled)
    {
      return Fail(ErrorCode::HookAlreadyEnabled, "hook is already enabled");
    }

    const PublicationSink publish = [&]() -> Result<void>
    {
      entry->state = HookEntry::State::Enabled;
      return Ok();
    };
    const TransactionRequest request{
        .plan = entry->plan, .publish = publish, .controls = {}};
    auto result = ExecutePatchTransaction(Memory(), &Coordinator(), request);
    if (!result) { return std::unexpected(result.error()); }

    if (result->outcome == PatchOutcome::Committed) { return Ok(); }
    if (result->outcome == PatchOutcome::Indeterminate)
    {
      entry->state = HookEntry::State::Quarantined;
      return std::unexpected(result->error);
    }
    // Verified rollback: release the reservation; the caller must rebuild.
    void* const storage = entry->callable_storage;
    auto* const deleter = entry->destroy_callable_storage;
    Erase(id);
    if (deleter != nullptr) { deleter(storage); }
    return std::unexpected(result->error);
  }

  auto Disable(HookId id) -> Result<void>
  {
    if (id == kInvalidHookId)
    {
      return Fail(ErrorCode::HookInvalid, "hook id is invalid");
    }
    auto* entry = Find(id);
    if (entry == nullptr || entry->state == HookEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }
    if (entry->state != HookEntry::State::Enabled)
    {
      return Fail(ErrorCode::HookNotEnabled, "hook is not enabled");
    }
    return DisableLocked(*entry, Memory(), Coordinator());
  }

  auto Remove(HookId id) -> Result<void>
  {
    if (id == kInvalidHookId)
    {
      return Fail(ErrorCode::HookInvalid, "hook id is invalid");
    }
    auto* entry = Find(id);
    if (entry == nullptr || entry->state == HookEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }

    if (entry->state == HookEntry::State::Enabled)
    {
      auto disabled = DisableLocked(*entry, Memory(), Coordinator());
      if (!disabled) { return disabled; }
      entry = Find(id);
      if (entry == nullptr)
      {
        return Fail(ErrorCode::HookNotFound, "hook vanished during removal");
      }
    }

    // Unpatched (or never patched). Reclamation safety (ADR-0008): coordinate
    // the trampoline range so no thread can still be inside it. A refusal
    // (a suspended thread's IP lies in the range) defers reclamation; the
    // entry and its ownership remain and the ID is not reusable.
    const InstructionRange trampoline_range{
        .begin = static_cast<std::uint64_t>(entry->entry_address()),
        .size = entry->trampoline.has_value() ? entry->trampoline->size()
                                              : std::size_t{0}};
    if (trampoline_range.size != 0)
    {
      const std::array<InstructionRange, 1> ranges{trampoline_range};
      auto session = Coordinator().BeginCoordination(ranges);
      if (!session)
      {
        return Fail(ErrorCode::ReclamationDeferred,
                    "trampoline may still be executing; reclamation deferred");
      }
      auto released = session->Release();
      if (!released)
      {
        return Fail(ErrorCode::ReclamationDeferred,
                    "could not prove trampoline quiescence; reclamation "
                    "deferred");
      }
    }

    void* const storage = entry->callable_storage;
    auto* const deleter = entry->destroy_callable_storage;
    Erase(id);
    if (deleter != nullptr) { deleter(storage); }
    return Ok();
  }

  auto EnableAll() -> Result<void>
  {
    std::vector<HookId> ids;
    ids.reserve(entries.size());
    for (const auto& entry : entries) { ids.push_back(entry.id); }

    std::optional<Error> first_error;
    for (const auto id : ids)
    {
      const auto* entry = Find(id);
      if (entry == nullptr) { continue; }
      if (entry->state == HookEntry::State::Enabled) { continue; }
      auto result = Enable(id);
      if (!result)
      {
        if (!first_error.has_value()) { first_error = result.error(); }
        if (result.error().IsIndeterminate()) { break; }
      }
    }
    if (first_error.has_value()) { return std::unexpected(*first_error); }
    return Ok();
  }

  auto DisableAll() -> Result<void>
  {
    std::vector<HookId> ids;
    ids.reserve(entries.size());
    for (const auto& entry : entries) { ids.push_back(entry.id); }

    std::optional<Error> first_error;
    for (const auto id : ids)
    {
      const auto* entry = Find(id);
      if (entry == nullptr) { continue; }
      if (entry->state != HookEntry::State::Enabled) { continue; }
      auto result = Disable(id);
      if (!result)
      {
        if (!first_error.has_value()) { first_error = result.error(); }
        if (result.error().IsIndeterminate()) { break; }
      }
    }
    if (first_error.has_value()) { return std::unexpected(*first_error); }
    return Ok();
  }

  [[nodiscard]] auto OriginalEntry(HookId id) const -> Result<std::uintptr_t>
  {
    if (id == kInvalidHookId)
    {
      return Fail(ErrorCode::HookInvalid, "hook id is invalid");
    }
    const auto* entry = Find(id);
    if (entry == nullptr || entry->state == HookEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }
    const auto address = entry->entry_address();
    if (address == 0)
    {
      return Fail(ErrorCode::HookInvalid, "hook has no trampoline");
    }
    return address;
  }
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
    // Vectors/interop can only throw on resource exhaustion. The public
    // lifecycle is noexcept by contract (PRD §8 table), so a caught failure
    // surfaces as a structured error instead of an escape -- never as a
    // silent success (mirrors MemoryOperations::ChangeProtection). The void
    // instantiation (ResetForTesting) has no error channel; the caught
    // failure there can only be an allocation failure while clearing, and
    // the entries are already gone or going.
    if constexpr (std::is_void_v<decltype(fn())>) { return; }
    else
    {
      return std::unexpected(
          Error{ErrorCode::InternalInvariantViolated,
                "registry operation could not allocate state"});
    }
  }
}

}  // namespace

HookRegistry::HookRegistry() : impl_(std::make_unique<Impl>()) {}

HookRegistry::~HookRegistry() = default;

auto Registry() noexcept -> HookRegistry&
{
  static HookRegistry registry;
  return registry;
}

void HookRegistry::SetBackendsForTesting(
    std::unique_ptr<MemoryOperations> memory,
    std::unique_ptr<InstructionDecoder> decoder,
    std::unique_ptr<ThreadCoordinator> coordinator) const
{
  const std::scoped_lock seam_lock(impl_->mutex);
  impl_->memory_override = std::move(memory);
  impl_->decoder_override = std::move(decoder);
  impl_->coordinator_override = std::move(coordinator);
}

void HookRegistry::ResetForTesting() const noexcept
{
  Guarded(
      [&]() -> void
      {
        const std::scoped_lock seam_lock(impl_->mutex);
        impl_->entries.clear();
        impl_->memory_override.reset();
        impl_->decoder_override.reset();
        impl_->coordinator_override.reset();
      });
}

auto HookRegistry::Build(const HookBuildRequest& request) const noexcept
    -> Result<HookId>
{
  return Guarded(
      [&]() -> Result<HookId>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Build(request);
      });
}

auto HookRegistry::Enable(HookId id) const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Enable(id);
      });
}

auto HookRegistry::Disable(HookId id) const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Disable(id);
      });
}

auto HookRegistry::Remove(HookId id) const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Remove(id);
      });
}

auto HookRegistry::EnableAll() const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->EnableAll();
      });
}

auto HookRegistry::DisableAll() const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->DisableAll();
      });
}

auto HookRegistry::OriginalEntry(HookId id) const noexcept
    -> Result<std::uintptr_t>
{
  return Guarded(
      [&]() -> Result<std::uintptr_t>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->OriginalEntry(id);
      });
}

}  // namespace VeilHook::detail

namespace VeilHook
{

VEILHOOK_API auto EnableHook(HookId id) noexcept -> Result<void>
{ return detail::Registry().Enable(id); }

VEILHOOK_API auto DisableHook(HookId id) noexcept -> Result<void>
{ return detail::Registry().Disable(id); }

VEILHOOK_API auto RemoveHook(HookId id) noexcept -> Result<void>
{ return detail::Registry().Remove(id); }

VEILHOOK_API auto EnableAll() noexcept -> Result<void>
{ return detail::Registry().EnableAll(); }

VEILHOOK_API auto DisableAll() noexcept -> Result<void>
{ return detail::Registry().DisableAll(); }

namespace detail
{

VEILHOOK_API auto BuildHook(HookBuildRequest request) noexcept -> Result<HookId>
{ return Registry().Build(request); }

VEILHOOK_API auto GetOriginalEntry(HookId id) noexcept -> Result<std::uintptr_t>
{ return Registry().OriginalEntry(id); }

}  // namespace detail

}  // namespace VeilHook
