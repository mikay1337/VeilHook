//==============================================================================
// Stage 4 tests: patch transaction (PRD §7.4, §12 Stage 4; ADR-0005).
//
// Real-backend tests patch controlled executable functions and execute
// through the patch. Fake-backend tests inject a failure at every phase
// boundary and verify rollback, outcome classification, publish ordering
// and rollback-failure indeterminacy. The fake coordinator records
// begin/end calls so failure paths prove threads are never left suspended.
//==============================================================================

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <optional>
#include <ranges>
#include <set>
#include <snitch/snitch.hpp>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "memory/MemoryOperations.hpp"
#include "patch/PatchTransaction.hpp"
#include "synchronization/ThreadCoordinator.hpp"
#include "trampoline/Trampoline.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kPage = std::size_t{0x1000};

auto ToBytes(std::initializer_list<std::uint8_t> values)
    -> std::vector<std::byte>
{
  std::vector<std::byte> bytes;
  bytes.reserve(values.size());
  for (const auto value : values)
  {
    bytes.push_back(static_cast<std::byte>(value));
  }
  return bytes;
}

auto Decoder() -> std::unique_ptr<InstructionDecoder>
{
  auto created = CreatePlatformInstructionDecoder();
  REQUIRE(created.has_value());
  return std::move(*created);
}

struct SourceFunction
{
  Allocation allocation;
  std::uintptr_t address = 0;
};

auto MakeSource(std::unique_ptr<MemoryOperations>& memory,
                std::span<const std::byte> code) -> SourceFunction
{
  auto allocated = memory->AllocateExecutable(kPage, kPage);
  REQUIRE(allocated.has_value());
  SourceFunction source{.allocation = std::move(*allocated)};
  source.address = source.allocation.address();
  REQUIRE(source.address != 0);

  auto changed = memory->ChangeProtection(
      source.address, kPage, PageProtection::Read | PageProtection::Write);
  REQUIRE(changed.has_value());
  REQUIRE(memory->Write(source.address, code).has_value());
  REQUIRE(changed->restore().has_value());
  REQUIRE(
      memory->FlushInstructionCache(source.address, code.size()).has_value());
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

auto HasPhase(const std::vector<TransactionPhase>& phases,
              TransactionPhase phase) -> bool
{ return std::ranges::find(phases, phase) != phases.end(); }

auto IndexOf(const std::vector<TransactionPhase>& phases,
             TransactionPhase phase) -> std::optional<std::size_t>
{
  const auto it = std::ranges::find(phases, phase);
  if (it == phases.end()) { return std::nullopt; }
  return static_cast<std::size_t>(it - phases.begin());
}

// Fake coordinator: records calls, optionally fails Begin or End. Its
// session carries a dummy backend state erased to void* with a deleter
// that casts it back -- the pattern every backend follows.
struct FakeBackendState
{
  int marker = 0;
};

auto DestroyFakeBackendState(void* raw) noexcept -> void
{
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
  auto* state = reinterpret_cast<FakeBackendState*>(raw);
  delete state;  // NOLINT(cppcoreguidelines-owning-delete)
}

class FakeThreadCoordinator final : public ThreadCoordinator
{
 public:
  int begin_calls = 0;
  int end_calls = 0;
  bool fail_begin = false;
  bool fail_end = false;

  auto BeginCoordination(std::span<const InstructionRange> ranges)
      -> Result<CoordinationSession> override
  {
    ++begin_calls;
    if (fail_begin)
    {
      return Fail(ErrorCode::ThreadCoordinationFailed, "fake: begin refused");
    }
    auto* state = new (std::nothrow) FakeBackendState{1};
    if (state == nullptr)
    {
      return Fail(ErrorCode::ThreadCoordinationFailed,
                  "fake: state allocation failed");
    }
    std::unique_ptr<void, void (*)(void*) noexcept> owned(
        state, &DestroyFakeBackendState);
    return CoordinationSession(this, /*threads=*/{}, ranges.size(),
                               std::move(owned));
  }

  auto EndCoordination(CoordinationSession& session) noexcept
      -> Result<void> override
  {
    ++end_calls;
    if (fail_end)
    {
      return Fail(ErrorCode::ThreadCoordinationFailed, "fake: end refused");
    }
    (void)session.TakeBackendState();
    return Ok();
  }
};

// Fake memory: one page of source at kSourceBase, one near trampoline page.
// Fail injection is by 1-based write-call count and by named steps.
constexpr auto kSourceBase = std::uintptr_t{0x100000};
constexpr auto kTrampolineBase = std::uintptr_t{0x200000};
constexpr auto kFakePage = std::size_t{0x1000};

class FakeMemory final : public MemoryOperations
{
 public:
  std::vector<std::byte> arena{
      static_cast<std::size_t>(kTrampolineBase - kSourceBase + kFakePage),
      std::byte{0}};
  std::set<std::string_view> fail_steps;
  int fail_on_write_call = 0;  // 0 = never; N = fail the Nth Write call.
  int write_calls = 0;
  bool tamper_after_reads = false;
  int reads_seen = 0;
  int protect_calls = 0;
  int flush_calls = 0;

  auto OffsetOf(std::uintptr_t address) const -> std::optional<std::size_t>
  {
    if (address < kSourceBase) { return std::nullopt; }
    const auto offset = static_cast<std::size_t>(address - kSourceBase);
    return offset < arena.size() ? std::optional{offset} : std::nullopt;
  }

  void SeedSource(std::span<const std::byte> bytes)
  {
    const auto offset = OffsetOf(kSourceBase);
    REQUIRE(offset.has_value());
    std::memcpy(arena.data() + *offset, bytes.data(), bytes.size());
  }

  auto Query(std::uintptr_t address) -> Result<MemoryRegionInfo> override
  {
    if ((address >= kSourceBase && address < kSourceBase + kFakePage) ||
        (address >= kTrampolineBase && address < kTrampolineBase + kFakePage))
    {
      const auto base =
          address >= kTrampolineBase ? kTrampolineBase : kSourceBase;
      return MemoryRegionInfo{.base = base,
                              .size = kFakePage,
                              .protection = PageProtection::Execute,
                              .state = PageState::Committed};
    }
    return Fail(ErrorCode::MemoryQueryFailed, "fake: unknown address");
  }

  auto Read(std::uintptr_t address, std::span<std::byte> out)
      -> Result<void> override
  {
    ++reads_seen;
    if (tamper_after_reads && reads_seen > 2 && address >= kSourceBase &&
        address < kSourceBase + out.size())
    {
      // Simulate an external writer between snapshot and revalidate.
      const auto off = OffsetOf(address);
      REQUIRE(off.has_value());
      std::memcpy(arena.data() + *off, out.data(), out.size());
      if (!out.empty()) { arena[*off] = std::byte{0x90}; }
    }
    const auto offset = OffsetOf(address);
    if (!offset.has_value() || out.size() > arena.size() - *offset)
    {
      return Fail(ErrorCode::MemoryReadFailed, "fake: read out of arena");
    }
    std::memcpy(out.data(), arena.data() + *offset, out.size());
    return Ok();
  }

  auto Write(std::uintptr_t address, std::span<const std::byte> data)
      -> Result<void> override
  {
    ++write_calls;
    if (fail_on_write_call != 0 && write_calls == fail_on_write_call)
    {
      return Fail(ErrorCode::MemoryWriteFailed, "fake: injected write");
    }
    if (fail_steps.contains("write"))
    {
      return Fail(ErrorCode::MemoryWriteFailed, "fake: injected write");
    }
    const auto offset = OffsetOf(address);
    if (!offset.has_value() || data.size() > arena.size() - *offset)
    {
      return Fail(ErrorCode::MemoryWriteFailed, "fake: write out of arena");
    }
    std::memcpy(arena.data() + *offset, data.data(), data.size());
    return Ok();
  }

  auto Protect(std::uintptr_t address, std::size_t size,
               PageProtection protection) -> Result<PageProtection> override
  {
    (void)protection;
    ++protect_calls;
    if (fail_steps.contains("protect"))
    {
      return Fail(ErrorCode::MemoryProtectionFailed, "fake: injected");
    }
    const auto offset = OffsetOf(address);
    if (!offset.has_value() || size > arena.size() - *offset)
    {
      return Fail(ErrorCode::MemoryProtectionFailed, "fake: bad range");
    }
    return PageProtection::Execute;
  }

  auto Allocate(std::size_t /*size*/, std::size_t /*alignment*/)
      -> Result<Allocation> override
  { return AllocateNearHelper(); }

  auto AllocateExecutable(std::size_t /*size*/, std::size_t /*alignment*/)
      -> Result<Allocation> override
  { return AllocateNearHelper(); }

  auto AllocateNear(const NearAllocationRequest& request)
      -> Result<Allocation> override
  {
    if (fail_steps.contains("allocate"))
    {
      return Fail(ErrorCode::MemoryNearAllocationFailed, "fake: injected");
    }
    return Allocation(*this, kTrampolineBase, kTrampolineBase, request.size,
                      kFakePage);
  }

  auto Free(std::uintptr_t /*base_address*/,
            std::size_t /*reserved_size*/) noexcept -> Result<void> override
  { return Ok(); }

  auto FlushInstructionCache(std::uintptr_t address, std::size_t size)
      -> Result<void> override
  {
    ++flush_calls;
    if (fail_steps.contains("flush"))
    {
      return Fail(ErrorCode::MemoryCacheFlushFailed, "fake: injected");
    }
    const auto offset = OffsetOf(address);
    if (!offset.has_value() || size > arena.size() - *offset)
    {
      return Fail(ErrorCode::MemoryCacheFlushFailed, "fake: bad range");
    }
    return Ok();
  }

 private:
  auto AllocateNearHelper() -> Result<Allocation>
  {
    if (fail_steps.contains("allocate"))
    {
      return Fail(ErrorCode::MemoryAllocationFailed, "fake: injected");
    }
    return Allocation(*this, kTrampolineBase, kTrampolineBase, kFakePage,
                      kFakePage);
  }
};

auto TrackedTrampoline(FakeMemory& memory, InstructionDecoder& decoder,
                       std::uintptr_t target, std::size_t minimum)
    -> Result<Trampoline>
{
  return CreatePlatformTrampoline(
      decoder, memory,
      TrampolineRequest{.target_address = target,
                        .minimum_displaced_size = minimum});
}

}  // namespace

//------------------------------------------------------------------------------
// Real backend: full activation through the transaction, then disable.
//------------------------------------------------------------------------------

TEST_CASE("Patch transaction installs a coldpatch and disable restores it",
          "[patch][real][execute]")  // NOLINT
{
  auto decoder = Decoder();
  auto memory = CreatePlatformMemoryOperations();
  REQUIRE(memory != nullptr);
  auto coordinator = CreatePlatformThreadCoordinator();
  REQUIRE(coordinator != nullptr);

  // mov eax, 42 ; ret -- displaced minimum 5 covers the mov.
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});
  auto source = MakeSource(memory, code);
  const auto original = ReadBytes(*memory, source.address, code.size());
  CHECK(CallAsInt(source.address) == 42);

  auto trampoline = CreatePlatformTrampoline(
      *decoder, *memory,
      TrampolineRequest{.target_address = source.address,
                        .minimum_displaced_size = 5});
  REQUIRE(trampoline.has_value());
  CHECK(CallAsInt(trampoline->address()) == 42);

  auto plan = BuildColdPatchPlan(*decoder, *memory, source.address, 5,
                                 *trampoline, PatchStrategy::ColdPatch);
  REQUIRE(plan.has_value());
  CHECK(plan->displaced_size == 5);
  CHECK(plan->replacement_bytes.size() == 5);
  CHECK(plan->replacement_bytes[0] == std::byte{0xE9});
  // Building the plan never modifies the target.
  CHECK(ReadBytes(*memory, source.address, code.size()) == original);

  std::vector<TransactionPhase> phases;
  int publish_calls = 0;
  const TransactionRequest request{
      .plan = *plan,
      .publish = [&]() -> Result<void>
      {
        ++publish_calls;
        return Ok();
      },
      .controls = {.inject_failure = {},
                   .on_phase = [&](TransactionPhase phase) -> void
                   { phases.push_back(phase); }},
  };

  auto activated = ExecutePatchTransaction(*memory, coordinator.get(), request);
  REQUIRE(activated.has_value());
  CHECK(activated->outcome == PatchOutcome::Committed);
  CHECK_FALSE(activated->error.IsFailure());
  CHECK(publish_calls == 1);

  // Phase order: publish strictly after verify.
  const auto verify_at = IndexOf(phases, TransactionPhase::Verify);
  const auto publish_at = IndexOf(phases, TransactionPhase::Publish);
  REQUIRE(verify_at.has_value());
  REQUIRE(publish_at.has_value());
  CHECK(*publish_at > *verify_at);
  CHECK(HasPhase(phases, TransactionPhase::Resume));

  // The target now jumps to the trampoline: same result, via the patch.
  CHECK(CallAsInt(source.address) == 42);
  const auto patched = ReadBytes(*memory, source.address, 5);
  CHECK(patched[0] == std::byte{0xE9});

  // Disable: mirror transaction restores the original bytes.
  int unpublish_calls = 0;
  auto disabled = ExecuteDisableTransaction(*memory, coordinator.get(), *plan,
                                            [&]() -> Result<void>
                                            {
                                              ++unpublish_calls;
                                              return Ok();
                                            });
  REQUIRE(disabled.has_value());
  CHECK(disabled->outcome == PatchOutcome::Committed);
  CHECK(unpublish_calls == 1);
  CHECK(ReadBytes(*memory, source.address, code.size()) == original);
  CHECK(CallAsInt(source.address) == 42);
}

TEST_CASE("BuildColdPatchPlan rejects hotpatch explicitly (never downgraded)",
          "[patch][plan]")  // NOLINT
{
  auto decoder = Decoder();
  auto memory = CreatePlatformMemoryOperations();
  REQUIRE(memory != nullptr);

  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});
  auto source = MakeSource(memory, code);
  auto trampoline = CreatePlatformTrampoline(
      *decoder, *memory,
      TrampolineRequest{.target_address = source.address,
                        .minimum_displaced_size = 5});
  REQUIRE(trampoline.has_value());

  auto hot = BuildColdPatchPlan(*decoder, *memory, source.address, 5,
                                *trampoline, PatchStrategy::HotPatch);
  REQUIRE_FALSE(hot.has_value());
  CHECK(hot.error().Code() == ErrorCode::PatchLayoutNotHotpatchable);
}

TEST_CASE("Transaction without a coordinator refuses in Safe mode",
          "[patch][real][failure]")  // NOLINT
{
  auto decoder = Decoder();
  auto memory = CreatePlatformMemoryOperations();
  REQUIRE(memory != nullptr);

  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});
  auto source = MakeSource(memory, code);
  const auto original = ReadBytes(*memory, source.address, code.size());
  auto trampoline = CreatePlatformTrampoline(
      *decoder, *memory,
      TrampolineRequest{.target_address = source.address,
                        .minimum_displaced_size = 5});
  REQUIRE(trampoline.has_value());
  auto plan = BuildColdPatchPlan(*decoder, *memory, source.address, 5,
                                 *trampoline, PatchStrategy::ColdPatch);
  REQUIRE(plan.has_value());

  const TransactionRequest request{
      .plan = *plan, .publish = {}, .controls = {}};
  auto refused = ExecutePatchTransaction(*memory, nullptr, request);
  REQUIRE(refused.has_value());
  CHECK(refused->outcome == PatchOutcome::RolledBack);
  CHECK(refused->error.Code() == ErrorCode::ThreadCoordinationFailed);
  CHECK(ReadBytes(*memory, source.address, code.size()) == original);
}

//------------------------------------------------------------------------------
// Fake backend: phase failure injection, rollback, outcome classification.
//------------------------------------------------------------------------------

TEST_CASE("Fake backend: injected failure at each phase rolls back honestly",
          "[patch][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});

  const std::array<TransactionPhase, 8> injectable{
      TransactionPhase::Prepare,    TransactionPhase::Snapshot,
      TransactionPhase::Coordinate, TransactionPhase::Revalidate,
      TransactionPhase::Commit,     TransactionPhase::Flush,
      TransactionPhase::Verify,     TransactionPhase::Publish};

  for (const auto fail_phase : injectable)
  {
    FakeMemory memory;
    memory.SeedSource(code);
    FakeThreadCoordinator coordinator;

    auto trampoline = TrackedTrampoline(memory, *decoder, kSourceBase, 5);
    REQUIRE(trampoline.has_value());
    auto plan = BuildColdPatchPlan(*decoder, memory, kSourceBase, 5,
                                   *trampoline, PatchStrategy::ColdPatch);
    REQUIRE(plan.has_value());

    int publish_calls = 0;
    const TransactionControls controls{
        .inject_failure =
            [fail_phase](TransactionPhase phase) -> std::optional<Error>
        {
          if (phase == fail_phase)
          {
            return Error{ErrorCode::InternalInvariantViolated,
                         "fake: injected phase failure"};
          }
          return std::nullopt;
        },
        .on_phase = {},
    };

    const TransactionRequest request{
        .plan = *plan,
        .publish = [&]() -> Result<void>
        {
          ++publish_calls;
          return Ok();
        },
        .controls = controls,
    };

    auto result = ExecutePatchTransaction(memory, &coordinator, request);
    REQUIRE(result.has_value());
    CHECK(result->outcome == PatchOutcome::RolledBack);
    CHECK(result->error.Code() == ErrorCode::InternalInvariantViolated);

    // Target is back to the original bytes on every rollback path.
    const auto now = ReadBytes(memory, kSourceBase, code.size());
    CHECK(now == code);

    // Publication ran only when the injected phase is beyond Publish
    // (never in this set) -- and never for earlier failures.
    CHECK(publish_calls == 0);

    // Threads were resumed on every path that coordinated.
    if (fail_phase != TransactionPhase::Prepare &&
        fail_phase != TransactionPhase::Snapshot &&
        fail_phase != TransactionPhase::Coordinate)
    {
      CHECK(coordinator.begin_calls == 1);
      CHECK(coordinator.end_calls >= 1);
    }
  }
}

TEST_CASE("Fake backend: rollback write failure is indeterminate",
          "[patch][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});

  FakeMemory memory;
  memory.SeedSource(code);
  FakeThreadCoordinator coordinator;

  auto trampoline = TrackedTrampoline(memory, *decoder, kSourceBase, 5);
  REQUIRE(trampoline.has_value());
  auto plan = BuildColdPatchPlan(*decoder, memory, kSourceBase, 5, *trampoline,
                                 PatchStrategy::ColdPatch);
  REQUIRE(plan.has_value());

  // Capture the write-call count after plan building (trampoline
  // publication writes). The transaction commit is the next write (#N+1);
  // the rollback write after the injected Verify failure is #N+2.
  const int baseline_writes = memory.write_calls;
  memory.fail_on_write_call = baseline_writes + 2;

  const TransactionControls controls{
      .inject_failure = [](TransactionPhase phase) -> std::optional<Error>
      {
        if (phase == TransactionPhase::Verify)
        {
          return Error{ErrorCode::PatchVerificationFailed,
                       "fake: injected verify failure"};
        }
        return std::nullopt;
      },
      .on_phase = {},
  };

  const TransactionRequest request{
      .plan = *plan, .publish = {}, .controls = controls};
  auto result = ExecutePatchTransaction(memory, &coordinator, request);
  REQUIRE(result.has_value());
  CHECK(result->outcome == PatchOutcome::Indeterminate);
  CHECK(result->IsIndeterminate());
  CHECK(result->error.Code() == ErrorCode::MemoryWriteFailed);
  // The target still holds the (partially) committed replacement.
  const auto now = ReadBytes(memory, kSourceBase, 5);
  CHECK(now[0] == std::byte{0xE9});
}

TEST_CASE("Fake backend: external modification between build and enable",
          "[patch][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});

  FakeMemory memory;
  memory.SeedSource(code);
  FakeThreadCoordinator coordinator;

  auto trampoline = TrackedTrampoline(memory, *decoder, kSourceBase, 5);
  REQUIRE(trampoline.has_value());
  auto plan = BuildColdPatchPlan(*decoder, memory, kSourceBase, 5, *trampoline,
                                 PatchStrategy::ColdPatch);
  REQUIRE(plan.has_value());

  // External writer mutates the target after the plan is built.
  memory.arena[0] = std::byte{0x90};

  const TransactionRequest request{
      .plan = *plan, .publish = {}, .controls = {}};
  auto result = ExecutePatchTransaction(memory, &coordinator, request);
  REQUIRE(result.has_value());
  CHECK(result->outcome == PatchOutcome::RolledBack);
  CHECK(result->error.Code() == ErrorCode::PatchTargetModified);
  CHECK(coordinator.begin_calls == 0);
}

TEST_CASE("Fake backend: tamper between snapshot and revalidate is caught",
          "[patch][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});

  FakeMemory memory;
  memory.SeedSource(code);
  memory.tamper_after_reads = true;
  FakeThreadCoordinator coordinator;

  auto trampoline = TrackedTrampoline(memory, *decoder, kSourceBase, 5);
  REQUIRE(trampoline.has_value());
  auto plan = BuildColdPatchPlan(*decoder, memory, kSourceBase, 5, *trampoline,
                                 PatchStrategy::ColdPatch);
  REQUIRE(plan.has_value());

  const TransactionRequest request{
      .plan = *plan, .publish = {}, .controls = {}};
  auto result = ExecutePatchTransaction(memory, &coordinator, request);
  REQUIRE(result.has_value());
  CHECK(result->outcome == PatchOutcome::RolledBack);
  CHECK(result->error.Code() == ErrorCode::PatchTargetModified);
  // Nothing was committed: the first byte is the tampered NOP or original,
  // never the E9 patch jump.
  const auto now = ReadBytes(memory, kSourceBase, 5);
  CHECK(now[0] != std::byte{0xE9});
}

TEST_CASE("Fake backend: coordinator refusal and resume failure classify",
          "[patch][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});

  {
    FakeMemory memory;
    memory.SeedSource(code);
    FakeThreadCoordinator coordinator;
    coordinator.fail_begin = true;

    auto trampoline = TrackedTrampoline(memory, *decoder, kSourceBase, 5);
    REQUIRE(trampoline.has_value());
    auto plan = BuildColdPatchPlan(*decoder, memory, kSourceBase, 5,
                                   *trampoline, PatchStrategy::ColdPatch);
    REQUIRE(plan.has_value());

    const TransactionRequest request{
        .plan = *plan, .publish = {}, .controls = {}};
    auto result = ExecutePatchTransaction(memory, &coordinator, request);
    REQUIRE(result.has_value());
    CHECK(result->outcome == PatchOutcome::RolledBack);
    CHECK(result->error.Code() == ErrorCode::ThreadCoordinationFailed);
    CHECK(ReadBytes(memory, kSourceBase, code.size()) == code);
  }

  {
    FakeMemory memory;
    memory.SeedSource(code);
    FakeThreadCoordinator coordinator;
    coordinator.fail_end = true;

    auto trampoline = TrackedTrampoline(memory, *decoder, kSourceBase, 5);
    REQUIRE(trampoline.has_value());
    auto plan = BuildColdPatchPlan(*decoder, memory, kSourceBase, 5,
                                   *trampoline, PatchStrategy::ColdPatch);
    REQUIRE(plan.has_value());

    // Resume fails after a successful publish: indeterminate, not success.
    const TransactionRequest request{
        .plan = *plan, .publish = {}, .controls = {}};
    auto result = ExecutePatchTransaction(memory, &coordinator, request);
    REQUIRE(result.has_value());
    CHECK(result->outcome == PatchOutcome::Indeterminate);
    CHECK(result->error.Code() == ErrorCode::ThreadCoordinationFailed);
  }
}

TEST_CASE("Fake backend: memory step failures propagate with rollback",
          "[patch][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});

  {
    FakeMemory memory;
    memory.SeedSource(code);
    memory.fail_steps.insert("protect");
    const FakeThreadCoordinator coordinator;

    auto trampoline = TrackedTrampoline(memory, *decoder, kSourceBase, 5);
    // Trampoline publication uses ChangeProtection -> Protect: it fails.
    REQUIRE_FALSE(trampoline.has_value());
  }

  {
    FakeMemory memory;
    memory.SeedSource(code);
    FakeThreadCoordinator coordinator;

    auto trampoline = TrackedTrampoline(memory, *decoder, kSourceBase, 5);
    REQUIRE(trampoline.has_value());
    auto plan = BuildColdPatchPlan(*decoder, memory, kSourceBase, 5,
                                   *trampoline, PatchStrategy::ColdPatch);
    REQUIRE(plan.has_value());

    // Every commit write fails; rollback (write also failing via the step)
    // classifies indeterminate.
    memory.fail_steps.insert("write");
    const TransactionRequest request{
        .plan = *plan, .publish = {}, .controls = {}};
    auto result = ExecutePatchTransaction(memory, &coordinator, request);
    REQUIRE(result.has_value());
    CHECK(result->outcome == PatchOutcome::Indeterminate);
    CHECK(result->error.Code() == ErrorCode::MemoryWriteFailed);
  }
}

TEST_CASE("Fake backend: disable failure rolls back to the patched state",
          "[patch][fake][failure]")  // NOLINT
{
  auto decoder = Decoder();
  const auto code = ToBytes({0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3});

  FakeMemory memory;
  memory.SeedSource(code);
  FakeThreadCoordinator coordinator;

  auto trampoline = TrackedTrampoline(memory, *decoder, kSourceBase, 5);
  REQUIRE(trampoline.has_value());
  auto plan = BuildColdPatchPlan(*decoder, memory, kSourceBase, 5, *trampoline,
                                 PatchStrategy::ColdPatch);
  REQUIRE(plan.has_value());

  const TransactionRequest activate{
      .plan = *plan, .publish = {}, .controls = {}};
  auto on = ExecutePatchTransaction(memory, &coordinator, activate);
  REQUIRE(on.has_value());
  CHECK(on->outcome == PatchOutcome::Committed);
  const auto patched = ReadBytes(memory, kSourceBase, 5);
  CHECK(patched[0] == std::byte{0xE9});

  // Disable with an injected Flush failure: bytes roll back to patched.
  const TransactionControls controls{
      .inject_failure = [](TransactionPhase phase) -> std::optional<Error>
      {
        if (phase == TransactionPhase::Flush)
        {
          return Error{ErrorCode::MemoryCacheFlushFailed,
                       "fake: injected flush failure"};
        }
        return std::nullopt;
      },
      .on_phase = {},
  };
  auto off =
      ExecuteDisableTransaction(memory, &coordinator, *plan, {}, controls);
  REQUIRE(off.has_value());
  CHECK(off->outcome == PatchOutcome::RolledBack);
  CHECK(off->error.Code() == ErrorCode::MemoryCacheFlushFailed);
  CHECK(ReadBytes(memory, kSourceBase, 5) == patched);
}
