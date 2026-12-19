//==============================================================================
// Stage 13 stress, lifetime and failure-injection coverage (PRD §12 Stage 13,
// §13.2, §13.3).
//
// Each test is bounded: fixed workloads, bounded waits for synchronization
// (never an unbounded spin), and no retry that turns a failure into success.
// Thread coordination may legitimately refuse a patch while a caller is
// frozen inside the protected target block; those documented refusals are
// handled explicitly and the stress continues or cleans up deterministically.
//
// Set VEILHOOK_STRESS_SEED to a decimal or 0x-prefixed integer to reproduce a
// run; the effective seed is captured in each case's diagnostic context.
//==============================================================================

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <snitch/snitch.hpp>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "hook/HookRegistry.hpp"
#include "memory/MemoryOperations.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kPage = std::size_t{0x1000};
constexpr auto kWaitTimeout = std::chrono::seconds{10};
constexpr auto kWaitSlice = std::chrono::milliseconds{1};

auto DefaultSeed() noexcept -> std::uint64_t
{ return 0x5665696C486F6F6BULL; }  // "VeilHook"

auto StressSeed() -> std::uint64_t
{
  char* raw = nullptr;
  std::size_t length = 0;
  if (_dupenv_s(&raw, &length, "VEILHOOK_STRESS_SEED") != 0 || raw == nullptr)
  {
    return DefaultSeed();
  }
  const std::unique_ptr<char, decltype(&std::free)> owned(raw, &std::free);
  if (*raw == '\0') { return DefaultSeed(); }
  char* end = nullptr;
  const auto parsed = std::strtoull(raw, &end, 0);
  if (end == raw || end == nullptr || *end != '\0') { return DefaultSeed(); }
  return static_cast<std::uint64_t>(parsed);
}

auto SplitMix64(std::uint64_t& state) noexcept -> std::uint64_t
{
  state += 0x9E3779B97F4A7C15ULL;
  auto value = state;
  value = (value ^ (value >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  value = (value ^ (value >> 27U)) * 0x94D049BB133111EBULL;
  return value ^ (value >> 31U);
}

template <typename Predicate>
auto WaitUntil(Predicate&& predicate,
               std::chrono::milliseconds timeout = kWaitTimeout) -> bool
{
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (!predicate())
  {
    if (std::chrono::steady_clock::now() >= deadline) { return false; }
    std::this_thread::sleep_for(kWaitSlice);
  }
  return true;
}

// int __fastcall add(int,int): mov eax,ecx ; add eax,edx ; nop ; [nop sled] ;
// ret. The displaced cold-patch head is the first five bytes (mov/add/nop);
// the continuation is a long NOP sled, so callers spend almost all of their
// time outside the protected block while still executing real calls.
auto CodeAddLong() -> std::vector<std::byte>
{
  std::vector<std::byte> code;
  code.reserve(5 + 192 + 1);
  code.push_back(std::byte{0x89});  // mov eax, ecx
  code.push_back(std::byte{0xC8});
  code.push_back(std::byte{0x01});  // add eax, edx
  code.push_back(std::byte{0xD0});
  code.push_back(std::byte{0x90});  // nop (completes the 5-byte head)
  for (int i = 0; i < 192; ++i) { code.push_back(std::byte{0x90}); }
  code.push_back(std::byte{0xC3});  // ret
  return code;
}

// int __fastcall add(int,int): mov eax,ecx ; add eax,edx ; ret (5 bytes)
auto CodeAddCompact() -> std::array<std::byte, 5>
{
  return {std::byte{0x89}, std::byte{0xC8}, std::byte{0x01}, std::byte{0xD0},
          std::byte{0xC3}};
}

// A pre-existing INT3 site (the classic foreign breakpoint patch shape). The
// decoder classifies it as an unsupported system transfer, so build rejects it.
auto CodeInt3Trap() -> std::array<std::byte, 6>
{
  return {std::byte{0xCC}, std::byte{0x90}, std::byte{0x90},
          std::byte{0x90}, std::byte{0x90}, std::byte{0xC3}};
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

auto WriteTarget(MemoryOperations& memory, std::uintptr_t address,
                 std::span<const std::byte> code) -> Result<void>
{
  auto changed = memory.ChangeProtection(
      address, kPage, PageProtection::Read | PageProtection::Write);
  if (!changed) { return std::unexpected(changed.error()); }
  if (auto written = memory.Write(address, code); !written)
  {
    if (auto restored = changed->restore(); !restored)
    {
      return std::unexpected(restored.error());
    }
    return std::unexpected(written.error());
  }
  auto restored = changed->restore();
  if (!restored) { return std::unexpected(restored.error()); }
  return memory.FlushInstructionCache(address, code.size());
}

auto ReadBytes(MemoryOperations& memory, std::uintptr_t address,
               std::size_t size) -> std::vector<std::byte>
{
  std::vector<std::byte> bytes(size);
  REQUIRE(memory.Read(address, bytes).has_value());
  return bytes;
}

auto CallAdd(std::uintptr_t address, int a, int b) -> int
{
  // NOLINTNEXTLINE(performance-no-int-to-ptr)
  auto* fn = reinterpret_cast<int (*)(int, int)>(address);
  return fn(a, b);
}

auto DirectAddPlusOne(int a, int b) -> int { return a + b + 1; }

// Failure-injecting platform memory wrapper. It delegates everything to the
// real backend except the operations the test arms.
class FaultyMemoryOperations final : public MemoryOperations
{
 public:
  explicit FaultyMemoryOperations(std::unique_ptr<MemoryOperations> inner)
      : inner_(std::move(inner))
  {
  }

  bool exhaust_near_allocation = false;
  int allocate_near_calls = 0;
  int write_calls = 0;
  int flush_calls = 0;
  int fail_write_on = 0;  // absolute 1-based Write call number; 0 = never.
  int fail_flush_on = 0;  // absolute 1-based Flush call number; 0 = never.

  auto Query(std::uintptr_t address) -> Result<MemoryRegionInfo> override
  { return inner_->Query(address); }

  auto Read(std::uintptr_t address, std::span<std::byte> out)
      -> Result<void> override
  { return inner_->Read(address, out); }

  auto Write(std::uintptr_t address, std::span<const std::byte> data)
      -> Result<void> override
  {
    ++write_calls;
    if (fail_write_on != 0 && write_calls == fail_write_on)
    {
      return Fail(ErrorCode::MemoryWriteFailed, "injected write failure");
    }
    return inner_->Write(address, data);
  }

  auto Protect(std::uintptr_t address, std::size_t size,
               PageProtection protection) -> Result<PageProtection> override
  { return inner_->Protect(address, size, protection); }

  auto Allocate(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return inner_->Allocate(size, alignment); }

  auto AllocateExecutable(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return inner_->AllocateExecutable(size, alignment); }

  auto AllocateNear(const NearAllocationRequest& request)
      -> Result<Allocation> override
  {
    ++allocate_near_calls;
    if (exhaust_near_allocation)
    {
      return Fail(ErrorCode::MemoryNearAllocationFailed,
                  "injected near-allocation exhaustion", 8);
    }
    return inner_->AllocateNear(request);
  }

  auto Free(std::uintptr_t base_address, std::size_t reserved_size) noexcept
      -> Result<void> override
  { return inner_->Free(base_address, reserved_size); }

  auto FlushInstructionCache(std::uintptr_t address, std::size_t size)
      -> Result<void> override
  {
    ++flush_calls;
    if (fail_flush_on != 0 && flush_calls == fail_flush_on)
    {
      return Fail(ErrorCode::MemoryCacheFlushFailed,
                  "injected instruction-cache flush failure", 5);
    }
    return inner_->FlushInstructionCache(address, size);
  }

 private:
  std::unique_ptr<MemoryOperations> inner_;
};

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

  auto UseMemoryOverride(
      std::unique_ptr<MemoryOperations> memory_override) const -> void
  {
    detail::Registry().SetBackendsForTesting(std::move(memory_override),
                                             nullptr, nullptr);
  }

  ~Fixture() { detail::Registry().ResetForTesting(); }
};

struct ChurnThreads
{
  ChurnThreads() = default;
  ChurnThreads(const ChurnThreads&) = delete;
  auto operator=(const ChurnThreads&) -> ChurnThreads& = delete;
  ChurnThreads(ChurnThreads&&) = delete;
  auto operator=(ChurnThreads&&) -> ChurnThreads& = delete;

  std::atomic<bool> stop{false};
  std::atomic<int> spawned{0};
  std::vector<std::thread> workers;

  auto Start(int count) -> void
  {
    workers.reserve(static_cast<std::size_t>(count));
    for (int i = 0; i < count; ++i)
    {
      workers.emplace_back(
          [this]() -> void
          {
            while (!stop.load(std::memory_order_acquire))
            {
              std::thread short_lived([]() -> void
                                      { std::this_thread::yield(); });
              short_lived.join();
              spawned.fetch_add(1, std::memory_order_relaxed);
            }
          });
    }
  }

  auto Stop() -> void
  {
    stop.store(true, std::memory_order_release);
    for (auto& worker : workers)
    {
      if (worker.joinable()) { worker.join(); }
    }
    workers.clear();
  }

  ~ChurnThreads() { Stop(); }
};

auto IsCoordinationRefusal(const Error& error) noexcept -> bool
{ return error.Code() == ErrorCode::ThreadCoordinationFailed; }

}  // namespace

//------------------------------------------------------------------------------
// PRD §13.2 scenario 1: many threads call one hooked function while the hook
// is enabled/disabled from another thread.
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: callers race enable/disable of one hook",
          "[stress][stage13]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddLong();
  auto source = MakeSource(memory, code);
  const auto seed = StressSeed();
  CAPTURE(seed);
  REQUIRE(CallAdd(source.address, 20, 22) == 42);

  std::atomic<int> callback_calls{0};
  auto built =
      HookBuilder{}
          .source<int (*)(int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateFunctionHook(
              [&callback_calls](int a, int b,
                                const HookContext<int(int, int)>& ctx) -> int
              {
                callback_calls.fetch_add(1, std::memory_order_relaxed);
                return ctx.call_original(a, b) + 1;
              }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  REQUIRE(CallAdd(source.address, 20, 22) == 43);
  REQUIRE(callback_calls.load() > 0);

  const auto thread_count = 6 + static_cast<int>(seed % 3U);
  const auto calls_per_thread =
      250 + (static_cast<int>((seed >> 8U) % 3U) * 50);
  const auto churn_iterations = 32 + (static_cast<int>((seed >> 16U) % 3U) * 8);

  std::atomic<bool> go{false};
  std::atomic<int> bad_results{0};
  std::vector<std::thread> callers;
  callers.reserve(static_cast<std::size_t>(thread_count));
  for (int t = 0; t < thread_count; ++t)
  {
    callers.emplace_back(
        [&, t]() -> void
        {
          const auto thread_seed = seed ^ (0x9E3779B97F4A7C15ULL *
                                           static_cast<std::uint64_t>(t + 1));
          std::uint64_t state = thread_seed;
          while (!go.load(std::memory_order_acquire))
          {
            std::this_thread::yield();
          }
          for (int i = 0; i < calls_per_thread; ++i)
          {
            const auto r1 = SplitMix64(state);
            const auto r2 = SplitMix64(state);
            const auto a = static_cast<int>(r1 % 60001U) - 30000;
            const auto b = static_cast<int>(r2 % 60001U) - 30000;
            const int result = CallAdd(source.address, a, b);
            // Legal observations: unpatched original, or hooked original+1.
            if (result != a + b && result != a + b + 1)
            {
              bad_results.fetch_add(1, std::memory_order_relaxed);
            }
          }
        });
  }
  go.store(true, std::memory_order_release);

  bool registered = true;
  bool enabled = true;
  HookId current_id = id;
  std::optional<Error> unexpected_error;
  int successful_transitions = 0;
  int documented_refusals = 0;

  for (int i = 0; i < churn_iterations; ++i)
  {
    if (!registered)
    {
      auto rebuilt =
          HookBuilder{}
              .source<int (*)(int, int)>(source.address)
              .patch_with_cold()
              .jump_with_inline()
              .target(CreateFunctionHook(
                  [&callback_calls](
                      int a, int b,
                      const HookContext<int(int, int)>& ctx) -> int
                  {
                    callback_calls.fetch_add(1, std::memory_order_relaxed);
                    return ctx.call_original(a, b) + 1;
                  }))
              .build();
      if (!rebuilt)
      {
        unexpected_error = rebuilt.error();
        break;
      }
      current_id = *rebuilt;
      registered = true;
      enabled = false;
      continue;
    }

    if (enabled)
    {
      auto disabled = DisableHook(current_id);
      if (disabled)
      {
        enabled = false;
        ++successful_transitions;
      }
      else if (IsCoordinationRefusal(disabled.error()))
      {
        // A caller was frozen inside the protected target block; the
        // transaction refused safely and the hook remains enabled.
        ++documented_refusals;
      }
      else
      {
        unexpected_error = disabled.error();
        break;
      }
    }
    else
    {
      auto reenabled = EnableHook(current_id);
      if (reenabled)
      {
        enabled = true;
        ++successful_transitions;
      }
      else if (IsCoordinationRefusal(reenabled.error()))
      {
        // Verified rollback released the reservation; rebuild next round.
        ++documented_refusals;
        registered = false;
        current_id = kInvalidHookId;
      }
      else
      {
        unexpected_error = reenabled.error();
        break;
      }
    }
  }

  for (auto& caller : callers) { caller.join(); }

  CAPTURE(successful_transitions, documented_refusals);
  CHECK(bad_results.load() == 0);
  REQUIRE_FALSE(unexpected_error.has_value());

  if (registered)
  {
    auto removed = RemoveHook(current_id);
    if (!removed)
    {
      // No callers remain, so a refusal here would be an unexpected error.
      CHECK(removed.error().Code() == ErrorCode::ThreadCoordinationFailed);
    }
    else
    {
      enabled = false;
      registered = false;
    }
  }
  CHECK_FALSE(registered);
  CHECK_FALSE(enabled);
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 2: callers run while another thread adds and removes
// hooks.
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: callers race add/remove of hooks",
          "[stress][stage13]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddLong();
  auto source = MakeSource(memory, code);
  const auto seed = StressSeed();
  CAPTURE(seed);

  const auto thread_count = 4 + static_cast<int>(seed % 2U);
  const auto calls_per_thread =
      500 + (static_cast<int>((seed >> 8U) % 3U) * 100);

  std::atomic<bool> go{false};
  std::atomic<int> bad_results{0};
  std::vector<std::thread> callers;
  callers.reserve(static_cast<std::size_t>(thread_count));
  for (int t = 0; t < thread_count; ++t)
  {
    callers.emplace_back(
        [&, t]() -> void
        {
          std::uint64_t state = seed ^ (0xD1B54A32D192ED03ULL *
                                        static_cast<std::uint64_t>(t + 1));
          while (!go.load(std::memory_order_acquire))
          {
            std::this_thread::yield();
          }
          for (int i = 0; i < calls_per_thread; ++i)
          {
            const auto r1 = SplitMix64(state);
            const auto r2 = SplitMix64(state);
            const auto a = static_cast<int>(r1 % 60001U) - 30000;
            const auto b = static_cast<int>(r2 % 60001U) - 30000;
            const int result = CallAdd(source.address, a, b);
            if (result != a + b && result != a + b + 1)
            {
              bad_results.fetch_add(1, std::memory_order_relaxed);
            }
          }
        });
  }
  go.store(true, std::memory_order_release);

  std::optional<Error> unexpected_error;
  int completed_cycles = 0;
  int documented_refusals = 0;
  bool pending_hook = false;
  HookId pending_id = kInvalidHookId;

  constexpr int kCycles = 8;
  constexpr int kMaxAttemptsPerCycle = 12;
  for (int cycle = 0; cycle < kCycles && !unexpected_error.has_value(); ++cycle)
  {
    bool registered = false;
    bool enabled = false;
    HookId current_id = kInvalidHookId;

    auto build_hook = [&]() -> bool
    {
      auto built =
          HookBuilder{}
              .source<int (*)(int, int)>(source.address)
              .patch_with_cold()
              .jump_with_inline()
              .target(CreateFunctionHook(
                  [](int a, int b, const HookContext<int(int, int)>& ctx) -> int
                  { return ctx.call_original(a, b) + 1; }))
              .build();
      if (!built)
      {
        unexpected_error = built.error();
        return false;
      }
      current_id = *built;
      registered = true;
      enabled = false;
      return true;
    };

    if (!build_hook()) { break; }

    for (int attempt = 0; attempt < kMaxAttemptsPerCycle && !enabled; ++attempt)
    {
      auto result = EnableHook(current_id);
      if (result)
      {
        enabled = true;
        break;
      }
      if (!IsCoordinationRefusal(result.error()))
      {
        unexpected_error = result.error();
        break;
      }
      ++documented_refusals;
      // Verified rollback released the reservation: rebuild and retry.
      registered = false;
      current_id = kInvalidHookId;
      if (!build_hook()) { break; }
    }
    if (unexpected_error.has_value()) { break; }
    if (!enabled)
    {
      // Bounded attempts exhausted; leave cleanup to the post-join phase.
      break;
    }

    for (int attempt = 0; attempt < kMaxAttemptsPerCycle; ++attempt)
    {
      auto removed = RemoveHook(current_id);
      if (removed)
      {
        registered = false;
        enabled = false;
        ++completed_cycles;
        break;
      }
      if (removed.error().Code() == ErrorCode::ReclamationDeferred)
      {
        // Disable committed; reclamation was deferred (caller in trampoline
        // or a transient thread-exit refusal). Retry after a short bounded
        // yield, otherwise leave it for post-join cleanup.
        ++documented_refusals;
        registered = true;
        enabled = false;
      }
      else if (IsCoordinationRefusal(removed.error()))
      {
        // Disable refused; the hook is still enabled.
        ++documented_refusals;
      }
      else
      {
        unexpected_error = removed.error();
        break;
      }
      std::this_thread::sleep_for(kWaitSlice);
    }
    if (unexpected_error.has_value()) { break; }
    if (registered)
    {
      pending_hook = true;
      pending_id = current_id;
      break;
    }
  }

  for (auto& caller : callers) { caller.join(); }

  // All callers are gone: cleanup is now deterministic.
  bool cleanup_ok = true;
  if (pending_hook)
  {
    auto removed = RemoveHook(pending_id);
    cleanup_ok = removed.has_value();
  }

  CAPTURE(completed_cycles, documented_refusals);
  CHECK(bad_results.load() == 0);
  REQUIRE_FALSE(unexpected_error.has_value());
  CHECK(completed_cycles > 0);
  CHECK(cleanup_ok);
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 3: callback active while another thread disables and
// attempts removal (removal deferred until calls drain).
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: active callback defers removal after disable",
          "[stress][stage13]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddLong();
  auto source = MakeSource(memory, code);

  std::atomic<bool> inside{false};
  std::atomic<bool> release{false};
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(
                       [&inside, &release](int a, int b) -> int
                       {
                         inside.store(true, std::memory_order_release);
                         while (!release.load(std::memory_order_acquire))
                         {
                           std::this_thread::sleep_for(kWaitSlice);
                         }
                         return a + b + 100;
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  std::atomic<int> caller_result{0};
  std::thread caller([&]() -> void
                     { caller_result.store(CallAdd(source.address, 1, 2)); });

  const bool entered = WaitUntil(
      [&]() -> bool { return inside.load(std::memory_order_acquire); });
  std::optional<Error> disable_error;
  std::optional<Error> remove_error;
  bool remove_succeeded = false;
  if (entered)
  {
    auto disabled = DisableHook(id);
    if (!disabled) { disable_error = disabled.error(); }
    auto removed = RemoveHook(id);
    if (!removed) { remove_error = removed.error(); }
    else
    {
      remove_succeeded = true;
    }
  }
  release.store(true, std::memory_order_release);
  if (caller.joinable()) { caller.join(); }

  REQUIRE(entered);
  REQUIRE_FALSE(disable_error.has_value());
  REQUIRE_FALSE(remove_succeeded);
  REQUIRE(remove_error.has_value());
  if (remove_error)
  {
    CHECK(remove_error->Code() == ErrorCode::ReclamationDeferred);
  }
  CHECK(caller_result.load() == 103);
  CHECK(CallAdd(source.address, 1, 2) == 3);  // disable stopped new dispatches
  REQUIRE(RemoveHook(id).has_value());
  CHECK(EnableHook(id).error().Code() == ErrorCode::HookNotFound);
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 4: recursive calls through the hook, including nested
// HookContext original calls and multiple threads.
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: recursive calls through the hook",
          "[stress][stage13]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddLong();
  auto source = MakeSource(memory, code);
  constexpr int kDepthLimit = 6;

  thread_local int depth = 0;
  std::atomic<int> callbacks{0};
  std::uintptr_t target = source.address;
  auto built =
      HookBuilder{}
          .source<int (*)(int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateFunctionHook(
              [&target, &callbacks](
                  int a, int b, const HookContext<int(int, int)>& ctx) -> int
              {
                callbacks.fetch_add(1, std::memory_order_relaxed);
                if (depth < kDepthLimit)
                {
                  ++depth;
                  const int nested = CallAdd(target, a, b);
                  --depth;
                  return nested + 1;
                }
                return ctx.call_original(a, b);
              }))
          .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());

  constexpr int kThreads = 4;
  constexpr int kCallsPerThread = 40;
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
            const int a = (t * 100) + i;
            const int b = i;
            if (CallAdd(target, a, b) != a + b + kDepthLimit)
            {
              bad_results.fetch_add(1, std::memory_order_relaxed);
            }
          }
        });
  }
  for (auto& worker : workers) { worker.join(); }

  CHECK(bad_results.load() == 0);
  CHECK(callbacks.load() == kThreads * kCallsPerThread * (kDepthLimit + 1));
  REQUIRE(RemoveHook(id).has_value());
  CHECK(CallAdd(target, 20, 22) == 42);
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 6: repeated build/enable/disable/remove cycles.
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: repeated build/enable/disable/remove cycles",
          "[stress][stage13]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddCompact();
  auto source = MakeSource(memory, code);
  const auto original = ReadBytes(memory, source.address, code.size());

  constexpr int kCycles = 36;
  for (int cycle = 0; cycle < kCycles; ++cycle)
  {
    const int bias = 1000 + cycle;
    auto built = HookBuilder{}
                     .source<int (*)(int, int)>(source.address)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook([bias](int a, int b) -> int
                                                { return a + b + bias; }))
                     .build();
    REQUIRE(built.has_value());
    const HookId id = *built;
    CHECK(ReadBytes(memory, source.address, code.size()) == original);

    REQUIRE(EnableHook(id).has_value());
    CHECK(CallAdd(source.address, 1, 2) == 3 + bias);
    REQUIRE(DisableHook(id).has_value());
    CHECK(CallAdd(source.address, 1, 2) == 3);
    REQUIRE(EnableHook(id).has_value());
    CHECK(CallAdd(source.address, 4, 5) == 9 + bias);
    REQUIRE(RemoveHook(id).has_value());
    CHECK(CallAdd(source.address, 1, 2) == 3);
    CHECK(ReadBytes(memory, source.address, code.size()) == original);
    CHECK(EnableHook(id).error().Code() == ErrorCode::HookNotFound);
  }
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 7: resource exhaustion during trampoline allocation.
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: trampoline near-allocation exhaustion fails safe",
          "[stress][stage13][failure]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddCompact();
  auto source = MakeSource(memory, code);
  const auto original = ReadBytes(memory, source.address, code.size());

  auto faulty_owner = std::make_unique<FaultyMemoryOperations>(
      CreatePlatformMemoryOperations());
  auto* faulty = faulty_owner.get();
  fixture.UseMemoryOverride(std::move(faulty_owner));
  faulty->exhaust_near_allocation = true;

  auto refused = HookBuilder{}
                     .source<int (*)(int, int)>(source.address)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook([](int a, int b) -> int
                                                { return a + b + 1; }))
                     .build();
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().Code() == ErrorCode::MemoryNearAllocationFailed);
  CHECK(faulty->allocate_near_calls > 0);
  CHECK(CallAdd(source.address, 20, 22) == 42);
  CHECK(ReadBytes(memory, source.address, code.size()) == original);
  CHECK(EnableHook(static_cast<HookId>(source.address)).error().Code() ==
        ErrorCode::HookNotFound);

  // Exhaustion is recoverable once the allocator can satisfy a near page.
  faulty->exhaust_near_allocation = false;
  auto rebuilt = HookBuilder{}
                     .source<int (*)(int, int)>(source.address)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook([](int a, int b) -> int
                                                { return a + b + 1; }))
                     .build();
  REQUIRE(rebuilt.has_value());
  REQUIRE(EnableHook(*rebuilt).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 43);
  REQUIRE(RemoveHook(*rebuilt).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 42);
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 8: external actor changes target bytes between build and
// enable; the transaction must refuse and release the reservation.
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: external target change between build and enable",
          "[stress][stage13][failure]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddCompact();
  auto source = MakeSource(memory, code);
  const auto original = ReadBytes(memory, source.address, code.size());

  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DirectAddPlusOne))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;

  const std::array<std::byte, 1> nop{std::byte{0x90}};
  REQUIRE(WriteTarget(memory, source.address, nop).has_value());

  auto enabled = EnableHook(id);
  REQUIRE_FALSE(enabled.has_value());
  CHECK(enabled.error().Code() == ErrorCode::PatchTargetModified);
  CHECK(EnableHook(id).error().Code() == ErrorCode::HookNotFound);

  const auto after_failed_enable =
      ReadBytes(memory, source.address, nop.size());
  CHECK(after_failed_enable[0] == std::byte{0x90});

  REQUIRE(WriteTarget(memory, source.address, original).has_value());
  auto rebuilt = HookBuilder{}
                     .source<int (*)(int, int)>(source.address)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook(&DirectAddPlusOne))
                     .build();
  REQUIRE(rebuilt.has_value());
  REQUIRE(EnableHook(*rebuilt).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 43);
  REQUIRE(RemoveHook(*rebuilt).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 42);
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 9: short-lived threads exit while coordination snapshots
// and suspends process threads. Thread exit may make a coordination attempt
// refuse safely; no crash, leak, or inconsistent lifecycle state is allowed.
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: thread exits during coordination",
          "[stress][stage13]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddCompact();
  auto source = MakeSource(memory, code);
  const auto seed = StressSeed();
  CAPTURE(seed);

  ChurnThreads churn;
  churn.Start(2);
  const bool churn_started =
      WaitUntil([&]() -> bool
                { return churn.spawned.load(std::memory_order_relaxed) >= 4; });
  REQUIRE(churn_started);

  int successes = 0;
  int coordination_refusals = 0;
  std::optional<Error> unexpected_error;
  HookId pending_id = kInvalidHookId;
  bool pending = false;

  constexpr int kMaxAttempts = 48;
  for (int attempt = 0; attempt < kMaxAttempts; ++attempt)
  {
    if (pending)
    {
      auto removed = RemoveHook(pending_id);
      if (removed) { pending = false; }
      else if (removed.error().Code() == ErrorCode::ReclamationDeferred ||
               IsCoordinationRefusal(removed.error()))
      {
        continue;
      }
      else
      {
        unexpected_error = removed.error();
        break;
      }
    }

    auto built =
        HookBuilder{}
            .source<int (*)(int, int)>(source.address)
            .patch_with_cold()
            .jump_with_inline()
            .target(CreateFunctionHook(
                [](int a, int b, const HookContext<int(int, int)>& ctx) -> int
                { return ctx.call_original(a, b) + 1; }))
            .build();
    if (!built)
    {
      unexpected_error = built.error();
      break;
    }
    const HookId id = *built;
    auto enabled = EnableHook(id);
    if (!enabled)
    {
      if (!IsCoordinationRefusal(enabled.error()))
      {
        unexpected_error = enabled.error();
        break;
      }
      ++coordination_refusals;
      // Verified rollback released the reservation; target remains original.
      CHECK(CallAdd(source.address, 20, 22) == 42);
      if (EnableHook(id).error().Code() != ErrorCode::HookNotFound)
      {
        unexpected_error = Error{ErrorCode::InternalInvariantViolated,
                                 "enable refusal did not release reservation"};
        break;
      }
      continue;
    }

    ++successes;
    CHECK(CallAdd(source.address, 20, 22) == 43);
    auto removed = RemoveHook(id);
    if (removed)
    {
      pending = false;
      continue;
    }
    if (removed.error().Code() == ErrorCode::ReclamationDeferred ||
        IsCoordinationRefusal(removed.error()))
    {
      ++coordination_refusals;
      pending = true;
      pending_id = id;
      // Stop once the churn has exercised both coordination refusals and
      // successes; remaining cleanup runs after the churn threads stop.
      if (successes >= 2) { break; }
      continue;
    }
    unexpected_error = removed.error();
    break;
  }

  churn.Stop();

  bool cleanup_ok = true;
  if (pending)
  {
    // With no other threads alive, removal must complete deterministically.
    auto removed = RemoveHook(pending_id);
    cleanup_ok = removed.has_value();
  }

  CAPTURE(successes, coordination_refusals);
  REQUIRE_FALSE(unexpected_error.has_value());
  // Under churn every attempt may safely refuse (thread snapshots change
  // between enumeration and OpenThread/SuspendThread); either outcome is a
  // valid exercise of the exit-during-coordination path.
  CHECK((successes + coordination_refusals) > 0);
  CHECK(cleanup_ok);

  // With the churn threads gone, the same lifecycle must now succeed
  // deterministically and leave the target restored.
  auto rebuilt =
      HookBuilder{}
          .source<int (*)(int, int)>(source.address)
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateFunctionHook(
              [](int a, int b, const HookContext<int(int, int)>& ctx) -> int
              { return ctx.call_original(a, b) + 1; }))
          .build();
  REQUIRE(rebuilt.has_value());
  REQUIRE(EnableHook(*rebuilt).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 43);
  REQUIRE(RemoveHook(*rebuilt).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 42);
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 10: closure destruction happens only after all in-flight
// calls drain and the deferred removal is retried.
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: closure lives until in-flight calls drain",
          "[stress][stage13][lifetime]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddLong();
  auto source = MakeSource(memory, code);

  struct LifeToken
  {
    LifeToken() = default;
    LifeToken(const LifeToken&) = delete;
    auto operator=(const LifeToken&) -> LifeToken& = delete;
    LifeToken(LifeToken&&) = delete;
    auto operator=(LifeToken&&) -> LifeToken& = delete;

    std::atomic<bool>* destroyed = nullptr;
    ~LifeToken()
    {
      if (destroyed != nullptr)
      {
        destroyed->store(true, std::memory_order_release);
      }
    }
  };

  std::atomic<bool> destroyed{false};
  std::atomic<int> entered{0};
  std::atomic<bool> release{false};
  auto token = std::make_shared<LifeToken>();
  token->destroyed = &destroyed;

  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(
                       [token, &entered, &release](int a, int b) -> int
                       {
                         entered.fetch_add(1, std::memory_order_relaxed);
                         while (!release.load(std::memory_order_acquire))
                         {
                           std::this_thread::sleep_for(kWaitSlice);
                         }
                         return a + b + 100;
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  token.reset();  // only the hook-owned closure keeps the token alive
  REQUIRE(EnableHook(id).has_value());

  constexpr int kCallers = 4;
  std::array<std::atomic<int>, kCallers> results{};
  std::vector<std::thread> callers;
  callers.reserve(kCallers);
  for (int i = 0; i < kCallers; ++i)
  {
    callers.emplace_back(
        [&, i]() -> void
        {
          results.at(static_cast<std::size_t>(i))
              .store(CallAdd(source.address, i, 2));
        });
  }

  const bool all_entered = WaitUntil(
      [&]() -> bool
      { return entered.load(std::memory_order_relaxed) == kCallers; });
  std::optional<Error> remove_error;
  bool remove_succeeded = false;
  bool destroyed_while_inflight = destroyed.load(std::memory_order_acquire);
  if (all_entered)
  {
    auto removed = RemoveHook(id);
    if (!removed) { remove_error = removed.error(); }
    else
    {
      remove_succeeded = true;
    }
    destroyed_while_inflight = destroyed.load(std::memory_order_acquire);
  }
  release.store(true, std::memory_order_release);
  for (auto& caller : callers) { caller.join(); }

  REQUIRE(all_entered);
  REQUIRE_FALSE(remove_succeeded);
  REQUIRE(remove_error.has_value());
  if (remove_error)
  {
    CHECK(remove_error->Code() == ErrorCode::ReclamationDeferred);
  }
  CHECK_FALSE(destroyed_while_inflight);
  CHECK_FALSE(destroyed.load(std::memory_order_acquire));
  for (int i = 0; i < kCallers; ++i)
  {
    CHECK(results.at(static_cast<std::size_t>(i)).load() == i + 102);
  }
  CHECK(CallAdd(source.address, 20, 22) == 42);  // disabled by RemoveHook

  REQUIRE(RemoveHook(id).has_value());
  CHECK(destroyed.load(std::memory_order_acquire));
  CHECK(EnableHook(id).error().Code() == ErrorCode::HookNotFound);
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 11: a pre-existing unexpected target patch is rejected
// during build without modifying the target or reserving the ID.
//------------------------------------------------------------------------------
TEST_CASE(
    "Stage 13 stress: pre-existing INT3 target patch is rejected at build",
    "[stress][stage13][failure]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto trap = CodeInt3Trap();
  auto source = MakeSource(memory, trap);
  const auto trap_before = ReadBytes(memory, source.address, trap.size());

  // Test the public builder path against the pre-existing 0xCC patch.
  auto refused = HookBuilder{}
                     .source<int (*)(int, int)>(source.address)
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateFunctionHook([](int a, int b) -> int
                                                { return a + b + 1; }))
                     .build();
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().Code() == ErrorCode::RelocationUnsupportedPattern);
  CHECK(ReadBytes(memory, source.address, trap.size()) == trap_before);
  CHECK(EnableHook(static_cast<HookId>(source.address)).error().Code() ==
        ErrorCode::HookNotFound);

  // Repairing the target permits a normal build/enable/remove lifecycle.
  auto good = CodeAddCompact();
  REQUIRE(WriteTarget(memory, source.address, good).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 42);
  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook(&DirectAddPlusOne))
                   .build();
  REQUIRE(built.has_value());
  REQUIRE(EnableHook(*built).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 43);
  REQUIRE(RemoveHook(*built).has_value());
  CHECK(CallAdd(source.address, 20, 22) == 42);
}

//------------------------------------------------------------------------------
// PRD §13.2 scenario 12: rollback failure injection at hook level. The commit
// write succeeds, the flush fails, and the rollback write also fails: the
// transaction reports an indeterminate outcome and the registry quarantines
// the entry instead of releasing ownership.
//------------------------------------------------------------------------------
TEST_CASE("Stage 13 stress: failed rollback quarantines an owned hook",
          "[stress][stage13][failure]")  // NOLINT
{
  const Fixture fixture;
  auto& memory = *fixture.memory;
  auto code = CodeAddCompact();
  auto source = MakeSource(memory, code);

  auto faulty_owner = std::make_unique<FaultyMemoryOperations>(
      CreatePlatformMemoryOperations());
  auto* faulty = faulty_owner.get();
  fixture.UseMemoryOverride(std::move(faulty_owner));

  auto built = HookBuilder{}
                   .source<int (*)(int, int)>(source.address)
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateFunctionHook([](int a, int b) -> int
                                              { return a + b + 1; }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;

  // Build has finished its trampoline/stub writes and flushes. Enable's
  // commit is the next write followed by its WriteBytes flush; the rollback
  // write is the write after that.
  const int baseline_writes = faulty->write_calls;
  const int baseline_flushes = faulty->flush_calls;
  faulty->fail_flush_on = baseline_flushes + 1;
  faulty->fail_write_on = baseline_writes + 2;

  auto enabled = EnableHook(id);
  REQUIRE_FALSE(enabled.has_value());
  CHECK(enabled.error().Code() == ErrorCode::MemoryWriteFailed);
  CHECK(enabled.error().IsFailure());

  // The registry quarantines the entry: ownership is retained, not released.
  const auto target_after = ReadBytes(memory, source.address, 5);
  CHECK(target_after[0] == std::byte{0xE9});
  CHECK(EnableHook(id).error().Code() == ErrorCode::HookInvalid);
  CHECK(DisableHook(id).error().Code() == ErrorCode::HookInvalid);
  CHECK(RemoveHook(id).error().Code() == ErrorCode::HookInvalid);
  CHECK_FALSE(GetOriginal<int(int, int)>(id).has_value());
}
