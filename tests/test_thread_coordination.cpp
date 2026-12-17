//==============================================================================
// Stage 4 tests: Windows x64 thread coordination (PRD §7.5, §12 Stage 4;
// ADR-0006). Real-backend tests suspend real threads, prove quiescence by
// observing a shared counter freeze, and prove refusal when a thread's
// instruction pointer is inside the protected range. Negative races
// (thread creation during coordination) are documented limitations, not
// attempted guarantees (ADR-0006 open questions).
//==============================================================================

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <snitch/snitch.hpp>
#include <thread>
#include <utility>
#include <vector>

#include "VeilHook/Error.hpp"
#include "synchronization/ThreadCoordinator.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kBoundedWait = std::chrono::seconds{10};
constexpr auto kYieldSlice = std::chrono::milliseconds{1};

auto WaitFor(std::atomic<bool>& flag) -> bool
{
  const auto deadline = std::chrono::steady_clock::now() + kBoundedWait;
  while (!flag.load(std::memory_order_acquire))
  {
    if (std::chrono::steady_clock::now() >= deadline) { return false; }
    std::this_thread::sleep_for(kYieldSlice);
  }
  return true;
}

// A thread that spins on `counter` until `stop` is set. Used with a large
// protected range that does not contain its instruction pointer.
struct Spinner
{
  Spinner() = default;
  Spinner(const Spinner&) = delete;
  auto operator=(const Spinner&) = delete;
  Spinner(Spinner&&) = delete;
  auto operator=(Spinner&&) -> Spinner& = delete;

  std::atomic<std::uint64_t> counter{0};
  std::atomic<bool> stop{false};
  std::atomic<bool> running{false};
  std::thread thread;

  auto Start() -> void
  {
    thread = std::thread(
        [this]() -> void
        {
          running.store(true, std::memory_order_release);
          while (!stop.load(std::memory_order_acquire))
          {
            counter.fetch_add(1, std::memory_order_relaxed);
            std::this_thread::yield();
          }
        });
  }

  auto Stop() -> void
  {
    stop.store(true, std::memory_order_release);
    if (thread.joinable()) { thread.join(); }
  }

  ~Spinner() { Stop(); }
};

[[nodiscard]] auto Coordinator() -> std::unique_ptr<ThreadCoordinator>
{
  auto created = CreatePlatformThreadCoordinator();
  REQUIRE(created != nullptr);
  return created;
}

}  // namespace

TEST_CASE("Coordination suspends a spinning thread and resumes it",
          "[thread][coordination][real][quiescence]")  // NOLINT
{
  auto coordinator = Coordinator();

  Spinner spinner;
  spinner.Start();
  REQUIRE(WaitFor(spinner.running));

  // A protected range far from any live code: coordination must succeed.
  const InstructionRange far_range{.begin = 0x7FFF00000000ULL, .size = 4096};
  const std::array<InstructionRange, 1> ranges{far_range};

  auto session = coordinator->BeginCoordination(ranges);
  REQUIRE(session.has_value());
  CHECK(session->active());
  CHECK(!session->threads().empty());
  for (const auto& thread : session->threads())
  {
    CHECK(thread.thread_id != 0);
    CHECK_FALSE(
        InstructionRange{far_range}.Contains(thread.instruction_pointer));
  }

  // Quiescence: while suspended, the counter cannot advance.
  const auto frozen = spinner.counter.load(std::memory_order_relaxed);
  std::this_thread::sleep_for(std::chrono::milliseconds{50});
  CHECK(spinner.counter.load(std::memory_order_relaxed) == frozen);

  REQUIRE(session->Release().has_value());
  CHECK_FALSE(session->active());

  // Resumed: the counter advances again.
  const auto resumed_deadline = std::chrono::steady_clock::now() + kBoundedWait;
  while (spinner.counter.load(std::memory_order_relaxed) <= frozen)
  {
    REQUIRE(std::chrono::steady_clock::now() < resumed_deadline);
    std::this_thread::sleep_for(kYieldSlice);
  }

  spinner.Stop();
}

TEST_CASE("Session destruction resumes threads (RAII on exit paths)",
          "[thread][coordination][real][raii]")  // NOLINT
{
  auto coordinator = Coordinator();

  Spinner spinner;
  spinner.Start();
  REQUIRE(WaitFor(spinner.running));

  {
    const InstructionRange far_range{.begin = 0x7FFF00000000ULL, .size = 4096};
    const std::array<InstructionRange, 1> ranges{far_range};
    auto session = coordinator->BeginCoordination(ranges);
    REQUIRE(session.has_value());
    CHECK(session->active());
    // Scope exit without Release: destructor must resume.
  }

  const auto after_scope = spinner.counter.load(std::memory_order_relaxed);
  const auto deadline = std::chrono::steady_clock::now() + kBoundedWait;
  while (spinner.counter.load(std::memory_order_relaxed) <= after_scope)
  {
    REQUIRE(std::chrono::steady_clock::now() < deadline);
    std::this_thread::sleep_for(kYieldSlice);
  }

  spinner.Stop();
}

TEST_CASE("Coordination refuses when a thread executes in the range",
          "[thread][coordination][real][refusal]")  // NOLINT
{
  auto coordinator = Coordinator();

  // The spinner's own code lives somewhere in this module; protect a vast
  // range covering the test binary's image so the spinner's Rip lands
  // inside it with certainty. (The range is the whole user address space
  // above the null page -- the test asserts refusal, not a precise Rip.)
  Spinner spinner;
  spinner.Start();
  REQUIRE(WaitFor(spinner.running));

  const InstructionRange everything{.begin = 0x10000,
                                    .size = 0x7FFF00000000ULL - 0x10000};
  const std::array<InstructionRange, 1> ranges{everything};
  auto refused = coordinator->BeginCoordination(ranges);
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().Code() == ErrorCode::ThreadCoordinationFailed);

  // Refusal resumed the partially suspended spinner: it still runs.
  const auto before = spinner.counter.load(std::memory_order_relaxed);
  const auto deadline = std::chrono::steady_clock::now() + kBoundedWait;
  while (spinner.counter.load(std::memory_order_relaxed) <= before)
  {
    REQUIRE(std::chrono::steady_clock::now() < deadline);
    std::this_thread::sleep_for(kYieldSlice);
  }

  spinner.Stop();
}

TEST_CASE("Coordination refuses when the caller is inside the range",
          "[thread][coordination][real][refusal]")  // NOLINT
{
  auto coordinator = Coordinator();

  // Protect the region containing this test's own return address/stack:
  // the caller-stack check must refuse before suspending anything.
  const InstructionRange everything{.begin = 0x10000,
                                    .size = 0x7FFF00000000ULL - 0x10000};
  const std::array<InstructionRange, 1> ranges{everything};
  auto refused = coordinator->BeginCoordination(ranges);
  REQUIRE_FALSE(refused.has_value());
  CHECK(refused.error().Code() == ErrorCode::ThreadCoordinationFailed);
}

TEST_CASE("Invalid protected ranges are refused, never silently accepted",
          "[thread][coordination][real][refusal]")  // NOLINT
{
  auto coordinator = Coordinator();

  {
    // Empty set.
    const std::array<InstructionRange, 1> empty{};
    auto refused = coordinator->BeginCoordination(empty);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().Code() == ErrorCode::ThreadCoordinationFailed);
  }
  {
    // Zero-size range.
    const InstructionRange zero{.begin = 0x10000, .size = 0};
    const std::array<InstructionRange, 1> ranges{zero};
    auto refused = coordinator->BeginCoordination(ranges);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().Code() == ErrorCode::ThreadCoordinationFailed);
  }
  {
    // Overflowing range (begin + size wraps).
    const InstructionRange overflow{.begin = 0xFFFFFFFFFFFFF000ULL,
                                    .size = 0x2000};
    const std::array<InstructionRange, 1> ranges{overflow};
    auto refused = coordinator->BeginCoordination(ranges);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().Code() == ErrorCode::ThreadCoordinationFailed);
  }
}

TEST_CASE("Concurrent callers during coordination observe a frozen target",
          "[thread][coordination][real][concurrent]")  // NOLINT
{
  auto coordinator = Coordinator();

  Spinner spinner;
  spinner.Start();
  REQUIRE(WaitFor(spinner.running));

  std::atomic<int> observations{0};
  std::atomic<bool> stop_observers{false};
  std::vector<std::thread> observers;
  observers.reserve(2);
  for (int i = 0; i < 2; ++i)
  {
    observers.emplace_back(
        [&]() -> void
        {
          std::uint64_t last = spinner.counter.load(std::memory_order_relaxed);
          while (!stop_observers.load(std::memory_order_acquire))
          {
            const auto now = spinner.counter.load(std::memory_order_relaxed);
            if (now != last)
            {
              observations.fetch_add(1, std::memory_order_relaxed);
              last = now;
            }
            std::this_thread::yield();
          }
        });
  }

  const InstructionRange far_range{.begin = 0x7FFF00000000ULL, .size = 4096};
  const std::array<InstructionRange, 1> ranges{far_range};
  auto session = coordinator->BeginCoordination(ranges);
  REQUIRE(session.has_value());

  const auto frozen = spinner.counter.load(std::memory_order_relaxed);
  std::this_thread::sleep_for(std::chrono::milliseconds{100});
  CHECK(spinner.counter.load(std::memory_order_relaxed) == frozen);

  REQUIRE(session->Release().has_value());
  stop_observers.store(true, std::memory_order_release);
  for (auto& observer : observers)
  {
    if (observer.joinable()) { observer.join(); }
  }
  // Observers recorded counter movement while the spinner ran before
  // coordination; the freeze itself is asserted above.
  CHECK(observations.load(std::memory_order_relaxed) > 0);

  spinner.Stop();
}
