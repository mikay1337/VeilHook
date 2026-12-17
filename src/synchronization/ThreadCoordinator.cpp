//==============================================================================
// Stage 4 coordination session bookkeeping (PRD §7.5; ADR-0006).
//
// CoordinationSession is the RAII half of the ThreadCoordinator contract:
// destruction resumes through the coordinator on every exit path, including
// failure paths (ADR-0006 item 4). Explicit Release() surfaces resume failure
// as a Result so the transaction's Resume step can report it precisely.
//==============================================================================

#include "synchronization/ThreadCoordinator.hpp"

#include <utility>

namespace VeilHook
{

VEILHOOK_API CoordinationSession::~CoordinationSession() noexcept
{
  auto released = Release();
  if (!released)
  {
    // Best-effort: nothing further can be done from a destructor.
    (void)released.error();
  }
}

VEILHOOK_API CoordinationSession::CoordinationSession(
    CoordinationSession&& other) noexcept
    : coordinator_(other.coordinator_),
      threads_(std::move(other.threads_)),
      protected_range_count_(other.protected_range_count_),
      backend_state_(std::move(other.backend_state_))
{
  other.coordinator_ = nullptr;
  other.protected_range_count_ = 0;
}

VEILHOOK_API auto CoordinationSession::operator=(
    CoordinationSession&& other) noexcept -> CoordinationSession&
{
  if (this != &other)
  {
    auto released = Release();
    if (!released) { (void)released.error(); }
    coordinator_ = other.coordinator_;
    threads_ = std::move(other.threads_);
    protected_range_count_ = other.protected_range_count_;
    backend_state_ = std::move(other.backend_state_);
    other.coordinator_ = nullptr;
    other.protected_range_count_ = 0;
  }
  return *this;
}

VEILHOOK_API CoordinationSession::CoordinationSession(
    ThreadCoordinator* coordinator, std::vector<CoordinatedThread> threads,
    std::size_t protected_range_count,
    std::unique_ptr<void, void (*)(void*) noexcept> backend_state) noexcept
    : coordinator_(coordinator),
      threads_(std::move(threads)),
      protected_range_count_(protected_range_count),
      backend_state_(std::move(backend_state))
{
}

VEILHOOK_API auto CoordinationSession::TakeBackendState() noexcept
    -> std::unique_ptr<void, void (*)(void*) noexcept>
{ return std::move(backend_state_); }

VEILHOOK_API auto CoordinationSession::RestoreBackendState(
    std::unique_ptr<void, void (*)(void*) noexcept> state) noexcept -> void
{ backend_state_ = std::move(state); }

VEILHOOK_API auto CoordinationSession::Release() noexcept -> Result<void>
{
  if (coordinator_ == nullptr) { return Ok(); }
  auto ended = coordinator_->EndCoordination(*this);
  if (!ended) { return ended; }
  coordinator_ = nullptr;
  threads_.clear();
  protected_range_count_ = 0;
  // Restore the no-op deleter so no backend deleter runs on a null pointer:
  // EndCoordination normally already took the state, so this is inert.
  backend_state_ = std::unique_ptr<void, void (*)(void*) noexcept>(
      nullptr, &NullBackendDeleter);
  return Ok();
}

VEILHOOK_API auto CoordinationSession::active() const noexcept -> bool
{ return coordinator_ != nullptr; }

VEILHOOK_API auto CoordinationSession::coordinator() const noexcept
    -> ThreadCoordinator*
{ return coordinator_; }

VEILHOOK_API auto CoordinationSession::threads() const noexcept
    -> const std::vector<CoordinatedThread>&
{ return threads_; }

VEILHOOK_API auto CoordinationSession::protected_range_count() const noexcept
    -> std::size_t
{ return protected_range_count_; }

// CreatePlatformThreadCoordinator lives in PlatformThreadCoordinator.cpp
// (backend selection, mirroring PlatformMemory.cpp) so this translation unit
// never references a backend that the current configuration did not compile.

}  // namespace VeilHook
