//==============================================================================
// Unsupported-configuration hardware-breakpoint stub (Stage 11).
//
// On configurations without the Windows x64 backend there are no supported
// debug registers; the capability is absent, so builds fail with
// BreakpointScopeUnsupported before this backend is used. The stub keeps the
// factory link-complete without pretending debug-register support exists
// (PRD §10.3: unsupported functionality returns capability errors, never
// placeholder code).
//==============================================================================

#include "breakpoint/HardwareBreakpointBackend.hpp"

namespace VeilHook::detail
{

namespace
{

class UnsupportedHardwareBreakpointBackend final
    : public HardwareBreakpointBackend
{
 public:
  auto CaptureCurrentThread() -> Result<HardwareThreadIdentity> override
  {
    return Fail(ErrorCode::BreakpointScopeUnsupported,
                "hardware breakpoints are not supported in this "
                "configuration");
  }

  [[nodiscard]] auto CurrentThreadId() const noexcept -> std::uint64_t override
  { return 0; }

  [[nodiscard]] auto IsThreadExited(
      const HardwareThreadIdentity& /*owner*/) const noexcept -> bool override
  { return true; }

  auto ProgramThread(const HardwareThreadIdentity& /*owner*/,
                     const HardwareDebugProgram& /*program*/)
      -> Result<void> override
  {
    return Fail(ErrorCode::BreakpointScopeUnsupported,
                "hardware breakpoints are not supported in this "
                "configuration");
  }

  auto ReleaseThread(HardwareThreadIdentity& owner) noexcept -> void override
  { owner = {}; }
};

}  // namespace

auto CreatePlatformHardwareBreakpointBackend()
    -> std::unique_ptr<HardwareBreakpointBackend>
{ return std::make_unique<UnsupportedHardwareBreakpointBackend>(); }

}  // namespace VeilHook::detail
