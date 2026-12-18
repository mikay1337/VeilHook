// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_HARDWAREBREAKPOINTBACKEND_HPP
#define VEILHOOK_HARDWAREBREAKPOINTBACKEND_HPP

//==============================================================================
// Stage 11 hardware-breakpoint platform backend seam (PRD §6.8, §12 Stage 11;
// ADR-0010).
//
// Core breakpoint code never calls Win32 directly (PRD §10.3). The registry
// owns breakpoint records and per-thread slot allocation; the backend owns the
// OS-specific debug-register access:
//   - CaptureCurrentThread opens a stable owner handle for the calling thread
//     (thread IDs can be reused, handles cannot);
//   - IsThreadExited lets lifecycle calls treat an exited owner's debug
//     registers as already gone;
//   - ProgramThread writes the complete DR0-DR3/DR7 state for one owner thread
//     (current-thread direct or cross-thread suspend/get/set/resume);
//   - ReleaseThread closes the captured handle.
//
// Windows x64 exposes four per-thread debug registers (DR0-DR3). Hardware
// breakpoints are a trigger mechanism, not a patch: no bytes are written and
// no trampoline is created. The handler edits the faulting CONTEXT directly.
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>

#include "VeilHook/Breakpoint.hpp"
#include "VeilHook/Error.hpp"

namespace VeilHook::detail
{

inline constexpr std::size_t kHardwareDebugRegisterCount = 4;

// One DR0-DR3 slot configuration.
struct HardwareDebugSlot
{
  bool enabled = false;
  std::uintptr_t address = 0;
  BreakpointType type = BreakpointType::Execute;
  std::uint8_t size = 1;  // 1, 2, 4 or 8 bytes.
};

// The complete DR0-DR3/DR7 programming for one thread. The four slots are
// ordered DR0..DR3.
struct HardwareDebugProgram
{
  std::array<HardwareDebugSlot, kHardwareDebugRegisterCount> slots{};
};

// Opaque owning-thread identity: an OS handle kept open for the lifetime of
// one enabled hardware breakpoint, plus the thread id captured with it.
struct HardwareThreadIdentity
{
  void* handle = nullptr;
  std::uint64_t thread_id = 0;
};

// Converts a program into the x64 DR7 control word (local enable bits plus
// per-register RW/LEN fields). Execute uses RW=00 and LEN=00 (size must be 1);
// Write uses RW=01; ReadWrite uses RW=11. Length encoding: 1->00, 2->01,
// 8->10, 4->11.
[[nodiscard]] constexpr auto EncodeDebugControl(
    const HardwareDebugProgram& program) noexcept -> std::uint64_t
{
  std::uint64_t dr7 = 0;
  for (std::size_t index = 0; index < kHardwareDebugRegisterCount; ++index)
  {
    const HardwareDebugSlot& slot = program.slots[index];
    if (!slot.enabled) { continue; }
    dr7 |= (std::uint64_t{1} << (index * 2));
    if (slot.type == BreakpointType::Execute) { continue; }

    std::uint64_t length = 0;
    switch (slot.size)
    {
      case 1: length = 0; break;
      case 2: length = 1; break;
      case 4: length = 3; break;
      case 8: length = 2; break;
      default: length = 0; break;
    }
    const auto shift = std::uint64_t{16} + (index * 4);
    const std::uint64_t rw = (slot.type == BreakpointType::Write) ? 1ULL : 3ULL;
    dr7 |= (rw << shift) | (length << (shift + 2));
  }
  return dr7;
}

class HardwareBreakpointBackend
{
 public:
  HardwareBreakpointBackend() = default;
  virtual ~HardwareBreakpointBackend() = default;
  HardwareBreakpointBackend(const HardwareBreakpointBackend&) = delete;
  auto operator=(const HardwareBreakpointBackend&)
      -> HardwareBreakpointBackend& = delete;
  HardwareBreakpointBackend(HardwareBreakpointBackend&&) = delete;
  auto operator=(HardwareBreakpointBackend&&)
      -> HardwareBreakpointBackend& = delete;

  // Opens a stable handle for the calling thread. Does not touch debug
  // registers.
  [[nodiscard]] virtual auto CaptureCurrentThread()
      -> Result<HardwareThreadIdentity> = 0;

  [[nodiscard]] virtual auto CurrentThreadId() const noexcept
      -> std::uint64_t = 0;

  [[nodiscard]] virtual auto IsThreadExited(
      const HardwareThreadIdentity& owner) const noexcept -> bool = 0;

  // Writes DR0-DR3/DR7 for `owner` from `program`. A no-op (Ok) when the owner
  // thread has already exited, because its debug registers no longer exist.
  [[nodiscard]] virtual auto ProgramThread(const HardwareThreadIdentity& owner,
                                           const HardwareDebugProgram& program)
      -> Result<void> = 0;

  virtual auto ReleaseThread(HardwareThreadIdentity& owner) noexcept
      -> void = 0;
};

[[nodiscard]] auto CreatePlatformHardwareBreakpointBackend()
    -> std::unique_ptr<HardwareBreakpointBackend>;

}  // namespace VeilHook::detail

#endif  // VEILHOOK_HARDWAREBREAKPOINTBACKEND_HPP
