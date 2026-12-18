//==============================================================================
// Win32 breakpoint backend (Stages 10-11; ADR-0010).
//
// Owns the Windows exception surface of both trigger kinds:
//   - RegisterSoftwareBreakpointHandler: AddVectoredExceptionHandler(1, ...)
//     registration (first-in-chain; handlers installed earlier still run
//     first, and a debugger sees the exception only if it is earlier).
//   - SoftwareBreakpointHandler: recognizes STATUS_BREAKPOINT whose
//     ExceptionAddress matches a registered armed software slot, builds the
//     Stage 9 X64SavedContext from the faulting CONTEXT, invokes the register
//     thunk, writes the (possibly mutated) context back, and redirects RIP to
//     the slot's trampoline.
//   - HardwareSingleStepHandler: recognizes STATUS_SINGLE_STEP only when DR6
//     reports a debug-register bit owned by an armed hardware slot on the
//     current thread. Execute hits deliver the pre-execution context (Rip =
//     site) and set RF on resume; Write/ReadWrite hits deliver the
//     post-access context (Rip = next instruction). All matching owned slots
//     are dispatched, handled DR6 bits are cleared, and DR0-DR3/DR7 are
//     reconciled from the registry before continuing.
//   - Everything else is forwarded untouched (EXCEPTION_CONTINUE_SEARCH) --
//     unrelated exceptions are never swallowed, and a foreign 0xCC or
//     foreign single-step is never claimed.
//
// The handler path performs NO allocation, NO blocking lock, and NO Win32
// calls beyond GetCurrentThreadId and editing the faulting CONTEXT -- it
// reads the lock-free slot array and invokes the user callback inline on the
// faulting thread. A throwing callback is terminated inside the typed thunk
// (RegisterHookThunk catches and calls std::terminate, Stage 6/9 policy:
// unwinding across a synthetic dispatch frame is undefined).
//==============================================================================

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>
#include <utility>

#include "breakpoint/BreakpointRegistry.hpp"
#include "breakpoint/HardwareBreakpointBackend.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/RegisterContext.hpp"

namespace VeilHook::detail
{

namespace
{

// STATUS_BREAKPOINT (0x80000003) and STATUS_SINGLE_STEP (0x80000004).
constexpr auto kStatusBreakpoint = std::uint64_t{0x80000003UL};
constexpr auto kStatusSingleStep = std::uint64_t{0x80000004UL};
// x64 RF (resume flag): suppresses the execution breakpoint for one
// instruction after an Execute hit.
constexpr auto kRflagsResumeFlag = DWORD{0x00010000UL};

// Builds the canonical Stage 9 saved context from a faulting Windows CONTEXT.
// XMM0..XMM5 are copied as 16-byte lanes; EFlags widens to the 64-bit rflags
// slot (high half zero); rip = the site address; rsp = the faulting stack
// pointer (read-only through the public types).
[[nodiscard]] auto SavedContextFromContext(const CONTEXT& context,
                                           std::uint64_t site) noexcept
    -> X64SavedContext
{
  X64SavedContext saved{};
  saved.gprs[0] = context.Rax;
  saved.gprs[1] = context.Rcx;
  saved.gprs[2] = context.Rdx;
  saved.gprs[3] = context.Rbx;
  saved.gprs[4] = context.Rsp;
  saved.gprs[5] = context.Rbp;
  saved.gprs[6] = context.Rsi;
  saved.gprs[7] = context.Rdi;
  saved.gprs[8] = context.R8;
  saved.gprs[9] = context.R9;
  saved.gprs[10] = context.R10;
  saved.gprs[11] = context.R11;
  saved.gprs[12] = context.R12;
  saved.gprs[13] = context.R13;
  saved.gprs[14] = context.R14;
  saved.gprs[15] = context.R15;
  saved.rflags = static_cast<std::uint64_t>(context.EFlags);
  saved.rip = site;
  // CONTEXT.Xmm0 is the first of 16 consecutive M128A lanes.
  std::memcpy(saved.xmm.data(), &context.Xmm0,
              kXmmRegisterCount * sizeof(saved.xmm[0]));
  return saved;
}

// Writes a (possibly mutated) saved context back into the faulting CONTEXT.
// rsp and rip are never taken from the saved context: rsp is read-only
// through the public types, and rip is set to the trampoline entry by the
// caller.
auto WriteContextBack(CONTEXT& context, const X64SavedContext& saved) noexcept
    -> void
{
  context.Rax = saved.gprs[0];
  context.Rcx = saved.gprs[1];
  context.Rdx = saved.gprs[2];
  context.Rbx = saved.gprs[3];
  // gprs[4] is rsp: read-only, deliberately not written back.
  context.Rbp = saved.gprs[5];
  context.Rsi = saved.gprs[6];
  context.Rdi = saved.gprs[7];
  context.R8 = saved.gprs[8];
  context.R9 = saved.gprs[9];
  context.R10 = saved.gprs[10];
  context.R11 = saved.gprs[11];
  context.R12 = saved.gprs[12];
  context.R13 = saved.gprs[13];
  context.R14 = saved.gprs[14];
  context.R15 = saved.gprs[15];
  context.EFlags = static_cast<DWORD>(saved.rflags & 0xFFFFFFFFULL);
  std::memcpy(&context.Xmm0, saved.xmm.data(),
              kXmmRegisterCount * sizeof(saved.xmm[0]));
}

auto HardwareSingleStepHandler(EXCEPTION_POINTERS* info) -> LONG
{
  const EXCEPTION_RECORD& record = *info->ExceptionRecord;
  CONTEXT& context = *info->ContextRecord;
  if (record.ExceptionCode != kStatusSingleStep)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  // Only debug-register trigger bits are ours; a debugger single-step (BS)
  // or an unrelated single-step is forwarded untouched.
  const auto dr6 = static_cast<std::uint64_t>(context.Dr6);
  if ((dr6 & 0xFULL) == 0) { return EXCEPTION_CONTINUE_SEARCH; }

  auto& registry = BreakpointRegistryInstance();
  registry.EnterHandler();

  std::array<BreakpointSlot*, kHardwareDebugRegisterCount> matches{};
  const auto thread_id = static_cast<std::uint64_t>(::GetCurrentThreadId());
  auto match_count = registry.LookupHardware(thread_id, dr6, matches);
  if (match_count == 0)
  {
    registry.LeaveHandler();
    return EXCEPTION_CONTINUE_SEARCH;
  }
  match_count = std::min(match_count, matches.size());

  // Snapshot the delivery context through the Stage 9 representation. For
  // Execute hits Rip is the site; for data hits it is the next instruction.
  X64SavedContext saved =
      SavedContextFromContext(context, static_cast<std::uint64_t>(context.Rip));
  bool any_dispatch = false;
  bool any_execute = false;
  for (std::size_t index = 0; index < match_count; ++index)
  {
    const BreakpointSlot* slot = matches[index];
    if (slot == nullptr) { continue; }
    if (slot->hardware_type == BreakpointType::Execute) { any_execute = true; }
    if (!slot->dispatching.load(std::memory_order_acquire)) { continue; }
    void* const bundle = slot->register_bundle;
    const auto callback = slot->callback_address;
    if (bundle == nullptr || callback == 0) { continue; }

    any_dispatch = true;
    auto* control = static_cast<RegisterHookBundleBase*>(bundle);
    control->control.inflight.fetch_add(1, std::memory_order_acq_rel);
    using ThunkFn = void (*)(void*, X64SavedContext*);
    auto* thunk = reinterpret_cast<ThunkFn>(callback);  // NOLINT
    thunk(bundle, &saved);
  }

  if (any_dispatch) { WriteContextBack(context, saved); }
  if (any_execute) { context.EFlags |= kRflagsResumeFlag; }

  // Clear the handled B bits and reconcile DR state from the authoritative
  // registry (a concurrent Disable/Remove or callback edit wins over stale
  // debug-register values captured at exception entry).
  HardwareDebugProgram program{};
  registry.BuildHardwareProgram(thread_id, program);
  context.Dr0 = program.slots[0].enabled
                    ? static_cast<DWORD64>(program.slots[0].address)
                    : 0;
  context.Dr1 = program.slots[1].enabled
                    ? static_cast<DWORD64>(program.slots[1].address)
                    : 0;
  context.Dr2 = program.slots[2].enabled
                    ? static_cast<DWORD64>(program.slots[2].address)
                    : 0;
  context.Dr3 = program.slots[3].enabled
                    ? static_cast<DWORD64>(program.slots[3].address)
                    : 0;
  context.Dr7 = EncodeDebugControl(program);
  context.Dr6 &= ~static_cast<DWORD64>(0xFULL);

  registry.LeaveHandler();
  return static_cast<LONG>(EXCEPTION_CONTINUE_EXECUTION);
}

auto SoftwareBreakpointHandler(EXCEPTION_POINTERS* info) -> LONG
{
  // Defensive: never dereference a malformed record set.
  if (info == nullptr || info->ExceptionRecord == nullptr ||
      info->ContextRecord == nullptr)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const EXCEPTION_RECORD& record = *info->ExceptionRecord;
  CONTEXT& context = *info->ContextRecord;

  if (record.ExceptionCode == kStatusSingleStep)
  {
    return HardwareSingleStepHandler(info);
  }

  // Filter: software breakpoints only. Everything else (including unrelated
  // STATUS_SINGLE_STEP from a debugger or the OS) is forwarded untouched.
  if (record.ExceptionCode != kStatusBreakpoint)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }

  // ExceptionAddress is the exact address of the 0xCC instruction. An
  // exception with no address (or one at an unregistered address) is not
  // ours and is forwarded.
  if (record.ExceptionAddress == nullptr) { return EXCEPTION_CONTINUE_SEARCH; }
  const auto site = reinterpret_cast<std::uintptr_t>(  // NOLINT
      record.ExceptionAddress);

  auto& registry = BreakpointRegistryInstance();
  registry.EnterHandler();
  const BreakpointSlot* slot = registry.Lookup(site);

  // Not ours: an unregistered address, a retired slot, or a slot whose 0xCC
  // is not (or no longer) claimed. Forward untouched -- never swallow.
  if (slot == nullptr || !slot->armed.load(std::memory_order_acquire) ||
      slot->trampoline_entry == 0 || slot->register_bundle == nullptr ||
      slot->callback_address == 0)
  {
    registry.LeaveHandler();
    return EXCEPTION_CONTINUE_SEARCH;
  }

  // Snapshot the dispatch fields under the epoch bracket: while
  // active_invocations > 0 the registry cannot reclaim this slot, so the
  // reads below are safe even if RemoveBreakpoint retires it concurrently.
  void* const bundle = slot->register_bundle;
  const auto callback = slot->callback_address;
  const auto trampoline_entry = slot->trampoline_entry;
  const bool dispatch = slot->dispatching.load(std::memory_order_acquire);

  if (!dispatch)
  {
    // Disable-window hit: the 0xCC is still ours, but a concurrent
    // DisableBreakpoint already stopped dispatch. Redirect through the
    // trampoline with the unmodified context (the relocated original
    // instruction still executes exactly once).
    context.Rip = trampoline_entry;
    registry.LeaveHandler();
    return EXCEPTION_CONTINUE_EXECUTION;
  }

  // Normal hit: the VEH handler increments the Stage 9 bundle's inflight
  // counter before invoking the thunk; the thunk's dispatch guard decrements
  // it exactly once on return (mirroring the generated detour's lock inc).
  auto* control = static_cast<RegisterHookBundleBase*>(bundle);
  control->control.inflight.fetch_add(1, std::memory_order_acq_rel);

  X64SavedContext saved = SavedContextFromContext(context, site);
  using ThunkFn = void (*)(void*, X64SavedContext*);
  auto* thunk = reinterpret_cast<ThunkFn>(callback);  // NOLINT
  thunk(bundle, &saved);

  WriteContextBack(context, saved);
  // Redirect: the trampoline executes the relocated original instruction
  // with the (possibly mutated) registers live, then transfers to the
  // continuation (site + instruction length).
  context.Rip = trampoline_entry;

  registry.LeaveHandler();
  return static_cast<LONG>(EXCEPTION_CONTINUE_EXECUTION);
}

}  // namespace

auto RegisterSoftwareBreakpointHandler(BreakpointRegistry& registry) noexcept
    -> bool
{
  if (registry.handler_registered()) { return true; }
  // First-in-chain (1): our handler runs before handlers installed later.
  // Handlers installed earlier still run first (ADR-0010 §3).
  void* handle = ::AddVectoredExceptionHandler(1, &SoftwareBreakpointHandler);
  if (handle == nullptr) { return false; }
  registry.SetHandlerRegistered(handle);
  return true;
}

}  // namespace VeilHook::detail
