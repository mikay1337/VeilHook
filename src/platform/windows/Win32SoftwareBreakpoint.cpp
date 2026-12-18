//==============================================================================
// Win32 software-breakpoint backend (Stage 10; ADR-0010).
//
// Owns the Windows surface of the software-breakpoint strategy:
//   - RegisterSoftwareBreakpointHandler: AddVectoredExceptionHandler(1, ...)
//     registration (first-in-chain; handlers installed earlier still run
//     first, and a debugger sees the exception only if it is earlier).
//   - SoftwareBreakpointHandler: the vectored exception handler. It
//     recognizes STATUS_BREAKPOINT whose ExceptionAddress matches a
//     registered armed slot, builds the Stage 9 X64SavedContext from the
//     faulting CONTEXT, invokes the register thunk, writes the (possibly
//     mutated) context back, and redirects RIP to the slot's trampoline
//     (which executes the relocated original instruction and transfers to
//     the continuation). Everything else is forwarded untouched
//     (EXCEPTION_CONTINUE_SEARCH) -- unrelated exceptions are never
//     swallowed, and a foreign 0xCC byte is never claimed.
//
// The handler path performs NO allocation, NO blocking lock, and NO Win32
// calls beyond editing the faulting CONTEXT -- it reads the lock-free slot
// array and invokes the user callback inline on the faulting thread. A
// throwing callback is terminated inside the typed thunk (RegisterHookThunk
// catches and calls std::terminate, Stage 6/9 policy: unwinding across a
// synthetic dispatch frame is undefined).
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <utility>

#include "breakpoint/BreakpointRegistry.hpp"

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

// STATUS_BREAKPOINT (0x80000003).
constexpr auto kStatusBreakpoint = std::uint64_t{0x80000003UL};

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

  // Filter: breakpoints only. Everything else (including STATUS_SINGLE_STEP
  // from a debugger or the OS) is forwarded untouched.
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
