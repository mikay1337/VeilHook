#ifndef VEILHOOK_BREAKPOINT_HPP
#define VEILHOOK_BREAKPOINT_HPP

//==============================================================================
// Stage 10/11 breakpoints (PRD §6.8, §12 Stages 10-11; ADR-0010).
//
// A breakpoint is a trigger mechanism, not a patch or jump strategy (PRD
// §5.2). Two trigger kinds share this surface:
//
//   * Software (Stage 10): writes one 0xCC byte at the site; the process VEH
//     recognizes STATUS_BREAKPOINT only at registered armed sites, invokes the
//     register-context callback (Stage 9 verbs), and redirects the faulting
//     thread to a per-site trampoline that executes the relocated original
//     instruction(s) and transfers to the continuation.
//   * Hardware (Stage 11): programs the per-thread x64 debug registers
//     (DR0-DR3/DR7) with no byte modification and no trampoline. Supported
//     modes are Execute (1 byte), Write and ReadWrite (1/2/4/8 bytes,
//     naturally aligned); there is no read-only mode on x64. Thread scope is
//     explicit and CurrentThread only: AllThreads is rejected with
//     BreakpointScopeUnsupported, new threads do not inherit breakpoints, and
//     no process-wide coverage is claimed. Each thread has four debug slots;
//     a fifth enabled hardware breakpoint on one thread returns
//     BreakpointSlotExhausted.
//
// Hardware context delivery:
//   * Execute triggers before the instruction executes (ExceptionAddress and
//     Rip equal the site); the callback sees Rip = site, edits apply before
//     execution, and the handler sets RF so the instruction executes once
//     without retriggering.
//   * Write/ReadWrite trigger after the memory access (Rip is the next
//     instruction); no RF is needed because the access is not replayed.
//   * The handler claims STATUS_SINGLE_STEP only when DR6 reports a
//     debug-register bit owned by an armed hardware slot on the current
//     thread, clears the handled DR6 bits, dispatches every matching owned
//     slot, and reconciles DR0-DR3/DR7 from the registry before continuing.
//     Unrelated single-step exceptions are forwarded untouched.
//
// Contract notes (software):
//   * The callback receives the Stage 9 saved context built from the
//     faulting CONTEXT: rflags is the trap-pre-state (EFlags), rip is the
//     site address, rsp is the faulting stack pointer (read-only through
//     the public types). Mutable edits apply when the handler writes the
//     context back, and the relocated original instruction then executes
//     with the edited registers live.
//   * Handler order: the library registers its VEH first-in-chain
//     (AddVectoredExceptionHandler(1, ...)), so it runs before handlers
//     installed later; handlers installed earlier run first. A debugger
//     attached to the process sees EXCEPTION_BREAKPOINT at a registered
//     site only if it is first in the chain; a 0xCC byte the library does
//     not own is never touched (EXCEPTION_CONTINUE_SEARCH).
//   * Unrelated exceptions are never swallowed: anything that is not a
//     STATUS_BREAKPOINT at an armed registered site (including a
//     STATUS_BREAKPOINT at an unregistered armed byte, e.g. a debugger's
//     int3) is forwarded untouched.
//   * Only the first byte is displaced. The site must not currently contain
//     a 0xCC byte or overlap another armed breakpoint's displaced byte
//     range; overlapping registrations fail explicitly. Instructions the
//     relocation planner cannot carry (branches/calls/rets inside the
//     displaced window, system/trap instructions) are rejected with
//     BreakpointUnsupportedInstruction at build time.
//   * Reentrancy: a callback that hits its own breakpoint again (directly
//     or transitively) recurses normally (no artificial limit). A callback
//     that faults with an unrelated exception propagates as a normal
//     unhandled fault.
//   * Lifecycle mirrors hooks (ADR-0012): build() validates and reserves
//     without touching the site or debug registers; EnableBreakpoint arms on
//     the calling thread and captures that owning-thread handle;
//     DisableBreakpoint/RemoveBreakpoint may be called from any thread (the
//     owner is updated through suspend/get/set/resume) and treat an exited
//     owner gracefully; RemoveBreakpoint additionally reclaims only after the
//     handler is quiescent (epoch check) and, for software, the trampoline
//     range is coordinated.
//   * BreakpointId is the site address as a plain integer, mirroring
//     HookId: 0 is invalid, there is no generation tag, and stale-ID/ABA
//     behavior is a documented caller responsibility once removal
//     completes. One breakpoint per site address, regardless of trigger kind.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <memory>
#include <type_traits>
#include <utility>

#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"
#include "VeilHook/Hook.hpp"  // SafetyMode, detail::
#include "VeilHook/RegisterContext.hpp"

namespace VeilHook
{

// The breakpoint identity: the site address (mirrors HookId, ADR-0012 §3.1).
// `0` is invalid. There is no generation tag.
using BreakpointId = std::uintptr_t;
inline constexpr auto kInvalidBreakpointId = BreakpointId{0};

//------------------------------------------------------------------------------
// Lifecycle (mirrors HookId verbs; errors are the 900-series breakpoint codes)
//------------------------------------------------------------------------------
VEILHOOK_NODISCARD VEILHOOK_API auto EnableBreakpoint(BreakpointId id) noexcept
    -> Result<void>;
VEILHOOK_NODISCARD VEILHOOK_API auto DisableBreakpoint(BreakpointId id) noexcept
    -> Result<void>;
VEILHOOK_NODISCARD VEILHOOK_API auto RemoveBreakpoint(BreakpointId id) noexcept
    -> Result<void>;

//------------------------------------------------------------------------------
// BreakpointBuilder
//
// Default-constructed builders are Safe. Chain order is flexible for the
// selectors:
//   auto result = BreakpointBuilder{}
//       .source(site_address)
//       .trigger_with_software_breakpoint()
//       .target(CreateRegisterHook([](const Reg& reg) -> void { ... }))
//       .build();
// `.build()` returns Result<BreakpointId> and does not modify the site.
//------------------------------------------------------------------------------

class BreakpointBuilder
{
 public:
  constexpr BreakpointBuilder() noexcept = default;

  BreakpointBuilder(const BreakpointBuilder&) = delete;
  auto operator=(const BreakpointBuilder&) -> BreakpointBuilder& = delete;

  BreakpointBuilder(BreakpointBuilder&& other) noexcept
      : safety_(other.safety_),
        trigger_(other.trigger_),
        type_(other.type_),
        scope_(other.scope_),
        breakpoint_size_(other.breakpoint_size_),
        address_(other.address_),
        register_bundle_(other.register_bundle_),
        destroy_register_bundle_(other.destroy_register_bundle_),
        callback_(other.callback_),
        has_target_(other.has_target_)
  {
    other.register_bundle_ = nullptr;
    other.destroy_register_bundle_ = nullptr;
  }

  auto operator=(BreakpointBuilder&& other) noexcept -> BreakpointBuilder&
  {
    if (this == &other) { return *this; }
    destroy_bundle();
    safety_ = other.safety_;
    trigger_ = other.trigger_;
    type_ = other.type_;
    scope_ = other.scope_;
    breakpoint_size_ = other.breakpoint_size_;
    address_ = other.address_;
    register_bundle_ = other.register_bundle_;
    destroy_register_bundle_ = other.destroy_register_bundle_;
    callback_ = other.callback_;
    has_target_ = other.has_target_;
    other.register_bundle_ = nullptr;
    other.destroy_register_bundle_ = nullptr;
    return *this;
  }

  ~BreakpointBuilder() noexcept { destroy_bundle(); }

  // Explicit Unsafe opt-in. Breakpoints do not define an Unsafe reduction in
  // this stage: build() on an Unsafe builder fails with
  // BreakpointScopeUnsupported for both triggers (documented subset, mirroring
  // Stage 9).
  [[nodiscard]] constexpr auto unsafe() && noexcept -> BreakpointBuilder&&
  {
    safety_ = SafetyMode::Unsafe;
    return std::move(*this);
  }

  [[nodiscard]] constexpr auto trigger_with_software_breakpoint() && noexcept
      -> BreakpointBuilder&&
  {
    trigger_ = TriggerKind::Software;
    return std::move(*this);
  }

  // Stage 11 hardware trigger: per-thread debug registers. Requires an
  // explicit CurrentThread scope (AllThreads is rejected with
  // BreakpointScopeUnsupported).
  [[nodiscard]] constexpr auto trigger_with_hardware_breakpoint() && noexcept
      -> BreakpointBuilder&&
  {
    trigger_ = TriggerKind::Hardware;
    return std::move(*this);
  }

  // Hardware breakpoint type. Execute is the default; Write and ReadWrite
  // trigger after the memory access. Software breakpoints ignore this
  // selector.
  [[nodiscard]] constexpr auto breakpoint_type(BreakpointType type) && noexcept
      -> BreakpointBuilder&&
  {
    type_ = type;
    return std::move(*this);
  }

  // Hardware thread scope. Stage 11 implements CurrentThread only; AllThreads
  // (and the unset default) fails hardware build with
  // BreakpointScopeUnsupported. Software breakpoints are process-wide.
  [[nodiscard]] constexpr auto thread_scope(ThreadScope scope) && noexcept
      -> BreakpointBuilder&&
  {
    scope_ = scope;
    return std::move(*this);
  }

  // Hardware access width in bytes: 1/2/4/8 for Write/ReadWrite (default 1),
  // 1 for Execute. Data sites must be naturally aligned to the width.
  // Unsupported widths fail at build with BreakpointInvalid.
  [[nodiscard]] constexpr auto breakpoint_size(std::size_t bytes) && noexcept
      -> BreakpointBuilder&&
  {
    breakpoint_size_ = bytes;
    return std::move(*this);
  }

  // Site address. For software, an executable instruction boundary; for
  // hardware Execute, an instruction address; for hardware Write/ReadWrite,
  // a naturally aligned data address (alignment checked against
  // breakpoint_size). The signature is NOT deduced (a breakpoint site is not
  // a function); the raw address is the contract. `0` fails build with
  // BreakpointInvalid.
  [[nodiscard]] constexpr auto source(std::uintptr_t address) && noexcept
      -> BreakpointBuilder&&
  {
    address_ = address;
    return std::move(*this);
  }

  // Stage 9 register-context target. Same compile-time signature inspection
  // as TypedHookBuilder::target(RegisterHookTarget<...>): every parameter
  // must be a supported register view; read-only callbacks cannot mutate.
  template <typename Callback>
  [[nodiscard]] auto target(
      RegisterHookTarget<Callback> hook_target) && -> BreakpointBuilder
  {
    destroy_bundle();
    has_target_ = false;
    using StoredCallback = std::decay_t<Callback>;
    using Params = detail::CallableParamsFor<StoredCallback>;

    static_assert(detail::kAllRegisterViews<Params>,
                  "breakpoint callback parameters must be typed register "
                  "views (GPR proxies, a flags proxy, a full CpuContextView, "
                  "or an XmmProxy) taken by value or by reference (PRD "
                  "§6.6, §6.8)");

    static_assert(detail::kXmmViewCount<Params> <= kXmmRegisterCount,
                  "register hooks support at most six XMM parameters "
                  "(xmm0..xmm5; ADR-0016 §3)");

    auto bundle = std::make_unique<detail::RegisterHookBundle<StoredCallback>>(
        std::forward<Callback>(hook_target.CallableRef()));
    bundle->finalize = [](void* pointer) noexcept -> void
    {
      delete static_cast<detail::RegisterHookBundle<StoredCallback>*>(pointer);
    };
    register_bundle_ = bundle.release();
    destroy_register_bundle_ = [](void* pointer) noexcept -> void
    {
      delete static_cast<detail::RegisterHookBundle<StoredCallback>*>(pointer);
    };
    callback_ = reinterpret_cast<std::uintptr_t>(  // NOLINT
        &detail::RegisterHookThunk<StoredCallback>::Invoke);
    has_target_ = true;
    return std::move(*this);
  }

  // Validates and prepares the breakpoint, reserves its BreakpointId, and
  // returns it. Does not write the 0xCC byte or touch debug registers
  // (EnableBreakpoint does). A second build at the same site in this runtime
  // instance fails with BreakpointAlreadyExists.
  [[nodiscard]] auto build() && noexcept -> Result<BreakpointId>
  {
    if (!has_target_)
    {
      return Fail(ErrorCode::NotConfigured,
                  "breakpoint target has not been configured");
    }
    if (safety_ == SafetyMode::Unsafe)
    {
      destroy_bundle();
      return Fail(ErrorCode::BreakpointScopeUnsupported,
                  "unsafe mode is not supported for breakpoints in this "
                  "stage");
    }
    if (address_ == 0)
    {
      destroy_bundle();
      return Fail(ErrorCode::BreakpointInvalid,
                  "breakpoint site address is required");
    }

    // The neutral hook ID mirrors the site address (hook_id is carried in
    // the Stage 9 control block; breakpoint lifecycle callers use
    // BreakpointId, which is the same value).
    static_cast<detail::RegisterHookBundleBase*>(register_bundle_)
        ->control.hook_id = static_cast<HookId>(address_);

    detail::BreakpointBuildRequest request{};
    request.site_address = address_;
    request.safety = safety_;
    request.trigger = trigger_;
    request.breakpoint_type = type_;
    request.thread_scope = scope_;
    request.breakpoint_size = breakpoint_size_;
    request.register_bundle = register_bundle_;
    request.destroy_register_bundle = destroy_register_bundle_;
    request.callback_address = callback_;

    // The registry takes ownership at entry and destroys the bundle on every
    // failure path (exactly once); the builder relinquishes its pointer
    // unconditionally.
    auto built = detail::BuildBreakpoint(request);
    register_bundle_ = nullptr;
    destroy_register_bundle_ = nullptr;
    return built;
  }

 private:
  constexpr auto destroy_bundle() noexcept -> void
  {
    has_target_ = false;
    if (destroy_register_bundle_ != nullptr)
    {
      destroy_register_bundle_(register_bundle_);
      register_bundle_ = nullptr;
      destroy_register_bundle_ = nullptr;
    }
  }

  SafetyMode safety_ = SafetyMode::Safe;
  TriggerKind trigger_ = TriggerKind::Software;
  BreakpointType type_ = BreakpointType::Execute;
  ThreadScope scope_ = ThreadScope::AllThreads;
  std::size_t breakpoint_size_ = 1;
  std::uintptr_t address_ = 0;
  void* register_bundle_ = nullptr;
  void (*destroy_register_bundle_)(void*) noexcept = nullptr;
  std::uintptr_t callback_ = 0;
  bool has_target_ = false;
};

}  // namespace VeilHook

#endif  // VEILHOOK_BREAKPOINT_HPP
