#ifndef VEILHOOK_HOOK_HPP
#define VEILHOOK_HOOK_HPP

//==============================================================================
// Stage 5 public hooking surface (PRD §6.7, §8; ADR-0012, ADR-0008).
//
// MinHook-style lifecycle: `build()` returns a raw-address `HookId`
// (`std::uintptr_t`, the target address; `0` is invalid) and the free
// functions `EnableHook` / `DisableHook` / `RemoveHook` / `EnableAll` /
// `DisableAll` / `GetOriginal<Fn>` manage the hook table of the current
// runtime instance (one loaded library instance). There is no handle and no
// destructor-based cleanup: callers must call `RemoveHook` for every hook
// they build, including before unloading code that contains a hooked target.
//
// Stage 5-6 scope (documented subset): Safe mode only, coldpatch inline jump
// only, typed function sources and raw addresses with an explicit signature,
// function pointers, non-capturing callables, and (Stage 6) capturing
// callables plus `HookContext<Fn>` callbacks with `call_original()`.
// Hotpatch arrives in Stage 7; code/register/
// breakpoint targets in later stages. Unsupported requests fail with
// structured errors, never silent stubs (PRD §10.3, §11.2).
//
// Stage 6 dispatch: capturing / context callbacks are owned by the hook
// (heap bundle: callable + control block + trampoline entry). The detour
// stub loads the bundle pointer into r10 and jumps to a small generated
// register-rotation shim, which calls the typed thunk as
// `(bundle, original args...)`. A throwing callback is terminated
// (std::terminate) inside the thunk: unwinding across the synthetic detour
// frame is undefined (ADR-0008 policy).
//
// The builder is a header template over the source signature: the signature
// is deduced from a function pointer/reference source, or supplied
// explicitly as `.source<Fn>(address)` for raw addresses. Target signature
// mismatches against a knowable source type are compile-time errors
// (PRD §6.3). The certificate of compatibility is checked at `.target(...)`
// time through the callable's own signature -- see the constraints below.
//==============================================================================

#include <atomic>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <tuple>
#include <type_traits>
#include <utility>

#include "VeilHook/CodeBuilder.hpp"
#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"
#include "VeilHook/RegisterContext.hpp"

namespace VeilHook
{

// The hook identity: the target address as a plain integer (ADR-0012 §3.1).
// `0` is invalid. There is no generation tag: after `RemoveHook` completes
// and the same address is hooked again, an old ID value refers to the new
// hook. Stale-ID/ABA behavior is a documented caller responsibility.
using HookId = std::uintptr_t;
inline constexpr auto kInvalidHookId = HookId{0};

//------------------------------------------------------------------------------
// Original-call view
//
// Non-owning typed view of a hook's trampoline entry point. Calling it
// executes the relocated original instructions followed by the mandatory
// continuation transfer to `target + displaced_size` (ADR-0004); it is not a
// direct call to the continuation address. The view is valid only while the
// hook remains registered and its trampoline is retained (ADR-0008); it does
// not pin or extend the hook's lifetime and must not be used after
// `RemoveHook` reclamation completes or with a stale/removed ID.
//------------------------------------------------------------------------------
template <typename Fn>
class OriginalView
{
  static_assert(std::is_function_v<std::remove_pointer_t<Fn>>,
                "OriginalView<Fn> requires a function signature type, "
                "e.g. int(int, int) or int (*)(int, int)");

 public:
  constexpr OriginalView() noexcept = default;
  constexpr explicit OriginalView(std::uintptr_t entry_address) noexcept
      : entry_address_(entry_address)
  {
  }

  [[nodiscard]] constexpr auto valid() const noexcept -> bool
  { return entry_address_ != 0; }

  [[nodiscard]] constexpr auto address() const noexcept -> std::uintptr_t
  { return entry_address_; }

  explicit constexpr operator bool() const noexcept { return valid(); }

  // Invokes the trampoline entry with the signature the caller declared.
  // Precondition: valid() and the hook still registered (see above).
  template <typename... Args>
  auto operator()(Args&&... args) const -> std::invoke_result_t<Fn, Args...>
    requires std::invocable<Fn, Args...>
  {
    using FunctionPointer = std::remove_pointer_t<Fn>*;
    auto* function =
        reinterpret_cast<FunctionPointer>(entry_address_);  // NOLINT
    return function(std::forward<Args>(args)...);
  }

 private:
  std::uintptr_t entry_address_ = 0;
};

//------------------------------------------------------------------------------
// Lifecycle (ADR-0012 §4, PRD §6.7)
//
// All functions return `Result<void>`; a bool return is never used where the
// caller needs to distinguish failure reasons (PRD §11.2).
//
//   EnableHook(id)   -- activation transaction; publishes only after
//                       verification. Verified rollback releases the
//                       reservation (the hook must be rebuilt); an
//                       indeterminate outcome retains/quarantines ownership.
//                       Already-enabled IDs report HookAlreadyEnabled.
//   DisableHook(id)  -- stops new dispatches; retains ownership and
//                       resources for re-enablement. Already-disabled IDs
//                       report HookNotEnabled.
//   RemoveHook(id)   -- full removal and reclamation (ADR-0008). Ownership
//                       is released only when reclamation is provably safe;
//                       otherwise ReclamationDeferred is reported and the ID
//                       remains owned and non-reusable. The trampoline range
//                       is coordinated during removal, so an in-flight call
//                       through the trampoline defers reclamation instead of
//                       being freed under the caller.
//   EnableAll() /
//   DisableAll()     -- deterministic (ascending HookId) order over the
//                       current runtime instance's hook table. Each hook's
//                       transaction is independent; the batch is not atomic.
//                       Hooks already in the requested state are skipped.
//                       All hooks are attempted; prior successes stay
//                       applied; the first error is returned; an
//                       indeterminate outcome stops the batch immediately.
//                       DisableAll does not release ownership.
//   GetOriginal<Fn>  -- checked non-owning trampoline view (see OriginalView).
//                       Callable while the hook is enabled, disabled, or
//                       merely prepared, because the trampoline is retained
//                       in every registered state.
//
// Error mapping for IDs (Stage 5 decision, ADR-0012 open question):
//   HookId == 0            -> HookInvalid
//   no registered hook     -> HookNotFound
//   quarantined entry      -> HookInvalid (state unknown; see ADR-0012)
//
// Lifecycle functions must not be called from inside a hook callback for the
// same hook (transaction quiescence refuses the caller-in-range case); there
// is no callback-safe self-disable operation in this stage.
//------------------------------------------------------------------------------
VEILHOOK_NODISCARD VEILHOOK_API auto EnableHook(HookId id) noexcept
    -> Result<void>;
VEILHOOK_NODISCARD VEILHOOK_API auto DisableHook(HookId id) noexcept
    -> Result<void>;
VEILHOOK_NODISCARD VEILHOOK_API auto RemoveHook(HookId id) noexcept
    -> Result<void>;
VEILHOOK_NODISCARD VEILHOOK_API auto EnableAll() noexcept -> Result<void>;
VEILHOOK_NODISCARD VEILHOOK_API auto DisableAll() noexcept -> Result<void>;

namespace detail
{

// Non-template lookup behind GetOriginal<Fn>: returns the registered
// trampoline entry address for `id`, or a structured lifecycle error.
VEILHOOK_NODISCARD VEILHOOK_API auto GetOriginalEntry(HookId id) noexcept
    -> Result<std::uintptr_t>;

}  // namespace detail

template <typename Fn>
[[nodiscard]] auto GetOriginal(HookId id) noexcept -> Result<OriginalView<Fn>>
{
  static_assert(std::is_function_v<std::remove_pointer_t<Fn>>,
                "GetOriginal<Fn> requires a function signature type, "
                "e.g. int(int, int) or int (*)(int, int)");
  auto entry = detail::GetOriginalEntry(id);
  if (!entry) { return std::unexpected(entry.error()); }
  return OriginalView<Fn>{*entry};
}

//------------------------------------------------------------------------------
// Stage 6 dispatch control and HookContext
//
// A hook with a capturing callable or a context callback owns a heap bundle:
// the callable, an atomic control block (in-flight count), and the
// trampoline entry used by `call_original`. The detour stub loads the bundle
// pointer into r10 and jumps to a generated shim; the shim rotates the
// Windows x64 registers and calls the typed thunk as
// `(bundle, original args...)`, optionally inserting a `HookContext<Fn>` as
// the first post-bundle argument. The context is a borrowed dispatch view:
// it must not be retained after the callback returns and does not extend
// trampoline, callable or entry lifetime (ADR-0008).
//
// There is deliberately no callback-safe `request_disable_self()` and no
// deferred removal in this stage: a patch/disable transaction must never
// run on a dispatching thread (its return chain passes through the hooked
// target, and its thread coordinator refuses such a caller). Lifecycle
// operations are performed from normal threads; `RemoveHook` refuses with
// `ReclamationDeferred` while a callback is in flight and the caller
// retries after in-flight calls drain.
//------------------------------------------------------------------------------
namespace detail
{

struct HookControl
{
  // Plain atomics: the owning bundle is heap-allocated and never moved after
  // the detour stub can reference it, so their addresses are stable. The
  // count is incremented by the generated shim (lock inc [r10]) before the
  // thunk runs and decremented exactly once by the thunk's dispatch guard.
  std::atomic<std::uint32_t> inflight{0};
  std::uintptr_t trampoline_entry = 0;
  HookId hook_id = kInvalidHookId;
};

// Bundles must outlive direct detours: the entry keeps a weak reference until
// final reclamation has destroyed the callable and coordinator bookkeeping.
struct HookBundleBase
{
  HookControl control;
  void (*finalize_bundle)(void*) noexcept = nullptr;
};

}  // namespace detail

template <typename Fn>
class HookContext
{
  static_assert(std::is_function_v<std::remove_pointer_t<Fn>>,
                "HookContext<Fn> requires a function signature type, "
                "e.g. int(int, int)");

 public:
  constexpr HookContext() noexcept = default;
  constexpr explicit HookContext(detail::HookControl* control) noexcept
      : control_(control)
  {
  }

  [[nodiscard]] constexpr auto valid() const noexcept -> bool
  { return control_ != nullptr && control_->trampoline_entry != 0; }

  explicit constexpr operator bool() const noexcept { return valid(); }

  // Invokes the relocated original instructions and continuation through the
  // trampoline. Valid only inside the callback that received this context.
  template <typename... Args>
  auto call_original(Args&&... args) const -> std::invoke_result_t<Fn, Args...>
    requires std::invocable<Fn, Args...>
  {
    using FunctionPointer = std::remove_pointer_t<Fn>*;
    auto* function = reinterpret_cast<FunctionPointer>(  // NOLINT
        control_->trampoline_entry);
    return function(std::forward<Args>(args)...);
  }

 private:
  detail::HookControl* control_ = nullptr;
};

//------------------------------------------------------------------------------
// Builder configuration vocabulary
//
// Stage 5 implements only the Safe coldpatch inline jump. The remaining
// selectors exist so unsupported requests fail during build with a specific
// structured error instead of silently downgrading (PRD §5.4, §6.1, §11.2).
//------------------------------------------------------------------------------
enum class SafetyMode : std::uint8_t
{
  Safe,
  Unsafe,
};

enum class PatchKind : std::uint8_t
{
  Cold = 0,
  PageTrap = 1,
  // Deprecated Stage 7 alias (ADR-0013 §9): patch_with_hotpatch() now
  // selects PageTrap; this enumerator is retained for one stage.
  Hotpatch = PageTrap,
};

enum class RedirectKind : std::uint8_t
{
  InlineJump,
};

//------------------------------------------------------------------------------
// Function-hook target selector
//
// `CreateFunctionHook` wraps a function pointer or a non-capturing callable
// (Stage 6 adds capturing lambdas with owned closure state). The wrapper is
// a tag carrying the callable; signature compatibility with the builder's
// source signature is checked when `.target(...)` is called.
//------------------------------------------------------------------------------
template <typename Callable>
class FunctionHookTarget
{
 public:
  constexpr explicit FunctionHookTarget(Callable&& callable) noexcept(
      std::is_nothrow_move_constructible_v<Callable>)
      : callable_(std::move(callable))
  {
  }

  [[nodiscard]] constexpr auto CallableRef() & noexcept -> Callable&
  { return callable_; }

  [[nodiscard]] constexpr auto CallableRef() const& noexcept -> const Callable&
  { return callable_; }

  [[nodiscard]] constexpr auto CallableRef() && noexcept -> Callable&&
  { return std::move(callable_); }

 private:
  Callable callable_;
};

// Deduction guide: a function pointer deduces to the pointer type; a lambda
// deduces to the closure type.
template <typename Callable>
FunctionHookTarget(Callable&&) -> FunctionHookTarget<std::decay_t<Callable>>;

template <typename Callable>
[[nodiscard]] constexpr auto CreateFunctionHook(Callable&& callable)
{
  return FunctionHookTarget<std::decay_t<Callable>>(
      std::forward<Callable>(callable));
}

//------------------------------------------------------------------------------
// Stage 11 trigger vocabulary (shared with the breakpoint surface)
//------------------------------------------------------------------------------

// Trigger kind selectors. Stage 10 software breakpoints are the default;
// Stage 11 hardware breakpoints use per-thread debug registers.
enum class TriggerKind : std::uint8_t
{
  Software,
  Hardware,
};

enum class BreakpointType : std::uint8_t
{
  Execute,
  Write,
  ReadWrite,
};

enum class ThreadScope : std::uint8_t
{
  CurrentThread,
  AllThreads,
};

//------------------------------------------------------------------------------
// Internal build request (opaque to callers)
//
// The typed builder templates translate their accumulated configuration into
// this neutral request and pass it to the library's build implementation.
// It is declared here so the header templates can construct it; callers must
// not depend on its layout beyond construction by the builder.
//------------------------------------------------------------------------------
namespace detail
{

enum class HookDispatchKind : std::uint8_t
{
  // Direct detour: the callback is the target of the absolute stub jump and
  // receives the original arguments unchanged (Stage 5).
  Direct,
  // Owned dispatch: the stub loads the bundle pointer into r10 and jumps to
  // a generated register-rotation shim that calls the typed thunk as
  // (bundle, original args...). Used for capturing callables and
  // HookContext callbacks (Stage 6).
  Owned,
  // Generated code (Stage 8): the detour allocation holds user-generated
  // machine code produced through CodeBuilder (validated two-pass emission,
  // ADR-0015). The trampoline is still created for call_original /
  // GetOriginal; generated bytes never replace it.
  GeneratedCode,
  // Register context (Stage 9, ADR-0016): the detour saves the pre-dispatch
  // state into the canonical X64SavedContext, calls the typed thunk
  // `(bundle, context*)`, restores the saved context, and jumps to the
  // trampoline entry. Resume is trampoline-entry, never the continuation:
  // the mutated registers must be live when the displaced block executes.
  RegisterContext,
  // Software breakpoint (Stage 10, ADR-0010; separate registry, not a hook
  // patch strategy): the site holds one 0xCC byte; the VEH handler invokes
  // the register-hook thunk directly and redirects the faulting thread to
  // the trampoline, which executes the relocated original instruction(s)
  // and transfers to the continuation. Dispatch params are recorded on
  // BreakpointBuildRequest; the callback bundle type is the Stage 9 one.
  SoftwareBreakpoint,
};

struct HookBuildRequest
{
  std::uintptr_t target_address = 0;
  SafetyMode safety = SafetyMode::Safe;
  PatchKind patch = PatchKind::Cold;
  RedirectKind redirect = RedirectKind::InlineJump;
  HookDispatchKind dispatch_kind = HookDispatchKind::Direct;
  // Function-hook callback entry point (the procedure the detour targets)
  // and the callable's own storage, kept alive by the registry entry.
  std::uintptr_t callback_address = 0;
  // Erased owning storage for the callable, produced by the builder and
  // consumed by the registry. Null when the callable needs no storage
  // (function pointers and stateless non-capturing lambdas).
  void* callable_storage = nullptr;
  void (*destroy_callable_storage)(void*) noexcept = nullptr;
  // Owned-dispatch bundle (Stage 6). Null for Direct dispatch. The bundle
  // owns the callable and control block; the registry entry keeps the deleter
  // and finalizes destruction after reclamation is provably safe.
  void* owned_bundle = nullptr;
  void (*destroy_owned_bundle)(void*) noexcept = nullptr;
  // Typed entry used by bypass paths and HookContext::call_original. The
  // trampoline entry itself is registered-side truth, but the bundle needs a
  // stable copy because the context is consumed inside the callback.
  std::uintptr_t trampoline_entry = 0;
  // Per-argument class mask for the generated shim (Stage 6 documented
  // subset): one bit per source argument, 0 = integer/pointer register or
  // stack slot, 1 = SSE/FP register or stack slot.
  std::uint64_t argument_class_mask = 0;
  std::uint8_t argument_count = 0;
  bool inject_context_argument = false;
  // Stage 8 generated-code callback (Stage 8; ADR-0015). Non-null only when
  // dispatch_kind == GeneratedCode. The registry invokes it once per
  // emission pass on a CodeBuilder; ownership transfers to the registry
  // entry on a successful build (the builder destroys it on failure).
  void* code_callback_storage = nullptr;
  void (*destroy_code_callback_storage)(void*) noexcept = nullptr;
  // Returns false when the user callback threw (the registry then fails the
  // build with CodeValidationFailed; no exception crosses into generated
  // code -- ADR-0015 §4).
  bool (*invoke_code_callback)(void* storage,
                               class CodeBuilder& code) noexcept = nullptr;
  // Stage 9 register-hook storage (ADR-0016): the bundle (control block +
  // callable) and its deleter. Set only when dispatch_kind ==
  // RegisterContext; distinct from the Stage 6 owned_bundle fields so the
  // register thunk's type parameters stay unambiguous in the registry.
  void* register_bundle = nullptr;
  void (*destroy_register_bundle)(void*) noexcept = nullptr;
};

//------------------------------------------------------------------------------
// Breakpoint build request (Stages 10-11, ADR-0010)
//
// Neutral request forwarded by BreakpointBuilder to the breakpoint registry.
// The register bundle and thunk are the Stage 9 types (`RegisterHookBundle`
// / `RegisterHookThunk`) reused unchanged: the VEH handler builds an
// X64SavedContext from the faulting CONTEXT, invokes the thunk, and writes
// the (possibly mutated) context back. Software hits then redirect RIP to the
// trampoline; hardware hits resume directly (with RF for Execute).
//------------------------------------------------------------------------------
struct BreakpointBuildRequest
{
  std::uintptr_t site_address = 0;
  SafetyMode safety = SafetyMode::Safe;
  // Stage 11 trigger selection. Software is the Stage 10 default; hardware
  // builds validate type/size/scope without touching debug registers.
  TriggerKind trigger = TriggerKind::Software;
  BreakpointType breakpoint_type = BreakpointType::Execute;
  ThreadScope thread_scope = ThreadScope::AllThreads;
  std::size_t breakpoint_size = 1;
  // Stage 9 bundle (control block + callable) and its deleter.
  void* register_bundle = nullptr;
  void (*destroy_register_bundle)(void*) noexcept = nullptr;
  std::uintptr_t callback_address = 0;
};

// Library-side breakpoint build: validates, prepares the trampoline for
// software sites, and reserves the BreakpointId without modifying the site
// or touching debug registers; arming happens only in EnableBreakpoint.
VEILHOOK_NODISCARD VEILHOOK_API auto BuildBreakpoint(
    BreakpointBuildRequest request) noexcept -> Result<std::uintptr_t>;

// Library-side build: validates, prepares resources (relocation, trampoline,
// detached stub, patch plan), atomically reserves the HookId, and returns it
// without modifying the target (ADR-0012 §3).
VEILHOOK_NODISCARD VEILHOOK_API auto BuildHook(
    HookBuildRequest request) noexcept -> Result<HookId>;

}  // namespace detail

//------------------------------------------------------------------------------
// Signature compatibility traits
//
// A callable is compatible with a function signature `R(Args...)` when it
// can be invoked with `Args...` and its result converts to `R`. Checked at
// `.target(...)` call time so mismatches against a knowable source type are
// compile-time errors (PRD §6.3).
//------------------------------------------------------------------------------
namespace detail
{

template <typename Fn>
struct FunctionTraits;

template <typename Return, typename... Args>
struct FunctionTraits<Return(Args...)>
{
  using return_type = Return;
};

template <typename Callable, typename Fn>
struct CallableMatchesSignature : std::false_type
{
};

template <typename Callable, typename Return, typename... Args>
struct CallableMatchesSignature<Callable, Return(Args...)>
{
 private:
  template <typename C>
  static auto Check(int) -> std::bool_constant<
      std::convertible_to<std::invoke_result_t<C&, Args...>, Return>>;

  template <typename C>
  static auto Check(...) -> std::false_type;

 public:
  static constexpr bool value =
      std::invocable<Callable&, Args...> && decltype(Check<Callable>(0))::value;
};

template <typename Callable, typename Fn>
inline constexpr bool kCallableMatchesSignature =
    CallableMatchesSignature<Callable, Fn>::value;

// Sentinel used only to reject the null-pointer-with-no-args form in the
// context-trait below without instantiating the callable on empty packs.
struct NoContextMarker
{
};

template <typename Fn, typename Callable, typename... Args>
struct CallbackUsesHookContextImpl;

template <typename Return, typename... Args, typename Callable>
struct CallbackUsesHookContextImpl<Return(Args...), Callable, Args...>
{
  static constexpr bool value =
      std::invocable<Callable&, Args..., const HookContext<Return(Args...)>&> &&
      !std::invocable<Callable&, Args...>;
};

template <typename Fn, typename Callable>
struct CallbackUsesHookContext;

template <typename Return, typename... Args, typename Callable>
struct CallbackUsesHookContext<Return(Args...), Callable>
    : CallbackUsesHookContextImpl<Return(Args...), Callable, Args...>
{
};

template <typename Fn, typename Callable>
inline constexpr bool kCallbackUsesHookContext =
    CallbackUsesHookContext<Fn, Callable>::value;

template <typename Fn, typename Callable>
struct CallableMatchesContextSignature;

template <typename Return, typename... Args, typename Callable>
struct CallableMatchesContextSignature<Return(Args...), Callable>
{
  using ContextType = HookContext<Return(Args...)>;

  template <typename C>
  static auto Check(int) -> std::bool_constant<std::convertible_to<
      std::invoke_result_t<C&, Args..., const ContextType&>, Return>>;
  template <typename C>
  static auto Check(...) -> std::false_type;

 private:
  template <typename C>
  static constexpr auto Matches() -> bool
  {
    return std::invocable<C&, Args..., const ContextType&> &&
           decltype(Check<C>(0))::value;
  }

 public:
  static constexpr bool value = Matches<Callable>();
};

template <typename Callable, typename Fn>
inline constexpr bool kCallableMatchesContextSignature =
    CallableMatchesContextSignature<Fn, Callable>::value;

template <typename T>
inline constexpr bool kIsSupportedStage6Argument =
    std::is_arithmetic_v<T> || std::is_enum_v<T> || std::is_pointer_v<T>;

template <typename Return, typename... Args>
struct SignatureSupported;

template <typename Return, typename... Args>
struct SignatureSupported<Return(Args...)>
{
  static constexpr bool value =
      (kIsSupportedStage6Argument<std::remove_cvref_t<Args>> && ...) &&
      (std::is_void_v<Return> ||
       kIsSupportedStage6Argument<std::remove_cvref_t<Return>>);
};

template <typename Fn>
inline constexpr bool kSignatureSupportedStage6 = SignatureSupported<Fn>::value;

template <typename Fn>
struct ArgumentClassMask;

template <typename Return, typename... Args>
struct ArgumentClassMask<Return(Args...)>
{
 private:
  template <std::size_t... Index>
  [[nodiscard]] static constexpr auto Compute(
      std::index_sequence<Index...> /*indices*/) noexcept -> std::uint64_t
  {
    std::uint64_t mask = 0;
    ((mask |= (std::is_floating_point_v<std::remove_cvref_t<Args>>
                   ? (std::uint64_t{1} << Index)
                   : std::uint64_t{0})),
     ...);
    return mask;
  }

 public:
  static constexpr std::uint64_t value =
      Compute(std::index_sequence_for<Args...>{});
};

template <typename Fn>
inline constexpr std::uint64_t kArgumentClassMask =
    ArgumentClassMask<Fn>::value;

template <typename Fn>
struct SignatureArity;

template <typename Return, typename... Args>
struct SignatureArity<Return(Args...)>
{
 private:
  static constexpr std::size_t Count = sizeof...(Args);

 public:
  static constexpr std::uint8_t value = static_cast<std::uint8_t>(Count);
};

template <typename Fn>
inline constexpr std::uint8_t kSignatureArity = SignatureArity<Fn>::value;

template <typename Fn>
struct SignatureArgs;

template <typename Return, typename... Args>
struct SignatureArgs<Return(Args...)>
{
  using type = std::tuple<Args...>;
};

template <typename Fn>
using ArgsForTuple = SignatureArgs<Fn>::type;

// A capturing callable (or a context callback that still needs a thunk) is
// owned by the hook. The control block stays at the head of the allocation
// so the generated shim and the registry finalization path can find it
// without knowing the callable type; the callable body follows and is
// destroyed only on final reclamation after the last in-flight dispatch has
// exited.
struct OwnedHookBundleBase
{
  HookControl control;
  void (*finalize)(void*) noexcept = nullptr;
};

template <typename Callable, typename Fn>
struct OwnedHookBundle : OwnedHookBundleBase
{
  Callable callable;

  OwnedHookBundle() = default;
  template <typename StoredCallable>
    requires std::constructible_from<Callable, StoredCallable&&>
  explicit OwnedHookBundle(StoredCallable&& stored)
      : callable(std::forward<StoredCallable>(stored))
  {
  }

  template <typename... StoredArgs>
  [[nodiscard]] static auto Invoke(void* bundle_pointer, StoredArgs&&... args)
      -> decltype(auto)
  {
    auto* bundle = static_cast<OwnedHookBundle*>(bundle_pointer);
    if constexpr (kCallbackUsesHookContext<Fn, Callable>)
    {
      HookContext<Fn> context{&bundle->control};
      return std::invoke(bundle->callable, std::forward<StoredArgs>(args)...,
                         context);
    }
    else
    {
      return std::invoke(bundle->callable, std::forward<StoredArgs>(args)...);
    }
  }
};

template <typename Callable, typename Fn>
inline constexpr bool kCallbackUsesHookContextFor =
    kCallbackUsesHookContext<Fn, Callable>;

// Owned-dispatch thunk signature shims. The generated detour shim calls the
// thunk as `(bundle, args...)`; for context callbacks HookContext is built
// inside Invoke from the bundle control block. A throwing callback is
// terminated inside the typed thunk: unwinding across the synthetic detour
// frame is undefined (ADR-0008 policy).
template <typename Callable, typename Fn>
struct OwnedThunk;

template <typename Callable, typename Return, typename... Args>
struct OwnedThunk<Callable, Return(Args...)>
{
  using Bundle = OwnedHookBundle<Callable, Return(Args...)>;
  using Fn = Return(Args...);

  [[nodiscard]] static auto Invoke(void* bundle_pointer, Args... args) -> Return
  {
    struct DispatchGuard
    {
      Bundle* bundle;
      DispatchGuard() = delete;
      DispatchGuard(const DispatchGuard&) = delete;
      auto operator=(const DispatchGuard&) = delete;
      DispatchGuard(DispatchGuard&&) = delete;
      auto operator=(DispatchGuard&&) noexcept -> DispatchGuard& = delete;
      explicit DispatchGuard(Bundle* b) noexcept : bundle(b) {}
      ~DispatchGuard()
      {
        // The generated shim already incremented inflight (lock inc) before
        // entering the thunk; this is the single decrement for the dispatch.
        // No registry transaction runs here: lifecycle operations happen on
        // normal threads, never on a dispatching thread.
        bundle->control.inflight.fetch_sub(1, std::memory_order_acq_rel);
      }
    };
    auto* bundle = static_cast<Bundle*>(bundle_pointer);
    const DispatchGuard guard{bundle};
    try
    {
      if constexpr (kCallbackUsesHookContext<Fn, Callable>)
      {
        HookContext<Fn> context{&bundle->control};
        if constexpr (std::is_void_v<Return>)
        {
          std::invoke(bundle->callable, args..., context);
          return;
        }
        else
        {
          return std::invoke(bundle->callable, args..., context);
        }
      }
      else if constexpr (std::is_void_v<Return>)
      {
        std::invoke(bundle->callable, args...);
        return;
      }
      else
      {
        return std::invoke(bundle->callable, args...);
      }
    }
    catch (...)
    {
      std::terminate();
    }
  }
};

// Forward declaration: HookBuilder::source() returns this stage.
template <typename Fn>
class TypedHookBuilder;

//------------------------------------------------------------------------------
// Register-hook bundle and thunk (Stage 9, ADR-0016)
//
// The register-hook bundle reuses the owned-hook control block (inflight /
// trampoline_entry / hook_id) at its head – the generated detour increments
// `inflight` via `lock inc [r10]` exactly like the Stage 6 shim, and the
// thunk's DispatchGuard decrements it exactly once. The callable storage
// follows the control block. `RegisterHookThunk::Invoke(bundle, context)`
// builds the typed views requested by the callback signature over the one
// canonical saved context and invokes the callable; a throwing callback is
// terminated (unwinding across the synthetic detour frame is undefined,
// ADR-0008 policy – same as Stage 6).
//------------------------------------------------------------------------------

struct RegisterHookBundleBase
{
  HookControl control;
  void (*finalize)(void*) noexcept = nullptr;
};

template <typename Callable>
struct RegisterHookBundle : RegisterHookBundleBase
{
  Callable callable;

  RegisterHookBundle() = default;
  template <typename StoredCallable>
    requires std::constructible_from<Callable, StoredCallable&&>
  explicit RegisterHookBundle(StoredCallable&& stored)
      : callable(std::forward<StoredCallable>(stored))
  {
  }
};

template <typename Callable>
struct RegisterHookThunk
{
  using Bundle = RegisterHookBundle<Callable>;
  using Params = CallableParamsFor<Callable>;

  static auto Invoke(void* bundle_pointer, X64SavedContext* context) -> void
  {
    struct DispatchGuard
    {
      Bundle* bundle;
      DispatchGuard() = delete;
      DispatchGuard(const DispatchGuard&) = delete;
      auto operator=(const DispatchGuard&) = delete;
      DispatchGuard(DispatchGuard&&) = delete;
      auto operator=(DispatchGuard&&) noexcept -> DispatchGuard& = delete;
      explicit DispatchGuard(Bundle* b) noexcept : bundle(b) {}
      ~DispatchGuard()
      { bundle->control.inflight.fetch_sub(1, std::memory_order_acq_rel); }
    };
    auto* bundle = static_cast<Bundle*>(bundle_pointer);
    const DispatchGuard guard{bundle};
    try
    {
      InvokeRegisterCallbackWithParams(bundle->callable, context,
                                       static_cast<Params*>(nullptr));
    }
    catch (...)
    {
      std::terminate();
    }
  }
};

}  // namespace detail

//------------------------------------------------------------------------------
// HookBuilder
//
// Default-constructed builders are Safe (PRD §6.1). Chain order (PRD examples
// put source/target last, but the builder accepts any order for the
// configuration selectors):
//
//   auto result = HookBuilder{}
//       .source(Add)                              // typed function source
//       .patch_with_cold()
//       .jump_with_inline()
//       .target(CreateFunctionHook([](int x, int y) -> int { return x * y; }))
//       .build();
//
// `.source<Fn>(address)` supplies an explicit signature for a raw address;
// the caller is responsible for a truthful signature and compatible ABI
// (PRD §6.2).
//------------------------------------------------------------------------------
class HookBuilder
{
 public:
  constexpr HookBuilder() noexcept = default;

  // Explicit Unsafe opt-in. Stage 5 validates Safe requirements only;
  // `build()` on an Unsafe builder fails with UnsupportedCapability instead
  // of silently applying a reduced-validation path (documented subset).
  [[nodiscard]] constexpr auto unsafe() && noexcept -> HookBuilder&&
  {
    safety_ = SafetyMode::Unsafe;
    return std::move(*this);
  }

  [[nodiscard]] constexpr auto patch_with_cold() && noexcept -> HookBuilder&&
  {
    patch_ = PatchKind::Cold;
    return std::move(*this);
  }

  // Stage 7 (ADR-0013): selects the Safe PAGE_READWRITE + VEH page-trap
  // strategy. The strategy is GATED: while PageTrapPatching is absent,
  // `build()` fails explicitly and the request is never silently
  // downgraded to coldpatch.
  [[nodiscard]] constexpr auto patch_with_page_trap() && noexcept
      -> HookBuilder&&
  {
    patch_ = PatchKind::PageTrap;
    return std::move(*this);
  }

  // Deprecated alias for patch_with_page_trap() (ADR-0013 §9), retained
  // for one stage.
  [[nodiscard]] constexpr auto patch_with_hotpatch() && noexcept
      -> HookBuilder&&
  {
    patch_ = PatchKind::PageTrap;
    return std::move(*this);
  }

  [[nodiscard]] constexpr auto jump_with_inline() && noexcept -> HookBuilder&&
  {
    redirect_ = RedirectKind::InlineJump;
    return std::move(*this);
  }

  // Function-pointer source: the signature is deduced from the type.
  template <typename Return, typename... Args>
  [[nodiscard]] auto source(Return (*function)(
      Args...)) && -> detail::TypedHookBuilder<Return(Args...)>
  {
    detail::TypedHookBuilder<Return(Args...)> typed;
    typed.builder_.safety_ = safety_;
    typed.builder_.patch_ = patch_;
    typed.builder_.redirect_ = redirect_;
    typed.address_ = reinterpret_cast<std::uintptr_t>(function);  // NOLINT
    return typed;
  }

  // Function-reference source: the signature is deduced from the type.
  template <typename Return, typename... Args>
  [[nodiscard]] auto source(Return (&function)(
      Args...)) && -> detail::TypedHookBuilder<Return(Args...)>
  {
    detail::TypedHookBuilder<Return(Args...)> typed;
    typed.builder_.safety_ = safety_;
    typed.builder_.patch_ = patch_;
    typed.builder_.redirect_ = redirect_;
    typed.address_ = reinterpret_cast<std::uintptr_t>(&function);  // NOLINT
    return typed;
  }

  // Raw address with an explicit signature contract.
  template <typename Fn>
  [[nodiscard]] auto source(
      std::uintptr_t
          address) && -> detail::TypedHookBuilder<std::remove_pointer_t<Fn>>
  {
    static_assert(std::is_function_v<std::remove_pointer_t<Fn>>,
                  "source<Fn>(address) requires a function signature type, "
                  "e.g. source<int (*)(int, int)>(address)");
    detail::TypedHookBuilder<std::remove_pointer_t<Fn>> typed;
    typed.builder_.safety_ = safety_;
    typed.builder_.patch_ = patch_;
    typed.builder_.redirect_ = redirect_;
    typed.address_ = address;
    return typed;
  }

 private:
  SafetyMode safety_ = SafetyMode::Safe;
  PatchKind patch_ = PatchKind::Cold;
  RedirectKind redirect_ = RedirectKind::InlineJump;
  std::uintptr_t address_ = 0;

  template <typename Fn>
  friend class detail::TypedHookBuilder;
};

namespace detail
{

// Signature-aware builder stage: carries the configuration collected so far
// plus the deduced/explicit source signature and address. `.target(...)`
// enforces compile-time signature compatibility, and `.build()` forwards
// the neutral request to the library.
template <typename Fn>
class TypedHookBuilder
{
 public:
  TypedHookBuilder() = default;

  [[nodiscard]] auto patch_with_cold() && noexcept -> TypedHookBuilder&&
  {
    builder_.patch_ = PatchKind::Cold;
    return std::move(*this);
  }

  [[nodiscard]] constexpr auto patch_with_page_trap() && noexcept
      -> TypedHookBuilder&&
  {
    builder_.patch_ = PatchKind::PageTrap;
    return std::move(*this);
  }

  // Deprecated alias for patch_with_page_trap() (ADR-0013 §9).
  [[nodiscard]] constexpr auto patch_with_hotpatch() && noexcept
      -> TypedHookBuilder&&
  {
    builder_.patch_ = PatchKind::PageTrap;
    return std::move(*this);
  }

  [[nodiscard]] constexpr auto jump_with_inline() && noexcept
      -> TypedHookBuilder&&
  {
    builder_.redirect_ = RedirectKind::InlineJump;
    return std::move(*this);
  }

  [[nodiscard]] constexpr auto unsafe() && noexcept -> TypedHookBuilder&&
  {
    builder_.safety_ = SafetyMode::Unsafe;
    return std::move(*this);
  }

  // Stage 5 direct targets and Stage 6 owned targets (capturing callables
  // and HookContext callbacks). Signature compatibility is compile-time for
  // typed sources (PRD §6.3).
  template <typename Callable>
  [[nodiscard]] auto target(
      FunctionHookTarget<Callable> hook_target) && -> TypedHookBuilder
  {
    using StoredCallable = std::decay_t<Callable>;
    constexpr bool is_context = kCallbackUsesHookContext<Fn, StoredCallable>;
    constexpr bool is_direct =
        std::is_function_v<std::remove_pointer_t<StoredCallable>> ||
        std::is_pointer_v<StoredCallable> ||
        (std::is_empty_v<StoredCallable> && !is_context &&
         kCallableMatchesSignature<StoredCallable, Fn>);
    [[maybe_unused]] constexpr bool is_owned = !is_direct;

    static_assert(
        (is_context && kCallableMatchesContextSignature<StoredCallable, Fn>) ||
            (!is_context && kCallableMatchesSignature<StoredCallable, Fn>),
        "function hook target is incompatible with the source signature; "
        "the callable must be invocable with the source arguments and "
        "convertible to the source return type (PRD §6.3)");
    static_assert(
        kSignatureSupportedStage6<Fn> || is_direct,
        "Stage 6 owned dispatch supports only arithmetic, enum and pointer "
        "arguments/returns; aggregate or hidden-return signatures are "
        "rejected");
    static_assert(kSignatureArity<Fn> <= 12,
                  "Stage 6 owned dispatch supports at most 12 hook arguments");

    if constexpr (is_direct)
    {
      callback_ = HookCallbackEntry<Callable>(hook_target);
      dispatch_kind_ = HookDispatchKind::Direct;
      inject_context_ = false;
    }
    else
    {
      auto bundle = std::make_unique<OwnedHookBundle<StoredCallable, Fn>>(
          std::forward<Callable>(hook_target.CallableRef()));
      bundle->control.hook_id = static_cast<HookId>(address_);
      bundle->finalize = [](void* pointer) noexcept -> void
      { delete static_cast<OwnedHookBundle<StoredCallable, Fn>*>(pointer); };
      owned_bundle_ = bundle.release();
      destroy_owned_bundle_ = [](void* pointer) noexcept -> void
      { delete static_cast<OwnedHookBundle<StoredCallable, Fn>*>(pointer); };
      // The thunk is the typed entry the generated register-rotation shim
      // calls. Its address is encoded into the detour when the registry
      // builds the owned stub; the control trampoline entry is patched by
      // the registry after trampoline creation.
      callback_ = reinterpret_cast<std::uintptr_t>(  // NOLINT
          &OwnedThunk<StoredCallable, Fn>::Invoke);
      dispatch_kind_ = HookDispatchKind::Owned;
      inject_context_ = is_context;
    }
    has_target_ = true;
    return std::move(*this);
  }

  // Stage 8 generated-code target (PRD §6.5; ADR-0015). The callback is
  // invoked once per emission pass by the registry on a CodeBuilder. It must
  // be invocable with `CodeBuilder&` and must not throw (a throw fails the
  // build). Ownership of the stored callable moves to the registry entry on
  // a successful build; on failure the builder destroys it here.
  template <typename Callback>
  [[nodiscard]] auto target(
      CodeHookTarget<Callback> hook_target) && -> TypedHookBuilder
  {
    using StoredCallback = std::decay_t<Callback>;
    static_assert(std::invocable<StoredCallback&, CodeBuilder&>,
                  "code hook callback must be invocable with CodeBuilder& "
                  "(PRD §6.5)");
    static_assert(
        std::is_void_v<std::invoke_result_t<StoredCallback&, CodeBuilder&>>,
        "code hook callback must return void");

    auto storage = std::make_unique<StoredCallback>(
        std::forward<Callback>(hook_target.CallbackRef()));
    code_callback_storage_ = static_cast<void*>(storage.release());
    destroy_code_callback_storage_ = [](void* pointer) noexcept -> void
    { delete static_cast<StoredCallback*>(pointer); };
    // A throwing code callback fails the build (registry translates the
    // false return into CodeValidationFailed); no exception crosses into
    // generated code. The pragma silences C4702 for noexcept callables:
    // MSVC knows their try block cannot throw, so the catch handler looks
    // unreachable in Release optimization. It must wrap the whole lambda
    // definition (the warning is reported at the lambda body, and a pragma
    // inside a lambda body does not apply).
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4702)
#endif
    invoke_code_callback_ = [](void* pointer,
                               CodeBuilder& code) noexcept -> bool
    {
      try
      {
        auto* callback = static_cast<StoredCallback*>(pointer);
        std::invoke(*callback, code);
        return true;
      }
      catch (...)
      {
        return false;
      }
    };
#ifdef _MSC_VER
#pragma warning(pop)
#endif
    dispatch_kind_ = HookDispatchKind::GeneratedCode;
    has_target_ = true;
    return std::move(*this);
  }

  // Stage 9 register-context target (PRD §6.6; ADR-0016). The callback
  // signature is inspected at compile time: every parameter must be a
  // supported register view (GPR proxy, flags proxy, full context, or XMM
  // proxy; by value or by reference). Non-const mutable parameters make the
  // hook mutable; all-const parameters make it read-only. rsp/rip are always
  // read-only. The read-only form cannot mutate through the public types.
  template <typename Callback>
  [[nodiscard]] auto target(
      RegisterHookTarget<Callback> hook_target) && -> TypedHookBuilder
  {
    using StoredCallback = std::decay_t<Callback>;
    using Params = detail::CallableParamsFor<StoredCallback>;

    static_assert(detail::kAllRegisterViews<Params>,
                  "register hook callback parameters must be typed register "
                  "views (GPR proxies, a flags proxy, a full CpuContextView, "
                  "or an XmmProxy) taken by value or by reference (PRD §6.6)");

    static_assert(detail::kXmmViewCount<Params> <= kXmmRegisterCount,
                  "Stage 9 register hooks support at most six XMM parameters "
                  "(xmm0..xmm5; ADR-0016 §3)");

    auto bundle = std::make_unique<detail::RegisterHookBundle<StoredCallback>>(
        std::forward<Callback>(hook_target.CallableRef()));
    bundle->control.hook_id = static_cast<HookId>(address_);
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
    dispatch_kind_ = HookDispatchKind::RegisterContext;
    inject_context_ = false;
    has_target_ = true;
    return std::move(*this);
  }

  // Validates and prepares the hook, reserves its HookId, and returns it.
  // Does not modify the target (PRD §6.7, ADR-0012 §3). A second build at
  // the same address in this runtime instance fails with HookAlreadyExists.
  [[nodiscard]] auto build() && noexcept -> Result<HookId>
  {
    if (!has_target_)
    {
      return Fail(ErrorCode::NotConfigured,
                  "hook target has not been configured");
    }
    HookBuildRequest request{};
    request.target_address = address_;
    request.safety = builder_.safety_;
    request.patch = builder_.patch_;
    request.redirect = builder_.redirect_;
    request.callback_address = callback_;
    request.callable_storage = callable_storage_;
    request.dispatch_kind = dispatch_kind_;
    request.owned_bundle = owned_bundle_;
    request.destroy_owned_bundle = destroy_owned_bundle_;
    request.argument_class_mask = kArgumentClassMask<Fn>;
    request.argument_count = kSignatureArity<Fn>;
    request.inject_context_argument = inject_context_;
    request.destroy_callable_storage = destroy_callable_storage_;
    request.code_callback_storage = code_callback_storage_;
    request.destroy_code_callback_storage = destroy_code_callback_storage_;
    request.invoke_code_callback = invoke_code_callback_;
    request.register_bundle = register_bundle_;
    request.destroy_register_bundle = destroy_register_bundle_;
    // Ownership of the callable storage moves to the registry on success;
    // on failure the builder retains it and destroys it below.
    auto built = BuildHook(request);
    if (!built)
    {
      if (destroy_code_callback_storage_ != nullptr)
      {
        destroy_code_callback_storage_(code_callback_storage_);
        code_callback_storage_ = nullptr;
        destroy_code_callback_storage_ = nullptr;
        invoke_code_callback_ = nullptr;
      }
      if (destroy_callable_storage_ != nullptr)
      {
        if (destroy_owned_bundle_ != nullptr)
        {
          destroy_owned_bundle_(owned_bundle_);
        }
        destroy_callable_storage_(callable_storage_);
      }
      if (destroy_register_bundle_ != nullptr)
      {
        destroy_register_bundle_(register_bundle_);
        register_bundle_ = nullptr;
        destroy_register_bundle_ = nullptr;
      }
      return built;
    }
    callable_storage_ = nullptr;
    destroy_callable_storage_ = nullptr;
    owned_bundle_ = nullptr;
    destroy_owned_bundle_ = nullptr;
    code_callback_storage_ = nullptr;
    destroy_code_callback_storage_ = nullptr;
    invoke_code_callback_ = nullptr;
    register_bundle_ = nullptr;
    destroy_register_bundle_ = nullptr;
    return built;
  }

 private:
  // Computes the detached callback entry point for a function pointer. For
  // a callable object the builder requires a function-pointer-convertible
  // callable in Stage 5 (non-capturing lambdas convert to function
  // pointers); the callable itself is not retained by the registry.
  template <typename Callable>
  [[nodiscard]] static auto HookCallbackEntry(
      FunctionHookTarget<Callable>& hook_target) -> std::uintptr_t
  {
    auto callable = hook_target.CallableRef();
    if constexpr (std::is_function_v<std::remove_pointer_t<Callable>> ||
                  std::is_pointer_v<Callable>)
    {
      return reinterpret_cast<std::uintptr_t>(callable);  // NOLINT
    }
    else
    {
      // Non-capturing lambda: converts to a function pointer of the source
      // signature (Stage 5 subset). Capturing callables are Stage 6.
      Fn* pointer = callable;
      return reinterpret_cast<std::uintptr_t>(pointer);  // NOLINT
    }
  }

  HookBuilder builder_;
  std::uintptr_t address_ = 0;
  std::uintptr_t callback_ = 0;
  void* callable_storage_ = nullptr;
  HookDispatchKind dispatch_kind_ = HookDispatchKind::Direct;
  void (*destroy_callable_storage_)(void*) noexcept = nullptr;
  void* owned_bundle_ = nullptr;
  void (*destroy_owned_bundle_)(void*) noexcept = nullptr;
  void* code_callback_storage_ = nullptr;
  void (*destroy_code_callback_storage_)(void*) noexcept = nullptr;
  bool (*invoke_code_callback_)(void*, CodeBuilder&) noexcept = nullptr;
  void* register_bundle_ = nullptr;
  void (*destroy_register_bundle_)(void*) noexcept = nullptr;
  bool inject_context_ = false;
  bool has_target_ = false;

  friend class ::VeilHook::HookBuilder;
};

}  // namespace detail

}  // namespace VeilHook

#endif  // VEILHOOK_HOOK_HPP
