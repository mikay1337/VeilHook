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
// Stage 5 scope (documented subset): Safe mode only, coldpatch inline jump
// only, typed function sources and raw addresses with an explicit signature,
// function pointers and non-capturing callables. Capturing lambdas and
// `HookContext<Fn>` arrive in Stage 6; hotpatch in Stage 7; code/register/
// breakpoint targets in later stages. Unsupported requests fail with
// structured errors, never silent stubs (PRD §10.3, §11.2).
//
// The builder is a header template over the source signature: the signature
// is deduced from a function pointer/reference source, or supplied
// explicitly as `.source<Fn>(address)` for raw addresses. Target signature
// mismatches against a knowable source type are compile-time errors
// (PRD §6.3). The certificate of compatibility is checked at `.target(...)`
// time through the callable's own signature -- see the constraints below.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <utility>

#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"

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
    auto* function = reinterpret_cast<Fn>(entry_address_);  // NOLINT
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
// same hook (transaction quiescence refuses the caller-in-range case);
// Stage 6 `request_disable_self()` is the callback-safe operation.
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
  Cold,
  Hotpatch,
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
// Internal build request (opaque to callers)
//
// The typed builder templates translate their accumulated configuration into
// this neutral request and pass it to the library's build implementation.
// It is declared here so the header templates can construct it; callers must
// not depend on its layout beyond construction by the builder.
//------------------------------------------------------------------------------
namespace detail
{

struct HookBuildRequest
{
  std::uintptr_t target_address = 0;
  SafetyMode safety = SafetyMode::Safe;
  PatchKind patch = PatchKind::Cold;
  RedirectKind redirect = RedirectKind::InlineJump;
  // Function-hook callback entry point (the procedure the detour targets)
  // and the callable's own storage, kept alive by the registry entry.
  std::uintptr_t callback_address = 0;
  // Erased owning storage for the callable, produced by the builder and
  // consumed by the registry. Null when the callable needs no storage
  // (function pointers and stateless non-capturing lambdas).
  void* callable_storage = nullptr;
  void (*destroy_callable_storage)(void*) noexcept = nullptr;
};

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

// Forward declaration: HookBuilder::source() returns this stage.
template <typename Fn>
class TypedHookBuilder;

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

  // Exists so the request fails explicitly at build time (Stage 5 has no
  // proven hotpatch layout; Stage 7), never silently downgraded.
  [[nodiscard]] constexpr auto patch_with_hotpatch() && noexcept
      -> HookBuilder&&
  {
    patch_ = PatchKind::Hotpatch;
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

  [[nodiscard]] constexpr auto patch_with_hotpatch() && noexcept
      -> TypedHookBuilder&&
  {
    builder_.patch_ = PatchKind::Hotpatch;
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

  // Function-pointer and non-capturing callable targets (Stage 5).
  template <typename Callable>
  [[nodiscard]] auto target(
      FunctionHookTarget<Callable> hook_target) && -> TypedHookBuilder
  {
    static_assert(
        kCallableMatchesSignature<Callable, Fn>,
        "function hook target is incompatible with the source signature; "
        "the callable must be invocable with the source arguments and "
        "convertible to the source return type (PRD §6.3)");
    callback_ = HookCallbackEntry<Callable>(hook_target);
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
    request.destroy_callable_storage = destroy_callable_storage_;
    // Ownership of the callable storage moves to the registry on success;
    // on failure the builder retains it and destroys it below.
    auto built = BuildHook(request);
    if (!built)
    {
      if (destroy_callable_storage_ != nullptr)
      {
        destroy_callable_storage_(callable_storage_);
      }
      return built;
    }
    callable_storage_ = nullptr;
    destroy_callable_storage_ = nullptr;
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
  void (*destroy_callable_storage_)(void*) noexcept = nullptr;
  bool has_target_ = false;

  friend class ::VeilHook::HookBuilder;
};

}  // namespace detail

}  // namespace VeilHook

#endif  // VEILHOOK_HOOK_HPP
