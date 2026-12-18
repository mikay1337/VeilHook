#ifndef VEILHOOK_REGISTERCONTEXT_HPP
#define VEILHOOK_REGISTERCONTEXT_HPP

//==============================================================================
// Stage 9 x64 saved-context representation (PRD §6.6, §12 Stage 9; ADR-0016).
//
// One canonical x64 saved-context structure. The generated detour saves the
// pre-dispatch machine state into this layout, calls the user callback with
// typed proxy views over it, then restores the (possibly mutated) context and
// jumps to the trampoline. Proxies are views over the saved context, never
// references to live registers (PRD §6.6).
//
// Availability (ADR-0016 §3):
//   * all 16 GPRs (rax..r15): saved and mutable;
//   * rflags: saved and mutable (via `CpuContextView::flags`);
//   * rip (hook site) and rsp (pre-call stack pointer): read-only;
//   * xmm0..xmm5: saved and mutable (Win64 FP/SSE argument registers; this
//     is a deliberate, documented subset – xmm6-xmm15, MXCSR/x87 state and
//     YMM/ZMM state are NOT preserved and are NOT part of the Stage 9
//     contract; requesting them is a compile-time error today).
//
// `RegisterHookTarget<Callable, Mutable>` wraps the callback. `Mutable` is
// derived at compile time from the callback signature: if every context
// parameter is `const`-qualified the hook is read-only; any non-const
// context parameter (or a by-identity `Reg&`) makes it mutable. The
// read-only form cannot mutate through the public types: it receives
// `const` proxies / a `const CpuContextView&` (ADR-0016 §2).
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <tuple>
#include <type_traits>
#include <utility>

namespace VeilHook
{

//------------------------------------------------------------------------------
// Canonical x64 saved-context layout (PRD §6.6: "one canonical
// architecture-specific context structure"). Offsets are part of the internal
// codegen contract between the generated detour (HookRegistry.cpp) and the
// proxies below; the public surface is the typed views, not raw offsets.
//------------------------------------------------------------------------------

struct X64SavedContext
{
  // GPR slots, in canonical register-number order: index N holds reg N
  // (0=rax, 1=rcx, 2=rdx, 3=rbx, 4=rsp, 5=rbp, 6=rsi, 7=rdi, 8=r8 .. 15=r15).
  std::array<std::uint64_t, 16> gprs{};

  std::uint64_t rflags = 0;
  std::uint64_t rip = 0;  // hook site address (read-only)

  // xmm0..xmm5, 16 bytes each (Win64 FP/SSE argument registers).
  std::array<std::array<std::byte, 16>, 6> xmm{};
};

inline constexpr std::size_t kXmmRegisterCount = 6;
inline constexpr std::size_t kRspIndex = 4;
inline constexpr std::size_t kRipOffset =
    offsetof(X64SavedContext, rip);  // NOLINT(misc-include-cleaner)
inline constexpr std::size_t kRflagsOffset =
    offsetof(X64SavedContext, rflags);  // NOLINT(misc-include-cleaner)
inline constexpr std::size_t kXmmBaseOffset =
    offsetof(X64SavedContext, xmm);  // NOLINT(misc-include-cleaner)

//------------------------------------------------------------------------------
// Register proxies
//
// `RegisterProxy<IsMutable>` is a non-owning view over one saved-context GPR
// slot. Const form: reads only – no assignment operators, so a read-only
// callback cannot mutate through the public types. Mutable form: assignment
// from an integer writes the saved slot.
//
// rsp and rip have dedicated read-only aliases: they are never mutable.
//------------------------------------------------------------------------------

template <bool IsMutable>
class RegisterProxy
{
 public:
  constexpr RegisterProxy() noexcept = default;
  constexpr RegisterProxy(std::uint64_t* slot) noexcept : slot_(slot) {}
  constexpr RegisterProxy(const RegisterProxy&) noexcept = default;
  constexpr RegisterProxy(RegisterProxy&&) noexcept = default;
  constexpr auto operator=(RegisterProxy&&) noexcept
      -> RegisterProxy& = default;
  constexpr ~RegisterProxy() = default;

  [[nodiscard]] constexpr auto value() const noexcept -> std::uint64_t
  { return slot_ != nullptr ? *slot_ : std::uint64_t{0}; }

  [[nodiscard]] constexpr operator std::uint64_t() const noexcept
  { return value(); }

  constexpr auto operator=(std::uint64_t new_value) noexcept -> RegisterProxy&
    requires IsMutable
  {
    if (slot_ != nullptr) { *slot_ = new_value; }
    return *this;
  }

  constexpr auto operator=(const RegisterProxy& other) noexcept
      -> RegisterProxy&
    requires IsMutable
  {
    if (this == &other) { return *this; }
    if (slot_ != nullptr) { *slot_ = other.value(); }
    return *this;
  }

 private:
  std::uint64_t* slot_ = nullptr;
};

// Each named register is a DISTINCT type (a thin derived class), so the
// compile-time signature inspection can tell `RegRax` from `RegRdx` — plain
// aliases to RegisterProxy<false> would all be the same type and the first
// spelling would win for every parameter.
template <bool IsMutable>
class RegBase : public RegisterProxy<IsMutable>
{
 public:
  using RegisterProxy<IsMutable>::RegisterProxy;
  constexpr RegBase(const RegBase&) noexcept = default;
  constexpr RegBase(RegBase&&) noexcept = default;
  constexpr auto operator=(RegBase&&) noexcept -> RegBase& = default;
  constexpr ~RegBase() = default;

  constexpr auto operator=(std::uint64_t new_value) noexcept -> RegBase&
    requires IsMutable
  {
    static_cast<RegisterProxy<IsMutable>&>(*this) = new_value;
    return *this;
  }

  constexpr auto operator=(const RegBase& other) noexcept -> RegBase&
    requires IsMutable
  {
    if (this == &other) { return *this; }
    static_cast<RegisterProxy<IsMutable>&>(*this) = other.value();
    return *this;
  }

  constexpr auto operator=(const RegBase& other) noexcept -> RegBase& = default;
};

struct RegRaxMutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegRcxMutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegRdxMutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegRbxMutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegRbpMutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegRsiMutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegRdiMutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegR8Mutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegR9Mutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegR10Mutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegR11Mutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegR12Mutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegR13Mutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegR14Mutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};
struct RegR15Mutable : RegBase<true>
{
  using RegBase<true>::RegBase;
  using RegBase<true>::operator=;
};

// rsp/rip: observation only. `RegisterProxy<false>` has no assignment.
struct RegRsp : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegRip : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegRax : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegRcx : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegRdx : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegRbx : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegRbp : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegRsi : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegRdi : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegR8 : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegR9 : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegR10 : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegR11 : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegR12 : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegR13 : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegR14 : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};
struct RegR15 : RegBase<false>
{
  using RegBase<false>::RegBase;
  using RegBase<false>::operator=;
};

//------------------------------------------------------------------------------
// Field accessors over the saved context (flags, rip, rsp, xmm)
//------------------------------------------------------------------------------

template <bool IsMutable>
class FlagsProxy
{
 public:
  constexpr FlagsProxy() noexcept = default;
  constexpr FlagsProxy(std::uint64_t* slot) noexcept : slot_(slot) {}

  [[nodiscard]] constexpr auto value() const noexcept -> std::uint64_t
  { return slot_ != nullptr ? *slot_ : std::uint64_t{0}; }

  [[nodiscard]] constexpr operator std::uint64_t() const noexcept
  { return value(); }

  [[nodiscard]] constexpr auto carry() const noexcept -> bool
  { return (value() & 0x1ULL) != 0; }
  [[nodiscard]] constexpr auto parity() const noexcept -> bool
  { return (value() & 0x4ULL) != 0; }
  [[nodiscard]] constexpr auto auxiliary_carry() const noexcept -> bool
  { return (value() & 0x10ULL) != 0; }
  [[nodiscard]] constexpr auto zero() const noexcept -> bool
  { return (value() & 0x40ULL) != 0; }
  [[nodiscard]] constexpr auto sign() const noexcept -> bool
  { return (value() & 0x80ULL) != 0; }
  [[nodiscard]] constexpr auto trap() const noexcept -> bool
  { return (value() & 0x100ULL) != 0; }
  [[nodiscard]] constexpr auto interrupt() const noexcept -> bool
  { return (value() & 0x200ULL) != 0; }
  [[nodiscard]] constexpr auto direction() const noexcept -> bool
  { return (value() & 0x400ULL) != 0; }
  [[nodiscard]] constexpr auto overflow() const noexcept -> bool
  { return (value() & 0x800ULL) != 0; }

  constexpr auto operator=(std::uint64_t new_value) noexcept -> FlagsProxy&
    requires IsMutable
  {
    if (slot_ != nullptr) { *slot_ = new_value; }
    return *this;
  }

 private:
  std::uint64_t* slot_ = nullptr;
};

//------------------------------------------------------------------------------
// Full-context view
//
// `CpuContextView<IsMutable>` is the canonical whole-context view. With
// IsMutable=false, every member is const / read-only: GPRs are returned by
// value as read-only proxies and `flags()` returns a read-only FlagsProxy.
// With IsMutable=true, GPR accessors return mutable proxies (except
// rsp/rip, always read-only) and `flags()` is mutable.
//------------------------------------------------------------------------------

template <bool IsMutable>
class CpuContextView
{
 public:
  constexpr CpuContextView() noexcept = default;
  constexpr explicit CpuContextView(X64SavedContext* context) noexcept
      : context_(context)
  {
  }

  [[nodiscard]] constexpr auto valid() const noexcept -> bool
  { return context_ != nullptr; }
  explicit constexpr operator bool() const noexcept { return valid(); }

  // Raw saved-context access is internal plumbing for the thunk; the public
  // mutation surface is the proxies above.
  [[nodiscard]] constexpr auto context() const noexcept -> X64SavedContext*
  { return context_; }

  template <std::size_t Index>
  [[nodiscard]] constexpr auto gpr() const noexcept
  {
    static_assert(Index < 16, "x64 GPR index out of range");
    using Proxy = std::conditional_t<IsMutable, RegisterProxy<true>,
                                     RegisterProxy<false>>;
    if (context_ == nullptr) { return Proxy{}; }
    if constexpr (Index == kRspIndex)
    {
      return RegisterProxy<false>{&context_->gprs[Index]};
    }
    else
    {
      return Proxy{&context_->gprs[Index]};
    }
  }

  [[nodiscard]] constexpr auto rax() const noexcept { return gpr<0>(); }
  [[nodiscard]] constexpr auto rcx() const noexcept { return gpr<1>(); }
  [[nodiscard]] constexpr auto rdx() const noexcept { return gpr<2>(); }
  [[nodiscard]] constexpr auto rbx() const noexcept { return gpr<3>(); }
  [[nodiscard]] constexpr auto rsp() const noexcept -> RegisterProxy<false>
  { return gpr<kRspIndex>(); }
  [[nodiscard]] constexpr auto rbp() const noexcept { return gpr<5>(); }
  [[nodiscard]] constexpr auto rsi() const noexcept { return gpr<6>(); }
  [[nodiscard]] constexpr auto rdi() const noexcept { return gpr<7>(); }
  [[nodiscard]] constexpr auto r8() const noexcept { return gpr<8>(); }
  [[nodiscard]] constexpr auto r9() const noexcept { return gpr<9>(); }
  [[nodiscard]] constexpr auto r10() const noexcept { return gpr<10>(); }
  [[nodiscard]] constexpr auto r11() const noexcept { return gpr<11>(); }
  [[nodiscard]] constexpr auto r12() const noexcept { return gpr<12>(); }
  [[nodiscard]] constexpr auto r13() const noexcept { return gpr<13>(); }
  [[nodiscard]] constexpr auto r14() const noexcept { return gpr<14>(); }
  [[nodiscard]] constexpr auto r15() const noexcept { return gpr<15>(); }

  [[nodiscard]] constexpr auto flags() const noexcept
  {
    using Proxy = FlagsProxy<IsMutable>;
    if (context_ == nullptr) { return Proxy{}; }
    return Proxy{&context_->rflags};
  }

  [[nodiscard]] constexpr auto rip() const noexcept -> RegisterProxy<false>
  {
    if (context_ == nullptr) { return RegisterProxy<false>{}; }
    return RegisterProxy<false>{&context_->rip};
  }

  [[nodiscard]] constexpr auto xmm(std::size_t index) const noexcept
      -> std::array<std::byte, 16>
  {
    if (context_ == nullptr || index >= kXmmRegisterCount) { return {}; }
    return context_->xmm[index];
  }

  constexpr auto set_xmm(std::uint64_t low, std::uint64_t high,
                         std::size_t index) noexcept -> void
    requires IsMutable
  {
    if (context_ == nullptr || index >= kXmmRegisterCount) { return; }
    std::memcpy(context_->xmm[index].data(), &low, sizeof(low));  // NOLINT
    std::memcpy(context_->xmm[index].data() + 8, &high,
                sizeof(high));  // NOLINT
  }

 private:
  X64SavedContext* context_ = nullptr;
};

// `Reg` is the PRD §6.6 full-context alias (read-only by default; the
// mutable alias is spelled out explicitly so constness is visible).
using Reg = CpuContextView<false>;
using RegMutable = CpuContextView<true>;

//------------------------------------------------------------------------------
// XMM proxy (xmm0..xmm5 only; Stage 9 subset, ADR-0016 §3)
//------------------------------------------------------------------------------

template <bool IsMutable>
class XmmProxy
{
 public:
  constexpr XmmProxy() noexcept = default;
  constexpr XmmProxy(std::byte* slot) noexcept : slot_(slot) {}

  [[nodiscard]] constexpr auto bytes() const noexcept
      -> std::array<std::byte, 16>
  {
    std::array<std::byte, 16> result{};
    if (slot_ != nullptr) { std::memcpy(result.data(), slot_, result.size()); }
    return result;
  }

  [[nodiscard]] constexpr auto low() const noexcept -> std::uint64_t
  {
    std::uint64_t result = 0;
    if (slot_ != nullptr) { std::memcpy(&result, slot_, sizeof(result)); }
    return result;
  }

  [[nodiscard]] constexpr auto high() const noexcept -> std::uint64_t
  {
    std::uint64_t result = 0;
    if (slot_ != nullptr) { std::memcpy(&result, slot_ + 8, sizeof(result)); }
    return result;
  }

  constexpr auto set(std::uint64_t low, std::uint64_t high) noexcept -> void
    requires IsMutable
  {
    if (slot_ == nullptr) { return; }
    std::memcpy(slot_, &low, sizeof(low));        // NOLINT
    std::memcpy(slot_ + 8, &high, sizeof(high));  // NOLINT
  }

 private:
  std::byte* slot_ = nullptr;
};

//------------------------------------------------------------------------------
// Callback-signature inspection (PRD §6.6: "inspected at compile time to
// derive which register views are requested when feasible").
//
// A register-hook callback takes zero or more view parameters, each of which
// must be one of the typed proxies / context views above (by value or by
// const& / &). Anything else is rejected with a static_assert at
// `.target(...)`. The thunk builds exactly the requested views, in parameter
// order, over the single canonical saved context.
//------------------------------------------------------------------------------

namespace detail
{

template <typename T>
struct IsRegisterView : std::false_type
{
};

template <bool M>
struct IsRegisterView<RegisterProxy<M>> : std::true_type
{
};
template <bool M>
struct IsRegisterView<RegBase<M>> : std::true_type
{
};

// Any named-register type (RegRax, RegRcxMutable, ...): derived from a
// RegBase. This is the complete supported-register predicate.
template <typename T>
inline constexpr bool kIsNamedRegister =
    std::is_base_of_v<RegBase<true>, std::remove_cvref_t<T>> ||
    std::is_base_of_v<RegBase<false>, std::remove_cvref_t<T>>;
template <bool M>
struct IsRegisterView<FlagsProxy<M>> : std::true_type
{
};
template <bool M>
struct IsRegisterView<CpuContextView<M>> : std::true_type
{
};
template <bool M>
struct IsRegisterView<XmmProxy<M>> : std::true_type
{
};

template <typename Param>
struct ViewInfo;

template <bool M>
struct ViewInfo<RegisterProxy<M>>
{
  static constexpr bool valid = true;
  static constexpr bool mutable_view = M;
  static constexpr bool is_context = false;
  static constexpr std::size_t gpr_index = ~std::size_t{0};
};

template <bool M>
struct ViewInfo<FlagsProxy<M>>
{
  static constexpr bool valid = true;
  static constexpr bool mutable_view = M;
  static constexpr bool is_context = false;
  static constexpr std::size_t gpr_index = ~std::size_t{0};
};

template <bool M>
struct ViewInfo<CpuContextView<M>>
{
  static constexpr bool valid = true;
  static constexpr bool mutable_view = M;
  static constexpr bool is_context = true;
  static constexpr std::size_t gpr_index = ~std::size_t{0};
};

template <bool M>
struct ViewInfo<XmmProxy<M>>
{
  static constexpr bool valid = true;
  static constexpr bool mutable_view = M;
  static constexpr bool is_context = false;
  static constexpr std::size_t gpr_index = ~std::size_t{0};
};

// GPR index for each single-register proxy spelling. `kind` selects the
// family: 0 = GPR, 1 = flags, 2 = context, 3 = xmm.
struct RegSlotInfo
{
  int kind;           // 0 GPR, 1 flags, 2 context, 3 xmm
  std::size_t index;  // GPR number, or xmm index
};

template <typename T>
[[nodiscard]] constexpr auto SlotFor() noexcept -> RegSlotInfo
{
  using Bare = std::remove_cvref_t<T>;
  if constexpr (std::is_same_v<Bare, RegRax> ||
                std::is_same_v<Bare, RegRaxMutable>)
  {
    return {.kind = 0, .index = 0};
  }
  else if constexpr (std::is_same_v<Bare, RegRcx> ||
                     std::is_same_v<Bare, RegRcxMutable>)
  {
    return {.kind = 0, .index = 1};
  }
  else if constexpr (std::is_same_v<Bare, RegRdx> ||
                     std::is_same_v<Bare, RegRdxMutable>)
  {
    return {.kind = 0, .index = 2};
  }
  else if constexpr (std::is_same_v<Bare, RegRbx> ||
                     std::is_same_v<Bare, RegRbxMutable>)
  {
    return {.kind = 0, .index = 3};
  }
  else if constexpr (std::is_same_v<Bare, RegRsp>)
  {
    return {.kind = 0, .index = kRspIndex};
  }
  else if constexpr (std::is_same_v<Bare, RegRbp> ||
                     std::is_same_v<Bare, RegRbpMutable>)
  {
    return {.kind = 0, .index = 5};
  }
  else if constexpr (std::is_same_v<Bare, RegRsi> ||
                     std::is_same_v<Bare, RegRsiMutable>)
  {
    return {.kind = 0, .index = 6};
  }
  else if constexpr (std::is_same_v<Bare, RegRdi> ||
                     std::is_same_v<Bare, RegRdiMutable>)
  {
    return {.kind = 0, .index = 7};
  }
  else if constexpr (std::is_same_v<Bare, RegR8> ||
                     std::is_same_v<Bare, RegR8Mutable>)
  {
    return {.kind = 0, .index = 8};
  }
  else if constexpr (std::is_same_v<Bare, RegR9> ||
                     std::is_same_v<Bare, RegR9Mutable>)
  {
    return {.kind = 0, .index = 9};
  }
  else if constexpr (std::is_same_v<Bare, RegR10> ||
                     std::is_same_v<Bare, RegR10Mutable>)
  {
    return {.kind = 0, .index = 10};
  }
  else if constexpr (std::is_same_v<Bare, RegR11> ||
                     std::is_same_v<Bare, RegR11Mutable>)
  {
    return {.kind = 0, .index = 11};
  }
  else if constexpr (std::is_same_v<Bare, RegR12> ||
                     std::is_same_v<Bare, RegR12Mutable>)
  {
    return {.kind = 0, .index = 12};
  }
  else if constexpr (std::is_same_v<Bare, RegR13> ||
                     std::is_same_v<Bare, RegR13Mutable>)
  {
    return {.kind = 0, .index = 13};
  }
  else if constexpr (std::is_same_v<Bare, RegR14> ||
                     std::is_same_v<Bare, RegR14Mutable>)
  {
    return {.kind = 0, .index = 14};
  }
  else if constexpr (std::is_same_v<Bare, RegR15> ||
                     std::is_same_v<Bare, RegR15Mutable>)
  {
    return {.kind = 0, .index = 15};
  }
  else if constexpr (std::is_same_v<Bare, FlagsProxy<true>> ||
                     std::is_same_v<Bare, FlagsProxy<false>>)
  {
    return {.kind = 1, .index = 0};
  }
  else if constexpr (std::is_same_v<Bare, CpuContextView<true>> ||
                     std::is_same_v<Bare, CpuContextView<false>>)
  {
    return {.kind = 2, .index = 0};
  }
  else if constexpr (std::is_same_v<Bare, XmmProxy<true>> ||
                     std::is_same_v<Bare, XmmProxy<false>>)
  {
    return {.kind = 3, .index = 0};
  }
  else
  {
    return {.kind = -1, .index = 0};
  }
}

// Mutable if the parameter itself is non-const (by & or by value of a
// mutable proxy type). A `const T&` parameter is read-only. Named-register
// types carry their mutability in their RegBase<M> base.
template <typename Param>
[[nodiscard]] constexpr auto ViewMutability() noexcept -> bool
{
  using Bare = std::remove_cvref_t<Param>;
  if constexpr (std::is_base_of_v<RegBase<true>, Bare>) { return true; }
  else if constexpr (!std::is_base_of_v<RegBase<false>, Bare> &&
                     IsRegisterView<Bare>::value)
  {
    return ViewInfo<Bare>::mutable_view;
  }
  else
  {
    return false;
  }
}

template <typename Param>
[[nodiscard]] constexpr auto ParamIsMutable() noexcept -> bool
{
  if constexpr (std::is_lvalue_reference_v<Param>)
  {
    using Referenced = std::remove_reference_t<Param>;
    if constexpr (std::is_const_v<Referenced>) { return false; }
    else
    {
      return ViewMutability<Param>();
    }
  }
  else
  {
    return ViewMutability<Param>();
  }
}

template <typename T>
inline constexpr bool kIsSupportedRegisterParameter =
    IsRegisterView<std::remove_cvref_t<T>>::value || kIsNamedRegister<T>;

// Builds one view argument for the callback, in parameter order. Returns the
// decayed view type; the caller materializes views as lvalues so `T&`
// parameters bind (a temporary cannot).
template <typename Param>
[[nodiscard]] constexpr auto MakeView(X64SavedContext* context,
                                      std::size_t xmm_index) noexcept
    -> std::remove_cvref_t<Param>
{
  using Bare = std::remove_cvref_t<Param>;
  constexpr bool is_mutable = ParamIsMutable<Param>();
  if constexpr (std::is_same_v<Bare, CpuContextView<true>> ||
                std::is_same_v<Bare, CpuContextView<false>>)
  {
    return Bare{context};
    (void)is_mutable;
  }
  else if constexpr (std::is_same_v<Bare, FlagsProxy<true>> ||
                     std::is_same_v<Bare, FlagsProxy<false>>)
  {
    return Bare{&context->rflags};
    (void)is_mutable;
  }
  else if constexpr (std::is_same_v<Bare, XmmProxy<true>> ||
                     std::is_same_v<Bare, XmmProxy<false>>)
  {
    const auto slot = xmm_index < kXmmRegisterCount ? xmm_index : 0;
    return Bare{context->xmm[slot].data()};
    (void)is_mutable;
  }
  else
  {
    constexpr auto slot = SlotFor<Param>();
    static_assert(slot.kind == 0 || slot.kind == 3,
                  "register hook parameter is not a supported register view");
    return Bare{&context->gprs[slot.index]};
    (void)is_mutable;
  }
}

}  // namespace detail

//------------------------------------------------------------------------------
// Register hook target selector (PRD §6.6)
//
// `CreateRegisterHook(callable)` wraps a C++ callable whose parameters are
// typed register views. The signature is inspected at compile time: every
// parameter must be a supported view (a GPR proxy, flags, a full context, or
// an XMM proxy), taken by value or by reference. Non-const parameters make
// the hook mutable; all-const parameters make it read-only – and the
// read-only form physically cannot mutate the saved context through the
// public types (no assignment operators on the const proxies).
//------------------------------------------------------------------------------

template <typename Callable>
class RegisterHookTarget
{
 public:
  constexpr explicit RegisterHookTarget(Callable&& callable) noexcept(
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

// Callable arity / parameter inspection. Extracted per callable form instead
// of relying on function-pointer conversion, so capturing lambdas work too.
namespace detail
{

template <typename Member>
struct CallableTraits;

template <typename C, typename R, typename... Ps>
struct CallableTraits<R (C::*)(Ps...) const>
{
  using Params = std::tuple<Ps...>;
  static constexpr std::size_t count = sizeof...(Ps);
};

template <typename C, typename R, typename... Ps>
struct CallableTraits<R (C::*)(Ps...)>
{
  using Params = std::tuple<Ps...>;
  static constexpr std::size_t count = sizeof...(Ps);
};

template <typename C, typename R, typename... Ps>
struct CallableTraits<R (C::*)(Ps...) const noexcept>
{
  using Params = std::tuple<Ps...>;
  static constexpr std::size_t count = sizeof...(Ps);
};

template <typename C, typename R, typename... Ps>
struct CallableTraits<R (C::*)(Ps...) noexcept>
{
  using Params = std::tuple<Ps...>;
  static constexpr std::size_t count = sizeof...(Ps);
};

template <typename R, typename... Ps>
struct CallableTraits<R (*)(Ps...)>
{
  using Params = std::tuple<Ps...>;
  static constexpr std::size_t count = sizeof...(Ps);
};

template <typename R, typename... Ps>
struct CallableTraits<R (*)(Ps...) noexcept>
{
  using Params = std::tuple<Ps...>;
  static constexpr std::size_t count = sizeof...(Ps);
};

template <typename Callable>
using CallableParamsFor =
    CallableTraits<decltype(&std::decay_t<Callable>::operator())>::Params;

template <typename Callable>
inline constexpr std::size_t kRegisterHookParamCount =
    CallableTraits<decltype(&std::decay_t<Callable>::operator())>::count;

// Whether a parameter pack is all supported register views (value or ref).
template <typename... Ps>
[[nodiscard]] constexpr auto AllRegisterViews() noexcept -> bool
{ return (kIsSupportedRegisterParameter<Ps> && ...); }

// Whether any parameter (by-value mutable proxy, or non-const & to a mutable
// proxy/context) requests mutation.
template <typename... Ps>
[[nodiscard]] constexpr auto AnyMutableView() noexcept -> bool
{ return (ParamIsMutable<Ps>() || ...); }

template <typename... Ps>
[[nodiscard]] constexpr auto AllViewsAreRegisterViews(
    std::tuple<Ps...> /*params*/) noexcept -> bool
{ return AllRegisterViews<Ps...>(); }

template <typename... Ps>
[[nodiscard]] constexpr auto AnyViewIsMutable(
    std::tuple<Ps...> /*params*/) noexcept -> bool
{ return AnyMutableView<Ps...>(); }

template <typename... Ps>
[[nodiscard]] constexpr auto CountXmmViews(
    std::tuple<Ps...> /*params*/) noexcept -> std::size_t
{
  return ((SlotFor<Ps>().kind == 3 ? std::size_t{1} : std::size_t{0}) + ... +
          std::size_t{0});
}

// Pack-level predicates over a parameter tuple (used by the builder's
// static_asserts without materializing a tuple value).
template <typename Tuple>
struct TupleAllRegisterViews;

template <typename... Ps>
struct TupleAllRegisterViews<std::tuple<Ps...>>
{
  static constexpr bool value = AllRegisterViews<Ps...>();
};

template <typename Tuple>
inline constexpr bool kAllRegisterViews = TupleAllRegisterViews<Tuple>::value;

template <typename Tuple>
struct TupleXmmCount;

template <typename... Ps>
struct TupleXmmCount<std::tuple<Ps...>>
{
  static constexpr std::size_t value =
      ((SlotFor<Ps>().kind == 3 ? std::size_t{1} : std::size_t{0}) + ... +
       std::size_t{0});
};

template <typename Tuple>
inline constexpr std::size_t kXmmViewCount = TupleXmmCount<Tuple>::value;

// Invokes the callback with views built over `context`. Views are
// materialized as lvalues (so `T&` parameters bind); XMM parameters are
// assigned xmm indices in parameter order (0, 1, 2, ...).
template <typename Callable, typename... Ps, std::size_t... Index>
auto InvokeRegisterCallbackImpl(Callable& callable, X64SavedContext* context,
                                std::index_sequence<Index...> /*indices*/)
    -> void
{
  std::size_t xmm_index = 0;
  auto next_xmm = [&]() -> std::size_t
  {
    const auto result = xmm_index;
    ++xmm_index;
    return result;
  };
  std::tuple<std::remove_cvref_t<Ps>...> views{MakeView<Ps>(
      context, SlotFor<Ps>().kind == 3 ? next_xmm() : std::size_t{0})...};
  std::invoke(callable, std::get<Index>(views)...);
}

template <typename Callable, typename... Ps>
auto InvokeRegisterCallback(Callable& callable, X64SavedContext* context,
                            std::tuple<Ps...> /*params*/) -> void
{
  InvokeRegisterCallbackImpl<Callable, Ps...>(callable, context,
                                              std::index_sequence_for<Ps...>{});
}

// Type-only entry (no tuple value materialized): the parameter pack comes
// from the callable's own signature type, which may contain references.
template <typename Callable, typename... Ps>
auto InvokeRegisterCallbackWithParams(Callable& callable,
                                      X64SavedContext* context,
                                      std::tuple<Ps...>* /*params*/) -> void
{
  InvokeRegisterCallbackImpl<Callable, Ps...>(callable, context,
                                              std::index_sequence_for<Ps...>{});
}

}  // namespace detail

template <typename Callable>
RegisterHookTarget(Callable&&) -> RegisterHookTarget<std::decay_t<Callable>>;

template <typename Callable>
[[nodiscard]] constexpr auto CreateRegisterHook(Callable&& callable)
{
  return RegisterHookTarget<std::decay_t<Callable>>(
      std::forward<Callable>(callable));
}

}  // namespace VeilHook

#endif  // VEILHOOK_REGISTERCONTEXT_HPP
