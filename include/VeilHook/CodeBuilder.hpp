#ifndef VEILHOOK_CODEBUILDER_HPP
#define VEILHOOK_CODEBUILDER_HPP

//==============================================================================
// Stage 8 generated-code target (PRD §6.5, §12 Stage 8; ADR-0015).
//
// `CodeBuilder` IS an AsmJit assembler: it derives from
// `asmjit::x86::Assembler`, so user callbacks write ordinary AsmJit
// (`cb.mov(asmjit::x86::eax, 7)`, labels, XMM forms, `embed`, ...). AsmJit
// is therefore a public, installed dependency of VeilHook (the previous
// PRIVATE-facade decision of ADR-0014 is superseded by ADR-0015).
// `CodeBuilder` only adds the hook-specific helpers:
//
//   * emit_relocated_code() -- inline the relocated displaced original
//     block; falls through into the generated code that follows it.
//   * emit_call_original() -- call the Stage 3 trampoline (executes the
//     original displaced block and continues into the original body,
//     returning normally to the generated code).
//   * emit_jmp_to_original() -- terminal tail-jump to the continuation
//     (`target + displaced_size`, library-computed, never a caller guess).
//   * emit_jmp_absolute(address) -- terminal tail-jump to an explicit
//     address (caller contract).
//
// The registry creates the builder per emission pass (two-pass model,
// ADR-0015 §3): the callback is invoked once against a sizing base and once
// against the allocated detour address; the bytes are then decoded and
// structurally validated (CFG terminal flow, stack state, Safe-mode
// callee-saved discipline) before anything is committed to the target.
//
// Safe mode (default; structural Safe, ADR-0015 §4): terminal flow, stack
// state, and callee-saved discipline are validated over the decoded CFG;
// instructions whose register/stack effects cannot be analyzed (implicit
// clobbers, unsupported categories, unmodelled rsp writes, unanalyzable
// indirect branches) are rejected. Unsafe opt-in (`HookBuilder::unsafe()`)
// skips the ABI/clobber analysis but keeps terminal-flow, stack, and merge
// structure validation. Register-clobber tracking beyond callee-saved
// registers and flags tracking remain deferred caller contracts.
//
// An AsmJit error handler latches the first emission error: ignoring an
// AsmJit return value cannot silently publish bad code.
//==============================================================================

#include <asmjit/x86.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"

namespace VeilHook
{

// Registry-facing emission context for one pass. `displaced_source` is the
// exact displaced original block (see Trampoline::displaced_bytes);
// `trampoline_entry` is used by emit_call_original; `continuation_address`
// is target + displaced_size for emit_jmp_to_original.
struct CodeBuilderContext
{
  std::uint64_t base_address = 0;
  std::uint64_t target_address = 0;
  std::uint64_t continuation_address = 0;
  std::uintptr_t trampoline_entry = 0;
  std::span<const std::byte> displaced_source;
  bool unsafe_mode = false;
};

class VEILHOOK_API CodeBuilder final : public asmjit::x86::Assembler
{
 public:
  // Attach to `code` (already initialized by the registry for a pass).
  explicit CodeBuilder(asmjit::CodeHolder& code,
                       const CodeBuilderContext& context = {});
  ~CodeBuilder() override;

  CodeBuilder(const CodeBuilder&) = delete;
  auto operator=(const CodeBuilder&) = delete;
  CodeBuilder(CodeBuilder&&) = delete;
  auto operator=(CodeBuilder&&) -> CodeBuilder& = delete;

  // --- hook-specific emission
  // ------------------------------------------------- Inline the relocated
  // displaced original block at the current offset. Falls through to
  // subsequently emitted code; original branches targeting the end of the block
  // go to the continuation address. Emitted at most once per pass.
  auto emit_relocated_code() -> asmjit::Error;
  // Call the retained trampoline entry (original function prologue + body
  // head), returning to the instruction after the call.
  auto emit_call_original() -> asmjit::Error;
  // Terminal: tail-jump to `target + displaced_size`.
  auto emit_jmp_to_original() -> asmjit::Error;
  // Terminal: tail-jump to an explicit absolute address (caller contract).
  auto emit_jmp_absolute(std::uint64_t address) -> asmjit::Error;

  // --- emission state
  // --------------------------------------------------------- First recorded
  // failure (CodeValidationFailed with a diagnostic, or the specific helper
  // error), or an Ok error while nothing has failed.
  [[nodiscard]] auto error() const noexcept -> Error;

  // Per-pass emission facts for the registry's final validation.
  [[nodiscard]] auto relocated_emitted() const noexcept -> bool;
  [[nodiscard]] auto current_offset() const noexcept -> std::size_t;

 private:
  struct Impl;
  auto RecordAsmJitError(asmjit::Error err) noexcept -> asmjit::Error;
  std::unique_ptr<Impl> impl_;
};

// Convenience: the displaced-original continuation address for a code hook
// is target + displaced_size, computed by the library trampoline (Stage 3).
// The registry derives it; this helper only documents the arithmetic.
[[nodiscard]] constexpr auto CodeHookContinuation(
    std::uint64_t target, std::uint64_t displaced_size) noexcept
    -> std::uint64_t
{ return target + displaced_size; }

//------------------------------------------------------------------------------
// Code hook target selector (PRD §6.5)
//
// `CreateCodeHook(callback)` wraps a `void(CodeBuilder&)` callable. The
// callback is invoked once per emission pass by the registry; it owns the
// generated-body contract documented above. A throwing callback is caught by
// the registry and fails the build (no exception crosses into the detour).
//------------------------------------------------------------------------------
template <typename Callback>
class CodeHookTarget
{
 public:
  constexpr explicit CodeHookTarget(Callback&& callback) noexcept(
      std::is_nothrow_move_constructible_v<Callback>)
      : callback_(std::move(callback))
  {
  }

  [[nodiscard]] constexpr auto CallbackRef() & noexcept -> Callback&
  { return callback_; }

  [[nodiscard]] constexpr auto CallbackRef() const& noexcept -> const Callback&
  { return callback_; }

  [[nodiscard]] constexpr auto CallbackRef() && noexcept -> Callback&&
  { return std::move(callback_); }

 private:
  Callback callback_;
};

template <typename Callback>
CodeHookTarget(Callback&&) -> CodeHookTarget<std::decay_t<Callback>>;

template <typename Callback>
[[nodiscard]] constexpr auto CreateCodeHook(Callback&& callback)
    -> CodeHookTarget<std::decay_t<Callback>>
{
  return CodeHookTarget<std::decay_t<Callback>>(
      std::forward<Callback>(callback));
}

}  // namespace VeilHook

#endif  // VEILHOOK_CODEBUILDER_HPP
