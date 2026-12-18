#ifndef VEILHOOK_ERROR_HPP
#define VEILHOOK_ERROR_HPP

//==============================================================================
// Error model (PRD §10.5).
//
// Requirements reflected here:
//   - std::expected-based, project-owned error type;
//   - a stable machine-readable code, not a message string;
//   - optional platform error code;
//   - actionable diagnostic context.
//
// A bool return is never used where the caller needs to distinguish failure
// reasons (PRD §11.2).
//==============================================================================

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>

#include "VeilHook/Export.hpp"

namespace VeilHook
{

//------------------------------------------------------------------------------
// Error codes
//
// Values are grouped by stage of a hook's life so that callers can branch on
// ranges without exhaustive matching, and so that new codes can be added
// without renumbering existing ones. The numeric values are part of the public
// contract: never reorder, only append within a group.
//------------------------------------------------------------------------------
enum class ErrorCode : std::uint16_t
{
  None = 0,

  // 100s: source / target selection
  SourceNull = 100,
  SourceNotMapped = 101,
  SourceNotExecutable = 102,
  SourceNotInProcess = 103,
  SourceNotInstructionBoundary = 104,
  TargetSignatureMismatch = 105,

  // 200s: platform / configuration
  UnsupportedPlatform = 200,
  UnsupportedArchitecture = 201,
  UnsupportedCapability = 202,
  UnsupportedCallingConvention = 203,
  UnsupportedInstruction = 204,

  // 300s: memory
  MemoryQueryFailed = 300,
  MemoryProtectionFailed = 301,
  MemoryProtectionRestoreFailed = 302,
  MemoryAllocationFailed = 303,
  MemoryNearAllocationFailed = 304,
  MemoryRangeInvalid = 305,
  MemoryReadFailed = 306,
  MemoryWriteFailed = 307,
  MemoryCacheFlushFailed = 308,

  // 400s: decoding and relocation
  DecodeFailed = 400,
  DecodeTruncated = 401,
  RelocationFailed = 402,
  RelocationOutOfRange = 403,
  RelocationUnsupportedPattern = 404,
  TrampolineTooSmall = 405,

  // 500s: patch transaction
  PatchStrategyUnavailable = 500,
  PatchLayoutNotHotpatchable = 501,
  PatchVerificationFailed = 502,
  PatchTargetModified = 503,
  ThreadCoordinationFailed = 504,
  RollbackFailed = 505,
  TargetStateIndeterminate = 506,

  // 600s: hooks and lifecycle
  HookAlreadyExists = 600,
  HookNotFound = 601,
  HookAlreadyEnabled = 602,
  HookNotEnabled = 603,
  HookRemoved = 604,
  HookInvalid = 605,
  ReclamationDeferred = 606,
  CallbackThrew = 607,
  HookRecursionLimit = 608,

  // 700s: reserved (owner-approved removal, 2026-12-18; never reused).
  // Stage 9 register-context codes live at 1100s (see below).

  // 800s: code generation and validation
  CodeValidationFailed = 800,
  CodeMissingContinuation = 801,
  CodeInvalidTerminalFlow = 802,

  // 1000s reserved for internal invariants (see below); the 700s were
  // removed by owner approval (2026-12-18) and are never reused. Stage 9
  // context codes live in their own 1100s group below the internal group.

  // 900s: breakpoints
  BreakpointSlotExhausted = 900,
  BreakpointScopeUnsupported = 901,
  BreakpointHandlerConflict = 902,
  // Stage 10 software breakpoints (ADR-0010).
  BreakpointInvalid = 903,
  BreakpointNotFound = 904,
  BreakpointAlreadyExists = 905,
  BreakpointAlreadyEnabled = 906,
  BreakpointNotEnabled = 907,
  BreakpointUnsupportedInstruction = 908,
  BreakpointStateIndeterminate = 909,

  // 1000s: internal invariants
  InternalInvariantViolated = 1000,
  NotConfigured = 1001,

  // 1100s: register context (Stage 9)
  RegisterContextUnsupported = 1100,
  RegisterHookInvalidParameter = 1101,
  RegisterHookInstructionSiteUnsupported = 1102,
};

//------------------------------------------------------------------------------
// Error category, derived from the code so it cannot drift
//------------------------------------------------------------------------------
enum class ErrorCategory : std::uint8_t
{
  Unknown = 0,
  Usage = 1,
  Platform = 2,
  Memory = 3,
  Instruction = 4,
  Patch = 5,
  Lifecycle = 6,
  // 7: reserved (owner-approved removal, 2026-12-18)
  Codegen = 8,
  Breakpoint = 9,
  Internal = 10,
  // 11: register context (Stage 9)
  RegisterContext = 11,
};

VEILHOOK_NODISCARD VEILHOOK_API auto CategoryOf(ErrorCode code) noexcept
    -> ErrorCategory;

//------------------------------------------------------------------------------
// Error
//
// Value type: cheap to copy, safe to store, no exceptions involved.
//------------------------------------------------------------------------------
class VEILHOOK_API Error
{
 public:
  constexpr Error() noexcept = default;

  constexpr Error(ErrorCode code, std::string_view message = {}) noexcept
      : code_(code), message_(message)
  {
  }

  constexpr Error(ErrorCode code, std::string_view message,
                  std::uint32_t platform_code) noexcept
      : code_(code), message_(message), platform_code_(platform_code)
  {
  }

  //----- inspection ------------------------------------------------------
  VEILHOOK_NODISCARD constexpr auto Code() const noexcept -> ErrorCode
  { return code_; }

  // Not constexpr: it unconditionally calls the exported, out-of-line
  // CategoryOf, so no invocation can be a constant expression. MSVC 19.52
  // accepts the constexpr form, but MSVC 19.44 (the windows-2022 runner
  // toolset) rejects it with C3615.
  VEILHOOK_NODISCARD auto Category() const noexcept -> ErrorCategory
  { return CategoryOf(code_); }

  VEILHOOK_NODISCARD constexpr auto Message() const noexcept -> std::string_view
  { return message_; }

  // Distinct from None() so callers can branch on "no platform detail".
  VEILHOOK_NODISCARD constexpr auto HasPlatformCode() const noexcept -> bool
  { return platform_code_ != 0; }

  VEILHOOK_NODISCARD constexpr auto PlatformCode() const noexcept
      -> std::uint32_t
  { return platform_code_; }

  //----- classification --------------------------------------------------
  VEILHOOK_NODISCARD constexpr auto IsOk() const noexcept -> bool
  { return code_ == ErrorCode::None; }

  VEILHOOK_NODISCARD constexpr auto IsFailure() const noexcept -> bool
  { return code_ != ErrorCode::None; }

  // True when the target's state is not known to be restored. Callers must
  // not treat such a failure as "nothing happened".
  VEILHOOK_NODISCARD constexpr auto IsIndeterminate() const noexcept -> bool
  {
    return code_ == ErrorCode::TargetStateIndeterminate ||
           code_ == ErrorCode::RollbackFailed;
  }

  //----- diagnostics -----------------------------------------------------
  // "code_name: message (platform 0x...)" -- stable prefix, human suffix.
  VEILHOOK_NODISCARD auto ToString() const -> std::string;

 private:
  ErrorCode code_ = ErrorCode::None;
  std::string_view message_;
  std::uint32_t platform_code_ = 0;
};

//------------------------------------------------------------------------------
// Name lookup (stable identifiers for logs and tests)
//------------------------------------------------------------------------------
VEILHOOK_NODISCARD VEILHOOK_API auto Name(ErrorCode code) noexcept
    -> std::string_view;
VEILHOOK_NODISCARD VEILHOOK_API auto Name(ErrorCategory category) noexcept
    -> std::string_view;

//------------------------------------------------------------------------------
// Result
//------------------------------------------------------------------------------
template <typename T = void>
using Result = std::expected<T, Error>;

VEILHOOK_NODISCARD constexpr auto Ok() noexcept -> Result<> { return {}; }

VEILHOOK_NODISCARD constexpr auto Fail(ErrorCode code,
                                       std::string_view message = {}) noexcept
    -> std::unexpected<Error>
{ return std::unexpected(Error{code, message}); }

VEILHOOK_NODISCARD constexpr auto Fail(ErrorCode code, std::string_view message,
                                       std::uint32_t platform_code) noexcept
    -> std::unexpected<Error>
{ return std::unexpected(Error{code, message, platform_code}); }

}  // namespace VeilHook

#endif  // VEILHOOK_ERROR_HPP
