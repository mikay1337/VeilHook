#include <array>
#include <cstdint>
#include <snitch/snitch.hpp>
#include <string>
#include <string_view>

#include "VeilHook/Error.hpp"

using namespace VeilHook;

TEST_CASE("Error default-constructs to the success code", "[error]")  // NOLINT
{
  const Error error{};

  CHECK(error.Code() == ErrorCode::None);
  CHECK(error.IsOk());
  CHECK_FALSE(error.IsFailure());
  CHECK_FALSE(error.IsIndeterminate());
  CHECK(error.Message().empty());
  CHECK_FALSE(error.HasPlatformCode());
  CHECK(error.PlatformCode() == 0);
}

TEST_CASE("Error stores a stable code", "[error]")  // NOLINT
{
  const Error error{ErrorCode::DecodeFailed, "truncated instruction"};

  CHECK(error.Code() == ErrorCode::DecodeFailed);
  CHECK(error.IsFailure());
  CHECK(error.Message() == "truncated instruction");
}

TEST_CASE("Error carries an optional platform code", "[error]")  // NOLINT
{
  const Error with_platform{ErrorCode::MemoryProtectionFailed, "VirtualProtect",
                            0x57};

  CHECK(with_platform.HasPlatformCode());
  CHECK(with_platform.PlatformCode() == 0x57);

  const Error without_platform{ErrorCode::MemoryProtectionFailed,
                               "VirtualProtect", 0};
  CHECK_FALSE(without_platform.HasPlatformCode());
}

TEST_CASE("Error category follows the code group", "[error]")  // NOLINT
{
  CHECK(CategoryOf(ErrorCode::SourceNull) == ErrorCategory::Usage);
  CHECK(CategoryOf(ErrorCode::UnsupportedPlatform) == ErrorCategory::Platform);
  CHECK(CategoryOf(ErrorCode::MemoryQueryFailed) == ErrorCategory::Memory);
  CHECK(CategoryOf(ErrorCode::DecodeFailed) == ErrorCategory::Instruction);
  CHECK(CategoryOf(ErrorCode::PatchVerificationFailed) == ErrorCategory::Patch);
  CHECK(CategoryOf(ErrorCode::HookAlreadyExists) == ErrorCategory::Lifecycle);
  CHECK(CategoryOf(ErrorCode::ForeignHookDetected) == ErrorCategory::Interop);
  CHECK(CategoryOf(ErrorCode::CodeValidationFailed) == ErrorCategory::Codegen);
  CHECK(CategoryOf(ErrorCode::BreakpointSlotExhausted) ==
        ErrorCategory::Breakpoint);
  CHECK(CategoryOf(ErrorCode::InternalInvariantViolated) ==
        ErrorCategory::Internal);
  CHECK(CategoryOf(ErrorCode::None) == ErrorCategory::Unknown);
}

TEST_CASE("Error code groups are bounded by their hundred",
          "[error]")  // NOLINT
{
  // A code leaking into the neighbouring group would silently change its
  // category, so the documented boundaries are checked explicitly.
  const auto group = [](ErrorCode code) -> std::uint16_t
  { return static_cast<std::uint16_t>(code) / 100; };

  CHECK(group(ErrorCode::SourceNull) == 1);
  CHECK(group(ErrorCode::TargetSignatureMismatch) == 1);
  CHECK(group(ErrorCode::UnsupportedPlatform) == 2);
  CHECK(group(ErrorCode::MemoryReadFailed) == 3);
  CHECK(group(ErrorCode::TrampolineTooSmall) == 4);
  CHECK(group(ErrorCode::TargetStateIndeterminate) == 5);
  CHECK(group(ErrorCode::HookRecursionLimit) == 6);
  CHECK(group(ErrorCode::AdapterVersionUnsupported) == 7);
  CHECK(group(ErrorCode::CodeInvalidTerminalFlow) == 8);
  CHECK(group(ErrorCode::BreakpointHandlerConflict) == 9);
  CHECK(group(ErrorCode::NotConfigured) == 10);
}

TEST_CASE("Indeterminate failures are distinguishable", "[error]")  // NOLINT
{
  // PRD §7.4: a failed rollback must not look like an ordinary failure.
  CHECK(Error{ErrorCode::RollbackFailed}.IsIndeterminate());
  CHECK(Error{ErrorCode::TargetStateIndeterminate}.IsIndeterminate());
  CHECK_FALSE(Error{ErrorCode::PatchVerificationFailed}.IsIndeterminate());
  CHECK_FALSE(Error{}.IsIndeterminate());
}

TEST_CASE("Every documented code has a name that is not a placeholder",
          "[error]")  // NOLINT
{
  constexpr auto kCodes = std::to_array<ErrorCode>({
      ErrorCode::None,
      ErrorCode::SourceNull,
      ErrorCode::SourceNotMapped,
      ErrorCode::SourceNotExecutable,
      ErrorCode::SourceNotInProcess,
      ErrorCode::SourceNotInstructionBoundary,
      ErrorCode::TargetSignatureMismatch,
      ErrorCode::UnsupportedPlatform,
      ErrorCode::UnsupportedArchitecture,
      ErrorCode::UnsupportedCapability,
      ErrorCode::UnsupportedCallingConvention,
      ErrorCode::UnsupportedInstruction,
      ErrorCode::MemoryQueryFailed,
      ErrorCode::MemoryProtectionFailed,
      ErrorCode::MemoryProtectionRestoreFailed,
      ErrorCode::MemoryAllocationFailed,
      ErrorCode::MemoryNearAllocationFailed,
      ErrorCode::MemoryRangeInvalid,
      ErrorCode::MemoryReadFailed,
      ErrorCode::MemoryWriteFailed,
      ErrorCode::MemoryCacheFlushFailed,
      ErrorCode::DecodeFailed,
      ErrorCode::DecodeTruncated,
      ErrorCode::RelocationFailed,
      ErrorCode::RelocationOutOfRange,
      ErrorCode::RelocationUnsupportedPattern,
      ErrorCode::TrampolineTooSmall,
      ErrorCode::PatchStrategyUnavailable,
      ErrorCode::PatchLayoutNotHotpatchable,
      ErrorCode::PatchVerificationFailed,
      ErrorCode::PatchTargetModified,
      ErrorCode::ThreadCoordinationFailed,
      ErrorCode::RollbackFailed,
      ErrorCode::TargetStateIndeterminate,
      ErrorCode::HookAlreadyExists,
      ErrorCode::HookNotFound,
      ErrorCode::HookAlreadyEnabled,
      ErrorCode::HookNotEnabled,
      ErrorCode::HookRemoved,
      ErrorCode::HookInvalid,
      ErrorCode::ReclamationDeferred,
      ErrorCode::CallbackThrew,
      ErrorCode::HookRecursionLimit,
      ErrorCode::ForeignHookDetected,
      ErrorCode::ForeignHookUnsupported,
      ErrorCode::ForeignHookAmbiguous,
      ErrorCode::AdapterVersionUnsupported,
      ErrorCode::CodeValidationFailed,
      ErrorCode::CodeMissingContinuation,
      ErrorCode::CodeInvalidTerminalFlow,
      ErrorCode::BreakpointSlotExhausted,
      ErrorCode::BreakpointScopeUnsupported,
      ErrorCode::BreakpointHandlerConflict,
      ErrorCode::InternalInvariantViolated,
      ErrorCode::NotConfigured,
  });

  for (const auto code : kCodes)
  {
    const auto name = Name(code);
    CHECK_FALSE(name.empty());
    CHECK(name != "Unrecognized");
  }
}

TEST_CASE("Error strings include code, message and platform detail",
          "[error]")  // NOLINT
{
  const Error error{ErrorCode::MemoryProtectionFailed, "VirtualProtect failed",
                    0x1F};
  const auto text = error.ToString();

  CHECK(text.contains("MemoryProtectionFailed"));
  CHECK(text.contains("VirtualProtect failed"));
  CHECK(text.contains("0x0000001F"));
}

TEST_CASE("Error strings omit absent fields", "[error]")  // NOLINT
{
  CHECK(Error{ErrorCode::HookNotFound}.ToString() == "HookNotFound");
  CHECK(Error{ErrorCode::HookNotFound, "missing"}.ToString() ==
        "HookNotFound: missing");
  CHECK(Error{}.ToString() == "None");
}

TEST_CASE("Result helpers produce the expected state", "[error]")  // NOLINT
{
  const Result<> success = Ok();
  CHECK(success.has_value());

  const Result<> failure = Fail(ErrorCode::SourceNull, "source is null");
  CHECK_FALSE(failure.has_value());
  CHECK(failure.error().Code() == ErrorCode::SourceNull);
  CHECK(failure.error().Message() == "source is null");

  const Result<> with_platform =
      Fail(ErrorCode::MemoryQueryFailed, "VirtualQuery", 87);
  CHECK_FALSE(with_platform.has_value());
  CHECK(with_platform.error().PlatformCode() == 87);

  const Result<int> value = 42;
  CHECK(value.has_value());
  CHECK(*value == 42);
}

TEST_CASE("Error categories have stable names", "[error]")  // NOLINT
{
  CHECK(Name(ErrorCategory::Usage) == "Usage");
  CHECK(Name(ErrorCategory::Platform) == "Platform");
  CHECK(Name(ErrorCategory::Memory) == "Memory");
  CHECK(Name(ErrorCategory::Patch) == "Patch");
  CHECK(Name(ErrorCategory::Internal) == "Internal");
  CHECK(Name(ErrorCategory::Unknown) == "Unknown");
}
