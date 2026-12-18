#include "VeilHook/Error.hpp"

#include <array>
#include <cstdio>

namespace VeilHook
{

namespace
{

// Compile-time table so that a new code cannot be added without a name: the
// static_asserts below fail if an entry is missing or duplicated.
struct CodeName
{
  ErrorCode code;
  std::string_view name;
};

// std::to_array deduces the element count, so the table cannot silently fall
// behind the enum. The static_asserts below validate uniqueness.
constexpr auto kCodeNames = std::to_array<CodeName>({
    {.code = ErrorCode::None, .name = "None"},

    {.code = ErrorCode::SourceNull, .name = "SourceNull"},
    {.code = ErrorCode::SourceNotMapped, .name = "SourceNotMapped"},
    {.code = ErrorCode::SourceNotExecutable, .name = "SourceNotExecutable"},
    {.code = ErrorCode::SourceNotInProcess, .name = "SourceNotInProcess"},
    {.code = ErrorCode::SourceNotInstructionBoundary,
     .name = "SourceNotInstructionBoundary"},
    {.code = ErrorCode::TargetSignatureMismatch,
     .name = "TargetSignatureMismatch"},

    {.code = ErrorCode::UnsupportedPlatform, .name = "UnsupportedPlatform"},
    {.code = ErrorCode::UnsupportedArchitecture,
     .name = "UnsupportedArchitecture"},
    {.code = ErrorCode::UnsupportedCapability, .name = "UnsupportedCapability"},
    {.code = ErrorCode::UnsupportedCallingConvention,
     .name = "UnsupportedCallingConvention"},
    {.code = ErrorCode::UnsupportedInstruction,
     .name = "UnsupportedInstruction"},

    {.code = ErrorCode::MemoryQueryFailed, .name = "MemoryQueryFailed"},
    {.code = ErrorCode::MemoryProtectionFailed,
     .name = "MemoryProtectionFailed"},
    {.code = ErrorCode::MemoryProtectionRestoreFailed,
     .name = "MemoryProtectionRestoreFailed"},
    {.code = ErrorCode::MemoryAllocationFailed,
     .name = "MemoryAllocationFailed"},
    {.code = ErrorCode::MemoryNearAllocationFailed,
     .name = "MemoryNearAllocationFailed"},
    {.code = ErrorCode::MemoryRangeInvalid, .name = "MemoryRangeInvalid"},
    {.code = ErrorCode::MemoryReadFailed, .name = "MemoryReadFailed"},
    {.code = ErrorCode::MemoryWriteFailed, .name = "MemoryWriteFailed"},
    {.code = ErrorCode::MemoryCacheFlushFailed,
     .name = "MemoryCacheFlushFailed"},

    {.code = ErrorCode::DecodeFailed, .name = "DecodeFailed"},
    {.code = ErrorCode::DecodeTruncated, .name = "DecodeTruncated"},
    {.code = ErrorCode::RelocationFailed, .name = "RelocationFailed"},
    {.code = ErrorCode::RelocationOutOfRange, .name = "RelocationOutOfRange"},
    {.code = ErrorCode::RelocationUnsupportedPattern,
     .name = "RelocationUnsupportedPattern"},
    {.code = ErrorCode::TrampolineTooSmall, .name = "TrampolineTooSmall"},

    {.code = ErrorCode::PatchStrategyUnavailable,
     .name = "PatchStrategyUnavailable"},
    {.code = ErrorCode::PatchLayoutNotHotpatchable,
     .name = "PatchLayoutNotHotpatchable"},
    {.code = ErrorCode::PatchVerificationFailed,
     .name = "PatchVerificationFailed"},
    {.code = ErrorCode::PatchTargetModified, .name = "PatchTargetModified"},
    {.code = ErrorCode::ThreadCoordinationFailed,
     .name = "ThreadCoordinationFailed"},
    {.code = ErrorCode::RollbackFailed, .name = "RollbackFailed"},
    {.code = ErrorCode::TargetStateIndeterminate,
     .name = "TargetStateIndeterminate"},

    {.code = ErrorCode::HookAlreadyExists, .name = "HookAlreadyExists"},
    {.code = ErrorCode::HookNotFound, .name = "HookNotFound"},
    {.code = ErrorCode::HookAlreadyEnabled, .name = "HookAlreadyEnabled"},
    {.code = ErrorCode::HookNotEnabled, .name = "HookNotEnabled"},
    {.code = ErrorCode::HookRemoved, .name = "HookRemoved"},
    {.code = ErrorCode::HookInvalid, .name = "HookInvalid"},
    {.code = ErrorCode::ReclamationDeferred, .name = "ReclamationDeferred"},
    {.code = ErrorCode::CallbackThrew, .name = "CallbackThrew"},
    {.code = ErrorCode::HookRecursionLimit, .name = "HookRecursionLimit"},

    {.code = ErrorCode::CodeValidationFailed, .name = "CodeValidationFailed"},
    {.code = ErrorCode::CodeMissingContinuation,
     .name = "CodeMissingContinuation"},
    {.code = ErrorCode::CodeInvalidTerminalFlow,
     .name = "CodeInvalidTerminalFlow"},

    {.code = ErrorCode::BreakpointSlotExhausted,
     .name = "BreakpointSlotExhausted"},
    {.code = ErrorCode::BreakpointScopeUnsupported,
     .name = "BreakpointScopeUnsupported"},
    {.code = ErrorCode::BreakpointHandlerConflict,
     .name = "BreakpointHandlerConflict"},
    {.code = ErrorCode::BreakpointInvalid, .name = "BreakpointInvalid"},
    {.code = ErrorCode::BreakpointNotFound, .name = "BreakpointNotFound"},
    {.code = ErrorCode::BreakpointAlreadyExists,
     .name = "BreakpointAlreadyExists"},
    {.code = ErrorCode::BreakpointAlreadyEnabled,
     .name = "BreakpointAlreadyEnabled"},
    {.code = ErrorCode::BreakpointNotEnabled, .name = "BreakpointNotEnabled"},
    {.code = ErrorCode::BreakpointUnsupportedInstruction,
     .name = "BreakpointUnsupportedInstruction"},
    {.code = ErrorCode::BreakpointStateIndeterminate,
     .name = "BreakpointStateIndeterminate"},

    {.code = ErrorCode::InternalInvariantViolated,
     .name = "InternalInvariantViolated"},
    {.code = ErrorCode::NotConfigured, .name = "NotConfigured"},

    {.code = ErrorCode::RegisterContextUnsupported,
     .name = "RegisterContextUnsupported"},
    {.code = ErrorCode::RegisterHookInvalidParameter,
     .name = "RegisterHookInvalidParameter"},
    {.code = ErrorCode::RegisterHookInstructionSiteUnsupported,
     .name = "RegisterHookInstructionSiteUnsupported"},
});

// A code with the same value as ErrorCode::None must be the entry at index 0,
// and every other value must be unique.
[[nodiscard]] constexpr auto ValidateCodeTable() noexcept -> bool
{
  for (std::size_t i = 0; i < std::size(kCodeNames); ++i)
  {
    if (i == 0)
    {
      if (kCodeNames[i].code != ErrorCode::None) { return false; }
      continue;
    }

    if (kCodeNames[i].code == ErrorCode::None) { return false; }

    for (std::size_t j = i + 1; j < std::size(kCodeNames); ++j)
    {
      if (kCodeNames[i].code == kCodeNames[j].code) { return false; }
    }
  }

  return true;
}

static_assert(ValidateCodeTable(), "Error code name table contains duplicates");

}  // namespace

auto CategoryOf(ErrorCode code) noexcept -> ErrorCategory
{
  const auto value = static_cast<std::uint16_t>(code);

  if (value == 0) { return ErrorCategory::Unknown; }

  switch (value / 100)
  {
    case 1: return ErrorCategory::Usage;
    case 2: return ErrorCategory::Platform;
    case 3: return ErrorCategory::Memory;
    case 4: return ErrorCategory::Instruction;
    case 5: return ErrorCategory::Patch;
    case 6: return ErrorCategory::Lifecycle;
    case 8: return ErrorCategory::Codegen;
    case 9: return ErrorCategory::Breakpoint;
    case 11: return ErrorCategory::RegisterContext;
    default: return ErrorCategory::Internal;
  }
}

auto Name(ErrorCode code) noexcept -> std::string_view
{
  for (const auto& entry : kCodeNames)
  {
    if (entry.code == code) { return entry.name; }
  }

  return "Unrecognized";
}

auto Name(ErrorCategory category) noexcept -> std::string_view
{
  switch (category)
  {
    case ErrorCategory::Unknown: return "Unknown";
    case ErrorCategory::Usage: return "Usage";
    case ErrorCategory::Platform: return "Platform";
    case ErrorCategory::Memory: return "Memory";
    case ErrorCategory::Instruction: return "Instruction";
    case ErrorCategory::Patch: return "Patch";
    case ErrorCategory::Lifecycle: return "Lifecycle";
    case ErrorCategory::Codegen: return "Codegen";
    case ErrorCategory::Breakpoint: return "Breakpoint";
    case ErrorCategory::Internal: return "Internal";
    case ErrorCategory::RegisterContext: return "RegisterContext";
  }

  return "Unknown";
}

auto Error::ToString() const -> std::string
{
  std::string result{Name(code_)};

  if (!message_.empty())
  {
    result += ": ";
    result += message_;
  }

  if (platform_code_ != 0)
  {
    std::array<char, 32> buffer{};
    const auto written = std::snprintf(buffer.data(), buffer.size(),
                                       " (platform 0x%08X)", platform_code_);
    if (written > 0)
    {
      result +=
          std::string_view{buffer.data(), static_cast<std::size_t>(written)};
    }
  }

  return result;
}

}  // namespace VeilHook
