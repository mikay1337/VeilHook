//==============================================================================
// Unsupported-configuration software-breakpoint stub (Stage 10).
//
// On configurations without the Windows x64 backend there is no VEH, so
// handler registration simply fails; the registry surfaces it as
// BreakpointHandlerConflict (PRD §10.3: unsupported functionality returns
// capability errors, never placeholder code).
//==============================================================================

#include "breakpoint/BreakpointRegistry.hpp"

namespace VeilHook::detail
{

auto RegisterSoftwareBreakpointHandler(
    BreakpointRegistry& /*registry*/) noexcept -> bool
{ return false; }

}  // namespace VeilHook::detail
