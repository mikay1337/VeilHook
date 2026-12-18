#ifndef VEILHOOK_VEILHOOK_HPP
#define VEILHOOK_VEILHOOK_HPP

//==============================================================================
// VeilHook umbrella header (PRD §10.1).
//
// Only curated public headers are included here. Internal implementation
// headers must never become accidental API (PRD §10.1).
//
// Stage 0 exposes the engineering foundation only: error model, platform
// capability model, and versioning. Stage 5 adds the first public hooking
// surface (Hook.hpp: HookBuilder, HookId lifecycle, GetOriginal).
//==============================================================================

#include "VeilHook/Breakpoint.hpp"
#include "VeilHook/CodeBuilder.hpp"
#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "VeilHook/RegisterContext.hpp"
#include "VeilHook/Version.hpp"

#endif  // VEILHOOK_VEILHOOK_HPP
