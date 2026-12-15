#ifndef VEILHOOK_EXPORT_HPP
#define VEILHOOK_EXPORT_HPP

//==============================================================================
// Symbol visibility and attribute shims.
//
// Every public header depends on this one, so it is part of the curated public
// surface. It contains no hooks, no platform logic, and no configuration: only
// the macros that other headers are written against.
//
// VEILHOOK_SHARED is defined (PUBLIC) when the library is built as a DLL;
// VEILHOOK_EXPORTS is defined (PRIVATE) only while compiling the library's own
// sources. Getting these two backwards is what the export/import test exists to
// catch, because it turns into an unresolved symbol at link time.
//==============================================================================

#ifdef _WIN32
#define VEILHOOK_PLATFORM_WINDOWS 1
#endif

#ifdef VEILHOOK_EXPORTS
#define VEILHOOK_API __declspec(dllexport)
#elifdef VEILHOOK_SHARED
#define VEILHOOK_API __declspec(dllimport)
#else
#define VEILHOOK_API
#endif

#if defined(__GNUC__) || defined(__clang__)
#define VEILHOOK_LIFETIMEBOUND [[clang::lifetimebound]]
#else
#define VEILHOOK_LIFETIMEBOUND
#endif

#define VEILHOOK_NODISCARD [[nodiscard]]

// [[nodiscard("reason")]] is C++26; C++23 only has the bare attribute. The
// reason is therefore documentation, not something the compiler enforces.
#define VEILHOOK_NODISCARD_REASON(REASON) [[nodiscard]]

#endif  // VEILHOOK_EXPORT_HPP
