#ifndef VEILHOOK_VERSION_HPP
#define VEILHOOK_VERSION_HPP

//==============================================================================
// Version information (PRD §12 Stage 0: "Public export macros and versioning").
//
// The compile-time values come from the generated Config.hpp, which CMake fills
// from the project version, so they can never disagree with it.
//
// RuntimeVersion() exists for shared-library builds, where the loaded binary
// may be older than the headers a caller compiled against.
//==============================================================================

#include <cstdint>
#include <string>

#include "VeilHook/Config.hpp"
#include "VeilHook/Export.hpp"

namespace VeilHook
{

struct Version
{
  std::uint16_t major{};
  std::uint16_t minor{};
  std::uint16_t patch{};

  // Packed as 0xMMmmpp so a single integer carries ordering information.
  VEILHOOK_NODISCARD constexpr auto Encoded() const noexcept -> std::uint32_t
  {
    return (static_cast<std::uint32_t>(major) << 16) |
           (static_cast<std::uint32_t>(minor) << 8) |
           static_cast<std::uint32_t>(patch);
  }

  // Returns an owning string rather than a view into a shared buffer: a view
  // would be silently invalidated by the next call on the same thread, which is
  // exactly the kind of lifetime trap this library must not ship.
  VEILHOOK_NODISCARD VEILHOOK_API auto ToString() const -> std::string;

  friend constexpr auto operator==(const Version&, const Version&) noexcept
      -> bool = default;
};

// Version this translation unit was compiled against.
VEILHOOK_NODISCARD constexpr auto CompiledVersion() noexcept -> Version
{
  return Version{
      .major = kVersionMajor, .minor = kVersionMinor, .patch = kVersionPatch};
}

// Version of the linked VeilHook build. Differs from CompiledVersion() when a
// shared library has been replaced without recompiling the caller.
VEILHOOK_NODISCARD VEILHOOK_API auto RuntimeVersion() noexcept -> Version;

// Guard against header/library mismatch in shared builds. Always true for
// static builds, where a mismatch is impossible.
VEILHOOK_NODISCARD VEILHOOK_API auto CheckVersionCompatibility() noexcept
    -> bool;

}  // namespace VeilHook

#endif  // VEILHOOK_VERSION_HPP
