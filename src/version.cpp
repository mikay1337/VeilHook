#include "VeilHook/Version.hpp"

#include <array>
#include <cstdio>

namespace VeilHook
{

namespace
{

// The version this binary was built with. It is a constant of the compiled
// library, not a copy of the caller's headers, which is exactly what
// CheckVersionCompatibility() compares in a shared build.
constexpr Version kBuildVersion{
    .major = kVersionMajor, .minor = kVersionMinor, .patch = kVersionPatch};

// 16-bit fields reach 65535, so "65535.65535.65535" plus a terminator is the
// worst case.
constexpr std::size_t kVersionTextCapacity = 24;

}  // namespace

auto Version::ToString() const -> std::string
{
  std::array<char, kVersionTextCapacity> buffer{};

  const auto written = std::snprintf(
      buffer.data(), buffer.size(), "%u.%u.%u", static_cast<unsigned>(major),
      static_cast<unsigned>(minor), static_cast<unsigned>(patch));

  if (written <= 0) { return "unknown"; }

  return {buffer.data(), static_cast<std::size_t>(written)};
}

auto RuntimeVersion() noexcept -> Version { return kBuildVersion; }

auto CheckVersionCompatibility() noexcept -> bool
{
  return RuntimeVersion().Encoded() == CompiledVersion().Encoded();
}

}  // namespace VeilHook
