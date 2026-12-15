#include <cstdint>
#include <snitch/snitch.hpp>
#include <type_traits>

#include "VeilHook/Version.hpp"

using namespace VeilHook;

TEST_CASE("Compiled version matches the generated configuration",
          "[version]")  // NOLINT
{
  constexpr auto version = CompiledVersion();

  CHECK(version.major == kVersionMajor);
  CHECK(version.minor == kVersionMinor);
  CHECK(version.patch == kVersionPatch);
}

TEST_CASE("Runtime version matches the compiled version in a static build",
          "[version]")  // NOLINT
{
  const auto runtime = RuntimeVersion();

  CHECK(runtime == CompiledVersion());
  CHECK(CheckVersionCompatibility());
}

TEST_CASE("Encoded versions order correctly", "[version]")  // NOLINT
{
  // Guards against a future shift/width change silently breaking ordering.
  constexpr Version low{.major = 0, .minor = 1, .patch = 0};
  constexpr Version high{.major = 0, .minor = 1, .patch = 1};
  constexpr Version newer_minor{.major = 0, .minor = 2, .patch = 0};
  constexpr Version newer_major{.major = 1, .minor = 0, .patch = 0};

  CHECK(low.Encoded() < high.Encoded());
  CHECK(high.Encoded() < newer_minor.Encoded());
  CHECK(newer_minor.Encoded() < newer_major.Encoded());
}

TEST_CASE("Version string is human readable", "[version]")  // NOLINT
{
  constexpr Version version{.major = 1, .minor = 2, .patch = 3};

  CHECK(version.ToString() == "1.2.3");
}

TEST_CASE("Version string formats every field", "[version]")  // NOLINT
{
  // Zeroes and wide values are the cases a naive formatter gets wrong.
  CHECK(Version{.major = 0, .minor = 0, .patch = 0}.ToString() == "0.0.0");
  CHECK(Version{.major = 1, .minor = 0, .patch = 0}.ToString() == "1.0.0");
  CHECK(Version{.major = 0, .minor = 1, .patch = 0}.ToString() == "0.1.0");
  CHECK(Version{.major = 65535, .minor = 65535, .patch = 65535}.ToString() ==
        "65535.65535.65535");
}

TEST_CASE("Version is a trivially copyable value type", "[version]")  // NOLINT
{
  static_assert(std::is_trivially_copyable_v<Version>);
  static_assert(std::is_nothrow_default_constructible_v<Version>);
  static_assert(sizeof(Version) == 6);
  CHECK(true);
}
