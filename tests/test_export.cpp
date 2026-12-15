//==============================================================================
// Export/import test (PRD §12 Stage 0: "Export/import tests if shared-library
// build is supported").
//
// The program only exercises the exported surface through the public headers.
// It is built only when VEILHOOK_BUILD_SHARED=ON, where a missing VEILHOOK_API
// on a public symbol turns into a link error instead of a silent inline copy.
//==============================================================================

#include <snitch/snitch.hpp>
#include <string_view>

#include "VeilHook/Config.hpp"
#include "VeilHook/VeilHook.hpp"

using namespace VeilHook;

TEST_CASE("Exported error code names resolve through the DLL",
          "[export][error]")  // NOLINT
{
  // These are non-inline functions: the definition must come from the
  // library binary, not from a header inline.
  CHECK(Name(ErrorCode::DecodeFailed) == "DecodeFailed");
  CHECK(Name(ErrorCategory::Patch) == "Patch");
  CHECK(CategoryOf(ErrorCode::DecodeFailed) == ErrorCategory::Instruction);
}

TEST_CASE("Exported Error::ToString resolves through the DLL",
          "[export][error]")  // NOLINT
{
  const Error error{ErrorCode::HookNotFound, "missing"};
  const auto text = error.ToString();

  CHECK(text.find("HookNotFound") != std::string::npos);
  CHECK(text.find("missing") != std::string::npos);
}

TEST_CASE("Exported platform queries resolve through the DLL",
          "[export][platform]")  // NOLINT
{
  CHECK(platform::Current() == CurrentPlatform());
  CHECK(platform::CurrentArchitecture() == CurrentArchitecture());
  CHECK(platform::Name(Platform::Windows) == "Windows");
  CHECK(platform::IsSupportedTarget() == kSupportedConfiguration);
}

TEST_CASE("Exported version accessors resolve through the DLL",
          "[export][version]")  // NOLINT
{
  CHECK(RuntimeVersion() == CompiledVersion());
  CHECK(CheckVersionCompatibility());
  CHECK(Version{1, 2, 3}.ToString() == "1.2.3");
}
