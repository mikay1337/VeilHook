//==============================================================================
// Stage 2 unit tests: explicit unsupported-instruction classification and the
// explicit capability-failure fallback (PRD §12 Stage 2; ADR-0004 §B.4,
// PRD §10.3).
//
// Unsupported instructions are still decoded structurally, but they are
// marked supported == false with a reason and are never classified as
// silently copyable supported instructions.
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <vector>

#include "VeilHook/Error.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "instruction/decoder/UnsupportedInstructionDecoder.hpp"

using namespace VeilHook;

namespace
{

auto Decoder() -> std::unique_ptr<InstructionDecoder>
{
  auto created = CreatePlatformInstructionDecoder();
  REQUIRE(created.has_value());
  return std::move(*created);
}

auto ToBytes(std::initializer_list<std::uint8_t> values)
    -> std::vector<std::byte>
{
  std::vector<std::byte> bytes;
  bytes.reserve(values.size());
  for (const std::uint8_t value : values)
  {
    bytes.push_back(static_cast<std::byte>(value));
  }
  return bytes;
}

auto Decode(InstructionDecoder& decoder,
            std::initializer_list<std::uint8_t> values)
    -> Result<DecodedInstruction>
{
  const auto bytes = ToBytes(values);
  return decoder.Decode(bytes, 0x1000);
}

}  // namespace

TEST_CASE("Unsupported instructions are marked explicitly with a reason",
          "[decoder][unsupported]")
{
  auto decoder = Decoder();

  struct Case
  {
    std::initializer_list<std::uint8_t> bytes;
    UnsupportedReason reason;
  };

  const std::array<Case, 10> cases{{
      {.bytes = {0x0F, 0x0B}, .reason = UnsupportedReason::Trap},
      {.bytes = {0xE2, 0xFE}, .reason = UnsupportedReason::LoopBranch},
      {.bytes = {0xE3, 0xFE}, .reason = UnsupportedReason::LoopBranch},
      {.bytes = {0x0F, 0x05}, .reason = UnsupportedReason::SystemTransfer},
      {.bytes = {0xCC}, .reason = UnsupportedReason::SystemTransfer},
      {.bytes = {0xCD, 0x2E}, .reason = UnsupportedReason::SystemTransfer},
      {.bytes = {0xE4, 0x00}, .reason = UnsupportedReason::Io},
      {.bytes = {0xFF, 0x28}, .reason = UnsupportedReason::FarTransfer},
      {.bytes = {0xCB}, .reason = UnsupportedReason::FarTransfer},
      {.bytes = {0xC5, 0xF8, 0x77}, .reason = UnsupportedReason::None},
  }};

  for (const auto& test_case : cases)
  {
    auto decoded = Decode(*decoder, test_case.bytes);
    REQUIRE(decoded.has_value());
    CHECK(decoded->unsupported_reason == test_case.reason);
    CHECK(decoded->supported == (test_case.reason == UnsupportedReason::None));
  }

  // Privileged and transactional patterns are rejected as explicit
  // unsupported classifications too.
  auto hlt = Decode(*decoder, {0xF4});
  REQUIRE(hlt.has_value());
  CHECK_FALSE(hlt->supported);
  CHECK(hlt->unsupported_reason == UnsupportedReason::Privileged);

  auto xbegin = Decode(*decoder, {0xC7, 0xF8, 0x00, 0x00, 0x00, 0x00});
  REQUIRE(xbegin.has_value());
  CHECK_FALSE(xbegin->supported);
  CHECK(xbegin->unsupported_reason == UnsupportedReason::Transactional);
}

TEST_CASE("Supported instructions carry no unsupported reason",
          "[decoder][unsupported]")
{
  auto decoder = Decoder();
  for (const auto bytes :
       {std::initializer_list<std::uint8_t>{0x90},
        std::initializer_list<std::uint8_t>{0x55},
        std::initializer_list<std::uint8_t>{0x48, 0x89, 0xE5},
        std::initializer_list<std::uint8_t>{0xE8, 0x00, 0x00, 0x00, 0x00},
        std::initializer_list<std::uint8_t>{0xC3}})
  {
    auto decoded = Decode(*decoder, bytes);
    REQUIRE(decoded.has_value());
    CHECK(decoded->supported);
    CHECK(decoded->unsupported_reason == UnsupportedReason::None);
  }
}

TEST_CASE("Unsupported fallback decoder fails with UnsupportedCapability",
          "[decoder][fallback]")
{
  UnsupportedInstructionDecoder decoder;
  CHECK(decoder.Mode() == InstructionSet::Unknown);

  const std::array<std::byte, 4> bytes{};
  auto decoded = decoder.Decode(bytes, 0x1000);
  REQUIRE_FALSE(decoded.has_value());
  CHECK(decoded.error().Code() == ErrorCode::UnsupportedCapability);

  auto analysis = decoder.AnalyzeBoundaries(bytes, 0x1000);
  REQUIRE_FALSE(analysis.has_value());
  CHECK(analysis.error().Code() == ErrorCode::UnsupportedCapability);
}
