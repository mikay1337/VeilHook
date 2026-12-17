//==============================================================================
// Stage 2 unit tests: instruction-boundary analysis (PRD §12 Stage 2;
// ADR-0004).
//
// Boundaries are real decoded instruction boundaries. A trailing partial
// instruction fails explicitly and no boundary is invented.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <vector>

#include "VeilHook/Error.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"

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

}  // namespace

TEST_CASE("Boundary analysis splits a contiguous instruction stream",
          "[decoder][boundaries]")
{
  auto decoder = Decoder();
  // 55 | 48 89 E5 | 48 83 EC 28 | E8 00 00 00 00 | C3
  // push rbp; mov rbp, rsp; sub rsp, 0x28; call +0; ret
  const auto bytes = ToBytes({0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x28,
                              0xE8, 0x00, 0x00, 0x00, 0x00, 0xC3});

  auto analysis = decoder->AnalyzeBoundaries(bytes, 0x1000);
  REQUIRE(analysis.has_value());
  REQUIRE(analysis->instructions.size() == 5);
  CHECK(analysis->total_length == bytes.size());

  const std::array<std::size_t, 5> offsets{0, 1, 4, 8, 13};
  const std::array<std::uint8_t, 5> lengths{1, 3, 4, 5, 1};
  for (std::size_t i = 0; i < offsets.size(); ++i)
  {
    CHECK(analysis->instructions[i].offset == offsets[i]);
    CHECK(analysis->instructions[i].length == lengths[i]);
    CHECK(analysis->instructions[i].address == 0x1000 + offsets[i]);
    CHECK(analysis->instructions[i].supported);
  }
  CHECK(analysis->instructions[3].branch == BranchKind::Call);
  CHECK(analysis->instructions[4].branch == BranchKind::Return);
}

TEST_CASE("Boundary analysis records branch and RIP-relative flags",
          "[decoder][boundaries]")
{
  auto decoder = Decoder();
  // 48 8B 05 34 12 00 00 | 74 02 | 90 | 90
  const auto bytes = ToBytes(
      {0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00, 0x74, 0x02, 0x90, 0x90});

  auto analysis = decoder->AnalyzeBoundaries(bytes, 0x2000);
  REQUIRE(analysis.has_value());
  REQUIRE(analysis->instructions.size() == 4);
  CHECK(analysis->instructions[0].has_rip_relative_operand);
  CHECK(analysis->instructions[1].branch == BranchKind::Conditional);
  CHECK(analysis->instructions[1].address == 0x2007);
  CHECK(analysis->instructions[2].branch == BranchKind::None);
}

TEST_CASE(
    "Boundary analysis fails explicitly on a trailing partial instruction",
    "[decoder][boundaries][truncated]")
{
  auto decoder = Decoder();
  // nop | nop | first 3 bytes of mov rax, [rip+...]
  const auto bytes = ToBytes({0x90, 0x90, 0x48, 0x8B, 0x05});

  auto analysis = decoder->AnalyzeBoundaries(bytes, 0x1000);
  REQUIRE_FALSE(analysis.has_value());
  CHECK(analysis.error().Code() == ErrorCode::DecodeTruncated);
}

TEST_CASE("Boundary analysis fails explicitly on invalid interior bytes",
          "[decoder][boundaries][invalid]")
{
  auto decoder = Decoder();
  // nop | invalid 3DNow! encoding (0F 0F 00 00) | nop
  const auto bytes = ToBytes({0x90, 0x0F, 0x0F, 0x00, 0x00, 0x90});

  auto analysis = decoder->AnalyzeBoundaries(bytes, 0x1000);
  REQUIRE_FALSE(analysis.has_value());
  CHECK(analysis.error().Code() == ErrorCode::DecodeFailed);

  // An empty span has zero boundaries and zero length.
  const std::array<std::byte, 0> empty{};
  auto empty_analysis = decoder->AnalyzeBoundaries(empty, 0x1000);
  REQUIRE(empty_analysis.has_value());
  CHECK(empty_analysis->instructions.empty());
  CHECK(empty_analysis->total_length == 0);
}

TEST_CASE("Boundary analysis keeps unsupported instructions explicit",
          "[decoder][boundaries][unsupported]")
{
  auto decoder = Decoder();
  // nop | ud2 | ret
  const auto bytes = ToBytes({0x90, 0x0F, 0x0B, 0xC3});

  auto analysis = decoder->AnalyzeBoundaries(bytes, 0x1000);
  REQUIRE(analysis.has_value());
  REQUIRE(analysis->instructions.size() == 3);
  CHECK(analysis->instructions[0].supported);
  CHECK_FALSE(analysis->instructions[1].supported);
  CHECK(analysis->instructions[1].unsupported_reason !=
        UnsupportedReason::None);
  CHECK(analysis->instructions[1].length == 2);
  CHECK(analysis->total_length == 4);
}
