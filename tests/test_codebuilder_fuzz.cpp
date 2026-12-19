//==============================================================================
// Stage 13 deterministic bounded fuzz coverage for generated-code validation
// (PRD §13.1 "Fuzz tests: ... code-builder state validation", §13.3).
//
// Each seeded iteration feeds a bounded random byte stream (and mutations of
// curated valid streams) into ValidateCodeHookBuffer in Safe and Unsafe mode.
// Invariants:
//   - no crash or out-of-bounds read;
//   - the result is a success or one of the documented validation/decoder
//     error codes, never an internal invariant violation;
//   - replaying the same bytes yields the identical outcome;
//   - optional VEILHOOK_FUZZ_SEED reproduces a failing run.
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <optional>
#include <snitch/snitch.hpp>
#include <span>
#include <vector>

#include "VeilHook/Error.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "instruction/relocation/CodeValidation.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kDefaultSeed = std::uint64_t{0x13C0DEB0F1E5ULL};
constexpr auto kIterations = std::size_t{6000};
constexpr auto kMaxLength = std::size_t{32};
constexpr auto kBaseAddress = std::uint64_t{0x100000};
constexpr auto kTargetAddress = std::uint64_t{0x150000};

auto FuzzSeed() -> std::uint64_t
{
  char* raw = nullptr;
  std::size_t length = 0;
  if (_dupenv_s(&raw, &length, "VEILHOOK_FUZZ_SEED") != 0 || raw == nullptr)
  {
    return kDefaultSeed;
  }
  const std::unique_ptr<char, decltype(&std::free)> owned(raw, &std::free);
  if (*raw == '\0') { return kDefaultSeed; }
  char* end = nullptr;
  const auto parsed = std::strtoull(raw, &end, 0);
  if (end == raw || end == nullptr || *end != '\0') { return kDefaultSeed; }
  return static_cast<std::uint64_t>(parsed);
}

auto SplitMix64(std::uint64_t& state) noexcept -> std::uint64_t
{
  state += 0x9E3779B97F4A7C15ULL;
  auto value = state;
  value = (value ^ (value >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  value = (value ^ (value >> 27U)) * 0x94D049BB133111EBULL;
  return value ^ (value >> 31U);
}

auto IsExpectedCode(ErrorCode code) noexcept -> bool
{
  switch (code)
  {
    case ErrorCode::None:
    case ErrorCode::CodeMissingContinuation:
    case ErrorCode::CodeInvalidTerminalFlow:
    case ErrorCode::CodeValidationFailed:
    case ErrorCode::RelocationUnsupportedPattern:
    case ErrorCode::DecodeFailed:
    case ErrorCode::DecodeTruncated:
    case ErrorCode::UnsupportedInstruction: return true;
    default: return false;
  }
}

auto ValidateBothModes(InstructionDecoder& decoder,
                       const std::vector<std::byte>& bytes, bool unsafe_mode)
    -> Result<void>
{
  return ValidateCodeHookBuffer(
      decoder, CodeHookValidationRequest{.code = bytes,
                                         .image = bytes,
                                         .base_address = kBaseAddress,
                                         .target_address = kTargetAddress,
                                         .displaced_source = {},
                                         .unsafe_mode = unsafe_mode});
}

}  // namespace

TEST_CASE("Stage 13 fuzz: generated-code validation bounds random streams",
          "[fuzz][codegen][stage13]")  // NOLINT
{
  auto created = CreatePlatformInstructionDecoder();
  REQUIRE(created.has_value());
  InstructionDecoder& decoder = **created;

  const auto seed = FuzzSeed();
  CAPTURE(seed);

  // Curated valid and almost-valid streams; random mutations exercise
  // branches near real code generation rather than only random byte noise.
  const std::array<std::vector<std::byte>, 4> corpus = {
      std::vector<std::byte>{std::byte{0xC3}},
      std::vector<std::byte>{std::byte{0xB8}, std::byte{0x2A}, std::byte{0x00},
                             std::byte{0x00}, std::byte{0x00}, std::byte{0xC3}},
      std::vector<std::byte>{std::byte{0x53}, std::byte{0x48}, std::byte{0x89},
                             std::byte{0xC3}, std::byte{0x5B}, std::byte{0xC3}},
      std::vector<std::byte>{std::byte{0x31}, std::byte{0xC0}, std::byte{0x83},
                             std::byte{0xC0}, std::byte{0x01},
                             std::byte{0xC3}}};

  std::uint64_t state = seed;
  for (std::size_t iteration = 0; iteration < kIterations; ++iteration)
  {
    std::vector<std::byte> bytes;
    const auto mode = SplitMix64(state) % 3U;
    if (mode == 0)
    {
      const auto length =
          static_cast<std::size_t>(SplitMix64(state) % (kMaxLength + 1));
      bytes.resize(length);
      for (auto& byte : bytes)
      {
        byte = static_cast<std::byte>(SplitMix64(state) & 0xFFU);
      }
    }
    else
    {
      bytes =
          corpus[static_cast<std::size_t>(SplitMix64(state) % corpus.size())];
      const auto mutations = 1U + static_cast<unsigned>(SplitMix64(state) % 4U);
      for (unsigned m = 0; m < mutations; ++m)
      {
        const auto choice = SplitMix64(state) % 3U;
        if (choice == 0 && !bytes.empty())
        {
          bytes[static_cast<std::size_t>(SplitMix64(state) % bytes.size())] =
              static_cast<std::byte>(SplitMix64(state) & 0xFFU);
        }
        else if (choice == 1 && bytes.size() < kMaxLength)
        {
          bytes.push_back(static_cast<std::byte>(SplitMix64(state) & 0xFFU));
        }
        else if (!bytes.empty()) { bytes.pop_back(); }
      }
    }

    for (const bool unsafe_mode : {false, true})
    {
      const auto first = ValidateBothModes(decoder, bytes, unsafe_mode);
      const auto second = ValidateBothModes(decoder, bytes, unsafe_mode);
      CAPTURE(iteration, seed, unsafe_mode, bytes.size());
      REQUIRE(first.has_value() == second.has_value());
      if (!first)
      {
        CHECK(first.error().Code() == second.error().Code());
        CHECK(IsExpectedCode(first.error().Code()));
        CHECK(first.error().Code() != ErrorCode::InternalInvariantViolated);
      }
    }
  }
}
