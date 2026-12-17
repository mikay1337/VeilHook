//==============================================================================
// Stage 2 unit tests: deterministic seeded fuzz harness for decoder input
// handling (PRD §12 Stage 2: fuzz tests for decoder input handling; ADR-0004
// §B.4).
//
// The harness feeds bounded, canary-guarded byte buffers into the decoder and
// verifies the invariants that must hold for every input:
//   - the decoder never reads outside the supplied buffer (guard bytes stay
//     intact and ASan/ASan-preset runs catch any over-read);
//   - a successful decode reports a length within the supplied buffer and the
//     architectural maximum, and its raw bytes equal the supplied prefix;
//   - failures are always explicit Decode* errors, never crashes or silent
//     short reads;
//   - boundary analysis either consumes exactly the supplied span or fails
//     with an explicit decode error.
//
// The PRNG is seeded deterministically so a failing input is reproducible and
// recordable (PRD §13.3). Iteration count is bounded so CTest completes
// quickly while still exploring random bytes and mutated curated encodings.
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <string_view>
#include <vector>

#include "VeilHook/Error.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kBaseSeed = std::uint64_t{0x9E3779B97F4A7C15ULL};
constexpr auto kRandomIterations = std::size_t{20000};
constexpr auto kCorpusIterations = std::size_t{20000};
constexpr auto kMaxFuzzLength = std::size_t{32};
constexpr auto kGuardSize = std::size_t{8};
constexpr auto kGuardByte = std::byte{0xA5};
constexpr auto kMaxRawLength = kMaxInstructionLength;

// xorshift64* PRNG: small, deterministic, replayable.
class Rng
{
 public:
  explicit Rng(std::uint64_t seed) noexcept : state_(seed) {}

  auto Next() noexcept -> std::uint64_t
  {
    state_ ^= state_ >> 12;
    state_ ^= state_ << 25;
    state_ ^= state_ >> 27;
    return state_ * 0x2545F4914F6CDD1DULL;
  }

  auto NextByte() noexcept -> std::uint8_t
  { return static_cast<std::uint8_t>(Next() & 0xFFULL); }

  auto NextRange(std::size_t bound) noexcept -> std::size_t
  { return bound == 0 ? 0 : static_cast<std::size_t>(Next() % bound); }

 private:
  std::uint64_t state_;
};

auto Decoder() -> std::unique_ptr<InstructionDecoder>
{
  auto created = CreatePlatformInstructionDecoder();
  REQUIRE(created.has_value());
  return std::move(*created);
}

auto MakeGuardBuffer(std::size_t size) -> std::vector<std::byte>
{
  std::vector<std::byte> buffer(kGuardSize + size + kGuardSize, kGuardByte);
  return buffer;
}

auto GuardIntact(const std::vector<std::byte>& buffer,
                 std::size_t size) noexcept -> bool
{
  for (std::size_t i = 0; i < kGuardSize; ++i)
  {
    if (buffer[i] != kGuardByte) { return false; }
    if (buffer[kGuardSize + size + i] != kGuardByte) { return false; }
  }
  return true;
}

void CheckDecodeInvariants(InstructionDecoder& decoder,
                           std::span<const std::byte> bytes,
                           std::uint64_t address, std::uint64_t iteration)
{
  auto decoded = decoder.Decode(bytes, address);
  if (decoded.has_value())
  {
    CHECK(decoded->length > 0);
    CHECK(decoded->length <= bytes.size());
    CHECK(decoded->length <= kMaxInstructionLength);
    CHECK(decoded->address == address);
    CHECK(decoded->operand_count <= kMaxInstructionOperands);
    for (std::size_t i = 0; i < decoded->length && i < kMaxRawLength; ++i)
    {
      CHECK(decoded->raw[i] == bytes[i]);
    }
  }
  else
  {
    const auto code = decoded.error().Code();
    CHECK((code == ErrorCode::DecodeFailed ||
           code == ErrorCode::DecodeTruncated));
  }

  auto analysis = decoder.AnalyzeBoundaries(bytes, address);
  if (analysis.has_value())
  {
    CHECK(analysis->total_length == bytes.size());
    std::size_t offset = 0;
    for (const auto& boundary : analysis->instructions)
    {
      CHECK(boundary.offset == offset);
      CHECK(boundary.length > 0);
      CHECK(boundary.length <= kMaxInstructionLength);
      CHECK(boundary.address == address + offset);
      offset += boundary.length;
    }
    CHECK(offset == bytes.size());
  }
  else
  {
    const auto code = analysis.error().Code();
    CHECK((code == ErrorCode::DecodeFailed ||
           code == ErrorCode::DecodeTruncated));
  }

  (void)iteration;
}

// Curated valid encodings plus prefixes and malformed forms, mutated to
// exercise decoder paths near valid instructions.
struct CorpusEntry
{
  std::initializer_list<std::uint8_t> bytes;
};

auto BuildCorpus() -> std::vector<std::vector<std::uint8_t>>
{
  const std::array<CorpusEntry, 22> entries{{
      {{0x90}},
      {{0x55}},
      {{0xC3}},
      {{0x48, 0x89, 0xE5}},
      {{0x48, 0x8D, 0x05, 0x34, 0x12, 0x00, 0x00}},
      {{0x48, 0x83, 0xEC, 0x28}},
      {{0x8B, 0x44, 0x90, 0xF8}},
      {{0x31, 0xC0}},
      {{0xB8, 0x44, 0x33, 0x22, 0x11}},
      {{0x0F, 0x85, 0x10, 0x00, 0x00, 0x00}},
      {{0x74, 0x10}},
      {{0xEB, 0xFD}},
      {{0xE8, 0x05, 0x00, 0x00, 0x00}},
      {{0xFF, 0xD0}},
      {{0x0F, 0x1F, 0x40, 0x00}},
      {{0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00}},
      {{0xF3, 0x0F, 0x1E, 0xFA}},
      {{0xC5, 0xF4, 0x58, 0xC2}},
      {{0xC5, 0xF8, 0x77}},
      {{0x62, 0xF1, 0x74, 0x48, 0x58, 0xC2}},
      {{0x0F, 0x0B}},
      {{0xE4, 0x00}},
  }};

  std::vector<std::vector<std::uint8_t>> corpus;
  corpus.reserve(entries.size());
  for (const auto& entry : entries)
  {
    corpus.emplace_back(entry.bytes.begin(), entry.bytes.end());
  }
  return corpus;
}

}  // namespace

TEST_CASE("Fuzz: random bounded buffers never read past the supplied span",
          "[decoder][fuzz]")
{
  auto decoder = Decoder();
  Rng rng(kBaseSeed);

  for (std::size_t iteration = 0; iteration < kRandomIterations; ++iteration)
  {
    const auto size = rng.NextRange(kMaxFuzzLength + 1);
    auto buffer = MakeGuardBuffer(size);
    auto* data = buffer.data() + kGuardSize;
    for (std::size_t i = 0; i < size; ++i)
    {
      data[i] = static_cast<std::byte>(rng.NextByte());
    }

    const std::span<const std::byte> bytes{data, size};
    CheckDecodeInvariants(*decoder, bytes, 0x1000, iteration);
    REQUIRE(GuardIntact(buffer, size));
  }
}

TEST_CASE(
    "Fuzz: truncated prefixes of every curated instruction do not over-read",
    "[decoder][fuzz]")
{
  auto decoder = Decoder();
  const auto corpus = BuildCorpus();

  for (const auto& instruction : corpus)
  {
    // Every prefix length from 0 to full length - 1 must either fail
    // explicitly (typically DecodeTruncated) or decode a complete shorter
    // instruction, never read past the supplied bytes.
    for (std::size_t length = 0; length < instruction.size(); ++length)
    {
      auto buffer = MakeGuardBuffer(length);
      if (length > 0)
      {
        std::memcpy(buffer.data() + kGuardSize, instruction.data(), length);
      }
      const std::span<const std::byte> bytes{buffer.data() + kGuardSize,
                                             length};
      CheckDecodeInvariants(*decoder, bytes, 0x2000, length);
      REQUIRE(GuardIntact(buffer, length));
    }
  }
}

TEST_CASE("Fuzz: mutated curated corpus with bounded length", "[decoder][fuzz]")
{
  auto decoder = Decoder();
  const auto corpus = BuildCorpus();
  Rng rng(kBaseSeed ^ 0xABCDEF1234567890ULL);

  for (std::size_t iteration = 0; iteration < kCorpusIterations; ++iteration)
  {
    const auto& source = corpus[rng.NextRange(corpus.size())];
    auto size = source.size();
    if (rng.NextRange(4) == 0) { size = std::min(size + 1, kMaxFuzzLength); }
    else if (rng.NextRange(4) == 0 && size > 0) { --size; }

    auto buffer = MakeGuardBuffer(size);
    auto* data = buffer.data() + kGuardSize;
    if (size > 0)
    {
      std::memcpy(data, source.data(), std::min(size, source.size()));
    }

    // Apply between zero and two byte mutations.
    const auto mutations = rng.NextRange(3);
    for (std::size_t m = 0; m < mutations && size > 0; ++m)
    {
      data[rng.NextRange(size)] = static_cast<std::byte>(rng.NextByte());
    }

    const std::span<const std::byte> bytes{data, size};
    CheckDecodeInvariants(*decoder, bytes, 0x3000, iteration);
    REQUIRE(GuardIntact(buffer, size));
  }
}

TEST_CASE("Fuzz: deterministic replay yields identical results",
          "[decoder][fuzz]")
{
  auto first_decoder = Decoder();
  auto second_decoder = Decoder();
  Rng first_rng(kBaseSeed ^ 0x1234567890ABCDEFULL);
  Rng second_rng(kBaseSeed ^ 0x1234567890ABCDEFULL);

  for (std::size_t i = 0; i < 2000; ++i)
  {
    const auto size = first_rng.NextRange(kMaxFuzzLength + 1);
    std::vector<std::byte> bytes(size);
    for (auto& byte : bytes)
    {
      byte = static_cast<std::byte>(first_rng.NextByte());
    }
    // Advance the second PRNG identically and build the same bytes.
    const auto second_size = second_rng.NextRange(kMaxFuzzLength + 1);
    REQUIRE(second_size == size);
    std::vector<std::byte> second_bytes(size);
    for (auto& byte : second_bytes)
    {
      byte = static_cast<std::byte>(second_rng.NextByte());
    }
    REQUIRE(bytes == second_bytes);

    const auto first = first_decoder->Decode(bytes, 0x4000);
    const auto second = second_decoder->Decode(second_bytes, 0x4000);
    REQUIRE(first.has_value() == second.has_value());
    if (first.has_value())
    {
      CHECK(first->length == second->length);
      CHECK(first->mnemonic == second->mnemonic);
      CHECK(first->supported == second->supported);
    }
    else
    {
      CHECK(first.error().Code() == second.error().Code());
    }
  }
}
