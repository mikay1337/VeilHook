//==============================================================================
// Stage 3 tests: deterministic bounded-input relocation fuzzing (PRD §12
// Stage 3: fuzz relocation input with bounded buffers; ADR-0004 §B.4).
//
// Seeded PRNG feeds canary-guarded bounded buffers into the relocator. The
// invariants for every input:
//   - guard bytes survive (the relocator never writes outside its inputs);
//   - success implies a fully consistent, validated plan: total size, the
//     trailing continuation offset, the size bound, and contiguous
//     instruction offsets all check out, and ValidateRelocationPlan passes;
//   - failure is always one of the explicit relocation/decode codes, never
//     a crash or a silent partial plan;
//   - replaying the same bytes yields an identical outcome.
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <vector>

#include "VeilHook/Error.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "instruction/relocation/CodeValidation.hpp"
#include "instruction/relocation/Relocation.hpp"

using namespace VeilHook;

namespace
{

constexpr auto kBaseSeed = std::uint64_t{0xA0761D6478BD642FULL};
constexpr auto kIterations = std::size_t{20000};
constexpr auto kMaxFuzzLength = std::size_t{32};
constexpr auto kGuardSize = std::size_t{8};
constexpr auto kGuardByte = std::byte{0xA5};
constexpr auto kSourceAddress = std::uint64_t{0x100000};
constexpr auto kTrampolineAddress = std::uint64_t{0x200000};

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

auto MakeRelocator() -> std::unique_ptr<InstructionRelocator>
{
  auto created = CreatePlatformRelocator();
  REQUIRE(created.has_value());
  return std::move(*created);
}

auto MakeDecoder() -> std::unique_ptr<InstructionDecoder>
{
  auto created = CreatePlatformInstructionDecoder();
  REQUIRE(created.has_value());
  return std::move(*created);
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

auto IsRelocationFailureCode(ErrorCode code) noexcept -> bool
{
  return code == ErrorCode::DecodeFailed ||
         code == ErrorCode::DecodeTruncated ||
         code == ErrorCode::RelocationFailed ||
         code == ErrorCode::RelocationOutOfRange ||
         code == ErrorCode::RelocationUnsupportedPattern;
}

auto PlanOnce(InstructionRelocator& relocator, InstructionDecoder& decoder,
              std::span<const std::byte> bytes,
              std::size_t minimum_displaced_size) -> Result<RelocationPlan>
{
  const RelocationRequest request{
      .source_address = kSourceAddress,
      .source_bytes = bytes,
      .minimum_displaced_size = minimum_displaced_size,
      .trampoline_address = kTrampolineAddress,
  };
  auto planned = relocator.Plan(decoder, request);

  if (planned.has_value())
  {
    const auto& plan = *planned;
    CHECK(plan.total_size == plan.bytes.size());
    CHECK(plan.continuation_offset + 5 == plan.total_size);
    CHECK(plan.total_size <= (plan.displaced_size * 3) + 5);
    CHECK(plan.displaced_size >= minimum_displaced_size);
    CHECK(plan.continuation_target ==
          kSourceAddress + static_cast<std::uint64_t>(plan.displaced_size));
    CHECK(plan.trampoline_address == kTrampolineAddress);

    std::size_t offset = 0;
    std::size_t relocated = 0;
    for (const auto& instruction : plan.instructions)
    {
      CHECK(instruction.source_offset == offset);
      // Relocated layout is contiguous; a short-branch promotion may grow an
      // instruction (2->6 bytes) but the total still fits the 3x bound.
      CHECK(instruction.relocated_offset == relocated);
      CHECK(instruction.relocated_length <=
            static_cast<std::uint8_t>(instruction.source_length * 3));
      offset += instruction.source_length;
      relocated += instruction.relocated_length;
    }
    CHECK(offset == plan.displaced_size);
    CHECK(relocated == plan.continuation_offset);
    CHECK(ValidateRelocationPlan(decoder, plan).has_value());
  }
  else
  {
    CHECK(IsRelocationFailureCode(planned.error().Code()));
  }
  return planned;
}

void CheckInput(InstructionRelocator& relocator, InstructionDecoder& decoder,
                std::span<const std::byte> bytes,
                std::size_t minimum_displaced_size)
{
  const auto first =
      PlanOnce(relocator, decoder, bytes, minimum_displaced_size);
  // Determinism: the same input replays identically.
  const auto second =
      PlanOnce(relocator, decoder, bytes, minimum_displaced_size);
  REQUIRE(first.has_value() == second.has_value());
  if (first.has_value())
  {
    CHECK(first->bytes == second->bytes);
    CHECK(first->total_size == second->total_size);
    CHECK(first->displaced_size == second->displaced_size);
  }
  else
  {
    CHECK(first.error().Code() == second.error().Code());
  }
}

struct CorpusEntry
{
  std::initializer_list<std::uint8_t> bytes;
};

auto BuildCorpus() -> std::vector<std::vector<std::uint8_t>>
{
  const std::array<CorpusEntry, 12> entries{{
      {{0x90, 0x90, 0xC3}},
      {{0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x28}},
      {{0xE8, 0x05, 0x00, 0x00, 0x00}},
      {{0x74, 0x05, 0x90, 0x90}},
      {{0xEB, 0xFE}},
      {{0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00}},
      {{0x0F, 0x85, 0x10, 0x00, 0x00, 0x00}},
      {{0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3}},
      {{0xE2, 0x10}},        // loop (unsupported)
      {{0x0F, 0x0B}},        // ud2 (unsupported)
      {{0xFF, 0xD0, 0xC3}},  // indirect call
      {{0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00}},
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

TEST_CASE(
    "Fuzz: random bounded buffers produce validated plans or explicit "
    "failures",
    "[relocation][fuzz]")  // NOLINT
{
  auto decoder = MakeDecoder();
  auto relocator = MakeRelocator();
  Rng rng(kBaseSeed);

  for (std::size_t iteration = 0; iteration < kIterations; ++iteration)
  {
    const auto size = rng.NextRange(kMaxFuzzLength + 1);
    std::vector<std::byte> buffer(kGuardSize + size + kGuardSize, kGuardByte);
    auto* data = buffer.data() + kGuardSize;
    for (std::size_t i = 0; i < size; ++i)
    {
      data[i] = static_cast<std::byte>(rng.NextByte());
    }

    const std::span<const std::byte> bytes{data, size};
    const auto minimum = size == 0 ? 1 : 1 + rng.NextRange(size);
    CheckInput(*relocator, *decoder, bytes, minimum);
    REQUIRE(GuardIntact(buffer, size));
  }
}

TEST_CASE("Fuzz: mutated curated corpus exercises branch and RIP paths",
          "[relocation][fuzz]")  // NOLINT
{
  auto decoder = MakeDecoder();
  auto relocator = MakeRelocator();
  const auto corpus = BuildCorpus();
  Rng rng(kBaseSeed ^ 0xABCDEF1234567890ULL);

  for (std::size_t iteration = 0; iteration < kIterations; ++iteration)
  {
    const auto& source = corpus[rng.NextRange(corpus.size())];
    auto size = source.size();
    if (rng.NextRange(4) == 0) { size = std::min(size + 1, kMaxFuzzLength); }
    else if (rng.NextRange(4) == 0 && size > 0) { --size; }

    std::vector<std::byte> buffer(kGuardSize + size + kGuardSize, kGuardByte);
    auto* data = buffer.data() + kGuardSize;
    if (size > 0)
    {
      std::memcpy(data, source.data(), std::min(size, source.size()));
    }
    const auto mutations = rng.NextRange(3);
    for (std::size_t m = 0; m < mutations && size > 0; ++m)
    {
      data[rng.NextRange(size)] = static_cast<std::byte>(rng.NextByte());
    }

    const std::span<const std::byte> bytes{data, size};
    const auto minimum = size == 0 ? 1 : 1 + rng.NextRange(size);
    CheckInput(*relocator, *decoder, bytes, minimum);
    REQUIRE(GuardIntact(buffer, size));
  }
}
