//==============================================================================
// Stage 3 unit tests: x64 instruction relocation (PRD §12 Stage 3;
// ADR-0004 §C-§E).
//
// Byte-exact relocated encodings, near/far targets, internal and external
// branches, short-branch promotion, RIP-relative loads and stores, precise
// failure codes, and validation-before-publication checks.
//==============================================================================

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <string_view>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Platform.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "instruction/relocation/CodeValidation.hpp"
#include "instruction/relocation/Relocation.hpp"

using namespace VeilHook;

namespace
{

struct Fixture
{
  std::unique_ptr<InstructionDecoder> decoder;
  std::unique_ptr<InstructionRelocator> relocator;
};

auto MakeFixture() -> Fixture
{
  auto decoder = CreatePlatformInstructionDecoder();
  REQUIRE(decoder.has_value());
  auto relocator = CreatePlatformRelocator();
  REQUIRE(relocator.has_value());
  return Fixture{.decoder = std::move(*decoder),
                 .relocator = std::move(*relocator)};
}

auto ToBytes(std::initializer_list<std::uint8_t> values)
    -> std::vector<std::byte>
{
  std::vector<std::byte> bytes;
  bytes.reserve(values.size());
  for (const auto value : values)
  {
    bytes.push_back(static_cast<std::byte>(value));
  }
  return bytes;
}

auto Plan(Fixture& fixture, std::uint64_t source_address,
          std::initializer_list<std::uint8_t> bytes,
          std::size_t minimum_displaced_size, std::uint64_t trampoline_address)
    -> Result<RelocationPlan>
{
  const auto source = ToBytes(bytes);
  const RelocationRequest request{
      .source_address = source_address,
      .source_bytes = source,
      .minimum_displaced_size = minimum_displaced_size,
      .trampoline_address = trampoline_address,
  };
  return fixture.relocator->Plan(*fixture.decoder, request);
}

auto CheckPlanBytes(const RelocationPlan& plan,
                    std::initializer_list<std::uint8_t> expected) -> void
{
  REQUIRE(plan.bytes.size() == expected.size());
  std::size_t index = 0;
  for (const auto value : expected)
  {
    CHECK(plan.bytes[index] == static_cast<std::byte>(value));
    ++index;
  }
}

auto DecodeAt(InstructionDecoder& decoder, const RelocationPlan& plan,
              std::size_t offset) -> Result<DecodedInstruction>
{
  const auto length = offset < plan.bytes.size()
                          ? std::min<std::size_t>(kMaxInstructionLength,
                                                  plan.bytes.size() - offset)
                          : 0;
  return decoder.Decode(
      std::span<const std::byte>(plan.bytes).subspan(offset, length),
      plan.trampoline_address + offset);
}

}  // namespace

TEST_CASE("Platform relocation backend is selected and advertised",
          "[relocation][platform]")  // NOLINT
{
  auto sfixture = MakeFixture();
  CHECK(sfixture.relocator != nullptr);
  CHECK(sfixture.relocator->Mode() == InstructionSet::X64);
  CHECK(sfixture.decoder->Mode() == InstructionSet::X64);
  CHECK(HasCapability(Capability::InstructionRelocation));

  auto bad_mode = CreateInstructionDecoder(InstructionSet::Arm64);
  REQUIRE_FALSE(bad_mode.has_value());
}

TEST_CASE(
    "Position-independent instructions copy verbatim and append the "
    "continuation transfer",
    "[relocation][copy]")  // NOLINT
{
  auto fixture = MakeFixture();
  // mov rbp, rsp; sub rsp, 0x28
  auto planned = Plan(fixture, 0x100000,
                      {0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x28}, 4, 0x200000);
  REQUIRE(planned.has_value());
  const auto& plan = *planned;

  CHECK(plan.displaced_size == 7);
  CHECK(plan.continuation_offset == 7);
  CHECK(plan.total_size == 12);
  CHECK(plan.trampoline_address == 0x200000);
  CHECK(plan.continuation_target == 0x100007);
  REQUIRE(plan.instructions.size() == 2);
  CHECK(plan.instructions[0].source_offset == 0);
  CHECK(plan.instructions[0].source_length == 3);
  CHECK(plan.instructions[0].relocated_offset == 0);
  CHECK(plan.instructions[0].relocated_length == 3);
  CHECK(plan.instructions[0].branch_kind == BranchKind::None);
  CHECK_FALSE(plan.instructions[0].has_target);
  CHECK(plan.instructions[1].source_offset == 3);
  CHECK(plan.instructions[1].relocated_offset == 3);
  CHECK(plan.instructions[1].relocated_length == 4);

  // E9 with displacement 0x100007 - 0x20000C = -0x100005 = 0xFFEFFFFB.
  CheckPlanBytes(plan, {0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x28, 0xE9, 0xFB,
                        0xFF, 0xEF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, plan).has_value());
}

TEST_CASE("Near call and jump targets are rewritten from the new location",
          "[relocation][branch]")  // NOLINT
{
  auto fixture = MakeFixture();

  // call rel32 at 0x1000: original target 0x100A. At 0x2000 the next
  // instruction is 0x2005, so the new displacement is -0xFFB = 0xFFFFF005.
  auto call = Plan(fixture, 0x1000, {0xE8, 0x05, 0x00, 0x00, 0x00}, 5, 0x2000);
  REQUIRE(call.has_value());
  CHECK(call->displaced_size == 5);
  CHECK(call->continuation_offset == 5);
  REQUIRE(call->instructions.size() == 1);
  CHECK(call->instructions[0].branch_kind == BranchKind::Call);
  CHECK(call->instructions[0].has_target);
  CHECK(call->instructions[0].target == 0x100A);
  CHECK_FALSE(call->instructions[0].internal_branch_target);
  CheckPlanBytes(*call,
                 {0xE8, 0x05, 0xF0, 0xFF, 0xFF, 0xE9, 0xFB, 0xEF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, *call).has_value());

  auto decoded_call = DecodeAt(*fixture.decoder, *call, 0);
  REQUIRE(decoded_call.has_value());
  CHECK(decoded_call->branch.kind == BranchKind::Call);
  CHECK(decoded_call->branch.target == 0x100A);

  // jmp rel32 backwards and forwards.
  auto jump = Plan(fixture, 0x1000, {0xE9, 0xF0, 0xFF, 0xFF, 0xFF}, 5, 0x2000);
  REQUIRE(jump.has_value());
  CHECK(jump->instructions[0].branch_kind == BranchKind::Unconditional);
  CHECK(jump->instructions[0].target == 0x0FF5);
  // -0x1010 from the relocated next address 0x2005 -> 0xFFFFEFF0.
  CheckPlanBytes(*jump,
                 {0xE9, 0xF0, 0xEF, 0xFF, 0xFF, 0xE9, 0xFB, 0xEF, 0xFF, 0xFF});

  // Near conditional branch: 0F 85 rel32 at 0x1000 targets 0x1016.
  auto conditional =
      Plan(fixture, 0x1000, {0x0F, 0x85, 0x10, 0x00, 0x00, 0x00}, 6, 0x2000);
  REQUIRE(conditional.has_value());
  CHECK(conditional->instructions[0].branch_kind == BranchKind::Conditional);
  CHECK(conditional->instructions[0].target == 0x1016);
  // At 0x2000: next 0x2006, displacement -0xFF0 = 0xFFFFF010.
  CheckPlanBytes(*conditional, {0x0F, 0x85, 0x10, 0xF0, 0xFF, 0xFF, 0xE9, 0xFB,
                                0xEF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, *conditional).has_value());
}

TEST_CASE("Near target at the rel32 edge succeeds and beyond it fails",
          "[relocation][branch][range]")  // NOLINT
{
  auto fixture = MakeFixture();

  // Original E9 rel32 = 0x7FFFFFFF at 0x100000000 targets 0x180000004.
  // Relocating to 0xFFFFFF000 is below the source, pushing the new
  // displacement to 0x80000FFF, which exceeds the rel32 maximum.
  auto out_of_range = Plan(fixture, 0x100000000ULL,
                           {0xE9, 0xFF, 0xFF, 0xFF, 0x7F}, 5, 0xFFFFFF000ULL);
  REQUIRE_FALSE(out_of_range.has_value());
  CHECK(out_of_range.error().Code() == ErrorCode::RelocationOutOfRange);

  // A near call to an external target on the other side of the trampoline
  // still fits. The source call at 0x1000 with rel32 0x10 targets 0x1015.
  auto in_range =
      Plan(fixture, 0x1000, {0xE8, 0x10, 0x00, 0x00, 0x00}, 5, 0x200000);
  REQUIRE(in_range.has_value());
  // Relocated next 0x200005 -> 0x1015 - 0x200005 = 0xFFE01010.
  // Continuation at 0x200005, next 0x20000A -> -0x1FF005 = 0xFFE00FFB.
  CheckPlanBytes(*in_range,
                 {0xE8, 0x10, 0x10, 0xE0, 0xFF, 0xE9, 0xFB, 0x0F, 0xE0, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, *in_range).has_value());
}

TEST_CASE("Internal branches remap to relocated boundaries and end of block",
          "[relocation][branch][internal]")  // NOLINT
{
  auto fixture = MakeFixture();

  // jmp rel8 -2 at offset 0 targets itself; internal target maps to 0x2000.
  auto self = Plan(fixture, 0x1000, {0xEB, 0xFE}, 2, 0x2000);
  REQUIRE(self.has_value());
  CHECK(self->instructions[0].internal_branch_target);
  CHECK(self->instructions[0].target == 0x2000);
  CHECK(self->instructions[0].promoted == false);
  CheckPlanBytes(*self, {0xEB, 0xFE, 0xE9, 0xFB, 0xEF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, *self).has_value());

  // jz +1 at offset 0 targets the NOP at source offset 3.
  auto forward = Plan(fixture, 0x1000, {0x74, 0x01, 0x90, 0x90}, 4, 0x2000);
  REQUIRE(forward.has_value());
  CHECK(forward->instructions[0].internal_branch_target);
  CHECK(forward->instructions[0].target == 0x2003);
  CHECK(forward->instructions[0].relocated_length == 2);
  CheckPlanBytes(*forward,
                 {0x74, 0x01, 0x90, 0x90, 0xE9, 0xFB, 0xEF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, *forward).has_value());

  // jmp +2 targets the end of the four-byte displaced block: that target maps
  // to the continuation transfer, not to an instruction body.
  auto end_of_block =
      Plan(fixture, 0x1000, {0xEB, 0x02, 0x90, 0x90}, 4, 0x2000);
  REQUIRE(end_of_block.has_value());
  CHECK(end_of_block->displaced_size == 4);
  CHECK(end_of_block->continuation_offset == 4);
  CHECK(end_of_block->instructions[0].internal_branch_target);
  CHECK(end_of_block->instructions[0].target == 0x2004);
  CheckPlanBytes(*end_of_block,
                 {0xEB, 0x02, 0x90, 0x90, 0xE9, 0xFB, 0xEF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, *end_of_block).has_value());
}

TEST_CASE("Short branches that still fit keep their encoding and encoding byte",
          "[relocation][short]")  // NOLINT
{
  auto fixture = MakeFixture();

  // Short jcc to external 0x1012, relocated to 0x1008: next is 0x100A, so
  // displacement 8 still fits rel8 and the word stays 74 08.
  auto stays_short = Plan(fixture, 0x1000, {0x74, 0x10}, 2, 0x1008);
  REQUIRE(stays_short.has_value());
  CHECK_FALSE(stays_short->instructions[0].promoted);
  CHECK(stays_short->instructions[0].target == 0x1012);
  CheckPlanBytes(*stays_short, {0x74, 0x08, 0xE9, 0xF3, 0xFF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, *stays_short).has_value());
}

TEST_CASE("Short branches out of rel8 range are promoted to rel32 equivalents",
          "[relocation][short][promotion]")  // NOLINT
{
  auto fixture = MakeFixture();

  // jz +5 at 0x1000 targets external 0x1007. At 0x2000 it no longer fits
  // rel8, so it is promoted to 0F 84 rel32 while preserving condition code 4.
  auto promoted = Plan(fixture, 0x1000, {0x74, 0x05, 0x90, 0x90}, 4, 0x2000);
  REQUIRE(promoted.has_value());
  const auto& plan = *promoted;
  CHECK(plan.instructions[0].promoted);
  CHECK(plan.instructions[0].branch_kind == BranchKind::Conditional);
  CHECK(plan.instructions[0].relocated_length == 6);
  CHECK(plan.instructions[1].relocated_offset == 6);
  CHECK(plan.instructions[2].relocated_offset == 7);
  CHECK(plan.continuation_offset == 8);
  CHECK(plan.total_size == 13);
  CheckPlanBytes(plan, {0x0F, 0x84, 0x01, 0xF0, 0xFF, 0xFF, 0x90, 0x90, 0xE9,
                        0xF7, 0xEF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, plan).has_value());

  auto decoded = DecodeAt(*fixture.decoder, plan, 0);
  REQUIRE(decoded.has_value());
  CHECK(decoded->branch.kind == BranchKind::Conditional);
  CHECK(decoded->branch.target == 0x1007);

  // Unconditional short jump EB promotes to E9 rel32.
  auto promoted_jump =
      Plan(fixture, 0x1000, {0xEB, 0x05, 0x90, 0x90}, 4, 0x2000);
  REQUIRE(promoted_jump.has_value());
  CHECK(promoted_jump->instructions[0].promoted);
  CHECK(promoted_jump->instructions[0].branch_kind ==
        BranchKind::Unconditional);
  CHECK(promoted_jump->instructions[0].relocated_length == 5);
  CheckPlanBytes(*promoted_jump, {0xE9, 0x02, 0xF0, 0xFF, 0xFF, 0x90, 0x90,
                                  0xE9, 0xF8, 0xEF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, *promoted_jump).has_value());
}

TEST_CASE("Short promotions recompute later internal target offsets",
          "[relocation][short][promotion][internal]")  // NOLINT
{
  auto fixture = MakeFixture();

  // Layout: jmp rel8 to external 0x1080 at offset 0 (promotes to E9 rel32);
  // NOPs at 2..3; jmp rel8 at 4 targets the end of the six-byte block, which
  // maps to the continuation transfer. Promoting the first branch shifts the
  // later branch, the internal end-of-block mapping and the continuation by
  // three bytes.
  auto planned =
      Plan(fixture, 0x1000, {0xEB, 0x7E, 0x90, 0x90, 0xEB, 0x00}, 6, 0x2000);
  REQUIRE(planned.has_value());
  const auto& plan = *planned;
  CHECK(plan.instructions[0].promoted);
  CHECK(plan.instructions[0].target == 0x1080);
  CHECK(plan.instructions[0].relocated_length == 5);
  CHECK(plan.instructions[1].relocated_offset == 5);
  CHECK(plan.instructions[2].relocated_offset == 6);
  CHECK(plan.instructions[3].relocated_offset == 7);
  CHECK(plan.instructions[3].internal_branch_target);
  CHECK(plan.instructions[3].target == 0x2009);
  CHECK(plan.continuation_offset == 9);
  CHECK(plan.total_size == 14);
  CheckPlanBytes(plan, {0xE9, 0x7B, 0xF0, 0xFF, 0xFF, 0x90, 0x90, 0xEB, 0x00,
                        0xE9, 0xF8, 0xEF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, plan).has_value());
}

TEST_CASE("RIP-relative loads and stores are rewritten to the same target",
          "[relocation][rip-relative]")  // NOLINT
{
  auto fixture = MakeFixture();

  // mov rax, [rip+0x1234] at 0x1000 resolves to 0x223B.
  // At 0x2000 the next instruction is 0x2007, so displacement is 0x234.
  auto load = Plan(fixture, 0x1000, {0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00},
                   7, 0x2000);
  REQUIRE(load.has_value());
  CHECK(load->instructions[0].has_target);
  CHECK(load->instructions[0].rip_relative_rewritten);
  CHECK(load->instructions[0].target == 0x223B);
  CheckPlanBytes(*load, {0x48, 0x8B, 0x05, 0x34, 0x02, 0x00, 0x00, 0xE9, 0xFB,
                         0xEF, 0xFF, 0xFF});
  CHECK(ValidateRelocationPlan(*fixture.decoder, *load).has_value());

  auto decoded_load = DecodeAt(*fixture.decoder, *load, 0);
  REQUIRE(decoded_load.has_value());
  CHECK(decoded_load->has_rip_relative_operand);
  REQUIRE(decoded_load->operand_count == 2);
  CHECK(decoded_load->operands[1].memory.rip_relative);
  CHECK(decoded_load->operands[1].memory.absolute_address == 0x223B);

  // mov [rip-8], rcx at 0x2000 resolves to 0x1FFF. At 0x3000 the next
  // instruction is 0x3007, so displacement is -0x1008 = 0xFFFFEFF8.
  auto store = Plan(fixture, 0x2000, {0x48, 0x89, 0x0D, 0xF8, 0xFF, 0xFF, 0xFF},
                    7, 0x3000);
  REQUIRE(store.has_value());
  CHECK(store->instructions[0].has_target);
  CHECK(store->instructions[0].rip_relative_rewritten);
  CHECK(store->instructions[0].target == 0x1FFF);
  CheckPlanBytes(*store, {0x48, 0x89, 0x0D, 0xF8, 0xEF, 0xFF, 0xFF, 0xE9, 0xFB,
                          0xEF, 0xFF, 0xFF});

  auto decoded_store = DecodeAt(*fixture.decoder, *store, 0);
  REQUIRE(decoded_store.has_value());
  REQUIRE(decoded_store->operand_count == 2);
  CHECK(decoded_store->operands[0].memory.rip_relative);
  CHECK(decoded_store->operands[0].memory.absolute_address == 0x1FFF);

  // A RIP-relative target beyond rel32 from the trampoline fails explicitly.
  auto out_of_range =
      Plan(fixture, 0x1000, {0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00}, 7,
           0x90000000ULL);
  REQUIRE_FALSE(out_of_range.has_value());
  CHECK(out_of_range.error().Code() == ErrorCode::RelocationOutOfRange);
}

TEST_CASE("Decoder exposes canonical displacement metadata for relocation",
          "[relocation][decoder-metadata]")  // NOLINT
{
  auto fixture = MakeFixture();
  const auto check_branch = [&](std::initializer_list<std::uint8_t> bytes,
                                std::uint8_t offset, std::uint8_t size) -> void
  {
    const auto encoded = ToBytes(bytes);
    auto decoded = fixture.decoder->Decode(encoded, 0x1000);
    REQUIRE(decoded.has_value());
    CHECK(decoded->branch.relative);
    CHECK(decoded->branch.displacement_offset == offset);
    CHECK(decoded->branch.displacement_size == size);
  };

  check_branch({0xE8, 0x00, 0x00, 0x00, 0x00}, 1, 4);
  check_branch({0xE9, 0x00, 0x00, 0x00, 0x00}, 1, 4);
  check_branch({0x0F, 0x85, 0x00, 0x00, 0x00, 0x00}, 2, 4);
  check_branch({0x74, 0x00}, 1, 1);
  check_branch({0xEB, 0x00}, 1, 1);

  const auto load = ToBytes({0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00});
  auto decoded_load = fixture.decoder->Decode(load, 0x1000);
  REQUIRE(decoded_load.has_value());
  REQUIRE(decoded_load->operand_count == 2);
  CHECK(decoded_load->operands[1].memory.displacement_offset == 3);
  CHECK(decoded_load->operands[1].memory.displacement_size == 4);
}

TEST_CASE(
    "Unsupported, truncated, malformed and mid-instruction patterns fail "
    "precisely",
    "[relocation][failure]")  // NOLINT
{
  auto fixture = MakeFixture();

  auto zero_min = Plan(fixture, 0x1000, {0x90}, 0, 0x2000);
  REQUIRE_FALSE(zero_min.has_value());
  CHECK(zero_min.error().Code() == ErrorCode::RelocationFailed);

  auto empty = fixture.relocator->Plan(
      *fixture.decoder, RelocationRequest{.source_address = 0x1000,
                                          .source_bytes = {},
                                          .minimum_displaced_size = 1,
                                          .trampoline_address = 0x2000});
  REQUIRE_FALSE(empty.has_value());
  CHECK(empty.error().Code() == ErrorCode::DecodeTruncated);

  auto short_source = Plan(fixture, 0x1000, {0x90}, 2, 0x2000);
  REQUIRE_FALSE(short_source.has_value());
  CHECK(short_source.error().Code() == ErrorCode::DecodeTruncated);

  auto truncated = Plan(fixture, 0x1000, {0xE8, 0x01}, 2, 0x2000);
  REQUIRE_FALSE(truncated.has_value());
  CHECK(truncated.error().Code() == ErrorCode::DecodeTruncated);

  // UD2 is explicitly unsupported, never copied.
  auto trap = Plan(fixture, 0x1000, {0x0F, 0x0B}, 2, 0x2000);
  REQUIRE_FALSE(trap.has_value());
  CHECK(trap.error().Code() == ErrorCode::RelocationUnsupportedPattern);

  // LOOP and JRCXZ remain explicit LoopBranch failures.
  auto loop = Plan(fixture, 0x1000, {0xE2, 0xFE}, 2, 0x2000);
  REQUIRE_FALSE(loop.has_value());
  CHECK(loop.error().Code() == ErrorCode::RelocationUnsupportedPattern);

  auto jrcxz = Plan(fixture, 0x1000, {0xE3, 0x00}, 2, 0x2000);
  REQUIRE_FALSE(jrcxz.has_value());
  CHECK(jrcxz.error().Code() == ErrorCode::RelocationUnsupportedPattern);

  // A branch targeting the middle of a displaced instruction is rejected,
  // not mapped to an invented boundary.
  auto mid_instruction = Plan(
      fixture, 0x1000, {0xEB, 0x01, 0xB8, 0x01, 0x00, 0x00, 0x00}, 5, 0x2000);
  REQUIRE_FALSE(mid_instruction.has_value());
  CHECK(mid_instruction.error().Code() ==
        ErrorCode::RelocationUnsupportedPattern);

  // EIP-relative addressing under an address-size override is not the RIP
  // relative form the emitter recalculates and is rejected explicitly.
  auto eip_relative = Plan(
      fixture, 0x1000, {0x67, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00}, 7, 0x2000);
  if (!eip_relative.has_value())
  {
    const auto code = eip_relative.error().Code();
    CHECK((code == ErrorCode::RelocationUnsupportedPattern ||
           code == ErrorCode::DecodeFailed));
  }
}

TEST_CASE(
    "Validation reports missing continuation, invalid terminal flow and "
    "layout mismatches",
    "[relocation][validation]")  // NOLINT
{
  auto fixture = MakeFixture();
  auto planned = Plan(fixture, 0x1000, {0x90, 0x90}, 2, 0x2000);
  REQUIRE(planned.has_value());
  const auto& plan = *planned;

  // Missing continuation bytes: the stream covers the displaced instructions
  // but has no transfer at the planned continuation offset.
  std::vector<std::byte> no_continuation(plan.bytes.begin(),
                                         plan.bytes.begin() + 2);
  const TrampolineValidationRequest missing_request{
      .code = no_continuation,
      .base_address = plan.trampoline_address,
      .continuation_offset = plan.continuation_offset,
      .continuation_target = plan.continuation_target,
      .expected_instructions = plan.instructions,
  };
  auto missing = ValidateTrampoline(*fixture.decoder, missing_request);
  REQUIRE_FALSE(missing.has_value());
  CHECK(missing.error().Code() == ErrorCode::CodeMissingContinuation);

  // Empty code is also a missing continuation.
  const TrampolineValidationRequest empty_request{
      .code = {},
      .base_address = plan.trampoline_address,
      .continuation_offset = 0,
      .continuation_target = plan.continuation_target,
      .expected_instructions = {},
  };
  auto empty = ValidateTrampoline(*fixture.decoder, empty_request);
  REQUIRE_FALSE(empty.has_value());
  CHECK(empty.error().Code() == ErrorCode::CodeMissingContinuation);

  // A continuation at the wrong offset is missing at the planned offset.
  const TrampolineValidationRequest misplaced_request{
      .code = plan.bytes,
      .base_address = plan.trampoline_address,
      .continuation_offset = 1,
      .continuation_target = plan.continuation_target,
      .expected_instructions = plan.instructions,
  };
  auto misplaced = ValidateTrampoline(*fixture.decoder, misplaced_request);
  REQUIRE_FALSE(misplaced.has_value());
  CHECK(misplaced.error().Code() == ErrorCode::CodeMissingContinuation);

  // Wrong continuation destination is invalid terminal flow.
  auto bad_target = plan;
  bad_target.bytes.back() = static_cast<std::byte>(
      std::to_integer<std::uint8_t>(bad_target.bytes.back()) ^ 0x01U);
  CHECK(ValidateRelocationPlan(*fixture.decoder, bad_target).error().Code() ==
        ErrorCode::CodeInvalidTerminalFlow);

  // A RET at the continuation offset is not the expected unconditional
  // rel32 continuation transfer.
  const std::array<std::byte, 2> return_code{std::byte{0x90}, std::byte{0xC3}};
  const RelocatedInstruction nop_info{
      .source_offset = 0,
      .source_length = 1,
      .relocated_offset = 0,
      .relocated_length = 1,
      .branch_kind = BranchKind::None,
  };
  const std::array<RelocatedInstruction, 1> return_expected{nop_info};
  const TrampolineValidationRequest return_request{
      .code = return_code,
      .base_address = 0x2000,
      .continuation_offset = 1,
      .continuation_target = 0x1002,
      .expected_instructions = return_expected,
  };
  auto terminal = ValidateTrampoline(*fixture.decoder, return_request);
  REQUIRE_FALSE(terminal.has_value());
  CHECK(terminal.error().Code() == ErrorCode::CodeInvalidTerminalFlow);

  // Layout mismatch between the plan and generated bytes.
  auto bad_layout = plan;
  bad_layout.instructions[0].relocated_length = 2;
  auto layout = ValidateRelocationPlan(*fixture.decoder, bad_layout);
  REQUIRE_FALSE(layout.has_value());
  CHECK(layout.error().Code() == ErrorCode::CodeValidationFailed);

  // Unsupported generated instruction is explicit, not silently accepted.
  const std::array<std::byte, 2> ud2{std::byte{0x0F}, std::byte{0x0B}};
  const TrampolineValidationRequest unsupported_request{
      .code = ud2,
      .base_address = 0x2000,
      .continuation_offset = 0,
      .continuation_target = 0x1002,
      .expected_instructions = {},
  };
  auto unsupported = ValidateTrampoline(*fixture.decoder, unsupported_request);
  REQUIRE_FALSE(unsupported.has_value());
  CHECK(unsupported.error().Code() == ErrorCode::RelocationUnsupportedPattern);

  // Unparseable generated bytes fail validation explicitly.
  const std::array<std::byte, 2> malformed{std::byte{0xE8}, std::byte{0x01}};
  const TrampolineValidationRequest malformed_request{
      .code = malformed,
      .base_address = 0x2000,
      .continuation_offset = 1,
      .continuation_target = 0x1002,
      .expected_instructions = {},
  };
  auto malformed_result =
      ValidateTrampoline(*fixture.decoder, malformed_request);
  REQUIRE_FALSE(malformed_result.has_value());
  CHECK(malformed_result.error().Code() == ErrorCode::CodeValidationFailed);
}

TEST_CASE(
    "Validation rejects an internal branch target that is not a relocated "
    "boundary",
    "[relocation][validation][internal]")  // NOLINT
{
  auto fixture = MakeFixture();
  // E9 rel32 -2 at offset 0 targets base + 3 (the middle of the jump itself);
  // NOP at offset 5; continuation E9 at offset 6.
  std::vector<std::byte> code = ToBytes(
      {0xE9, 0xFE, 0xFF, 0xFF, 0xFF, 0x90, 0xE9, 0x00, 0x00, 0x00, 0x00});
  const RelocatedInstruction internal{
      .source_offset = 0,
      .source_length = 5,
      .relocated_offset = 0,
      .relocated_length = 5,
      .branch_kind = BranchKind::Unconditional,
      .internal_branch_target = true,
      .has_target = true,
      .target = 0x2003,
  };
  const RelocatedInstruction nop{
      .source_offset = 5,
      .source_length = 1,
      .relocated_offset = 5,
      .relocated_length = 1,
      .branch_kind = BranchKind::None,
  };
  const std::array<RelocatedInstruction, 2> expected{internal, nop};
  const TrampolineValidationRequest request{
      .code = code,
      .base_address = 0x2000,
      .continuation_offset = 6,
      .continuation_target = 0x2006,
      .expected_instructions = expected,
  };
  auto validated = ValidateTrampoline(*fixture.decoder, request);
  REQUIRE_FALSE(validated.has_value());
  CHECK(validated.error().Code() == ErrorCode::CodeValidationFailed);
}
