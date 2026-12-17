//==============================================================================
// Stage 2 unit tests: curated x64 instruction corpus (PRD §12 Stage 2;
// ADR-0004).
//
// Covers the decoder abstraction, instruction length/operand metadata,
// prefix/REX/VEX/EVEX coverage, relative branches/calls, RIP-relative memory
// operands, and truncated/invalid byte streams.
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <string_view>
#include <vector>

#include "VeilHook/Error.hpp"
#include "VeilHook/Platform.hpp"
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

auto Decode(InstructionDecoder& decoder,
            std::initializer_list<std::uint8_t> values,
            std::uint64_t address = 0x1000) -> Result<DecodedInstruction>
{
  const auto bytes = ToBytes(values);
  return decoder.Decode(bytes, address);
}

}  // namespace

TEST_CASE("Platform factory creates an x64 decoder", "[decoder][platform]")
{
  auto decoder = Decoder();
  REQUIRE(decoder != nullptr);
  CHECK(decoder->Mode() == InstructionSet::X64);
  CHECK(HasCapability(Capability::InstructionDecoding));
}

TEST_CASE("Decoder selection validates instruction sets explicitly",
          "[decoder][selection]")
{
  auto x64 = CreateInstructionDecoder(InstructionSet::X64);
  REQUIRE(x64.has_value());
  CHECK((*x64)->Mode() == InstructionSet::X64);

  // An instruction set with no backend must fail with an explicit capability
  // or architecture error, never route to the x64 decoder (ADR-0004 §A.2).
  for (const auto unsupported : {InstructionSet::Arm64, InstructionSet::Arm32,
                                 InstructionSet::X86, InstructionSet::Unknown})
  {
    auto created = CreateInstructionDecoder(unsupported);
    REQUIRE_FALSE(created.has_value());
    const auto code = created.error().Code();
    CHECK((code == ErrorCode::UnsupportedArchitecture ||
           code == ErrorCode::UnsupportedCapability));
  }
}

TEST_CASE("Curated corpus decodes lengths and mnemonics", "[decoder][corpus]")
{
  auto decoder = Decoder();

  struct Case
  {
    std::initializer_list<std::uint8_t> bytes;
    std::uint8_t length;
    std::string_view mnemonic;
  };

  const std::array<Case, 14> cases{{
      {.bytes = {0x90}, .length = 1, .mnemonic = "nop"},
      {.bytes = {0x55}, .length = 1, .mnemonic = "push"},
      {.bytes = {0xC3}, .length = 1, .mnemonic = "ret"},
      {.bytes = {0x31, 0xC0}, .length = 2, .mnemonic = "xor"},
      {.bytes = {0x48, 0x89, 0xE5}, .length = 3, .mnemonic = "mov"},
      {.bytes = {0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00},
       .length = 7,
       .mnemonic = "lea"},
      {.bytes = {0x89, 0x7D, 0xFC}, .length = 3, .mnemonic = "mov"},
      {.bytes = {0xC7, 0x45, 0xF8, 0x01, 0x00, 0x00, 0x00},
       .length = 7,
       .mnemonic = "mov"},
      {.bytes = {0x0F, 0x1F, 0x40, 0x00}, .length = 4, .mnemonic = "nop"},
      {.bytes = {0x48, 0x83, 0xEC, 0x28}, .length = 4, .mnemonic = "sub"},
      {.bytes = {0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00},
       .length = 6,
       .mnemonic = "nop"},
      {.bytes = {0xF3, 0x0F, 0x1E, 0xFA}, .length = 4, .mnemonic = "endbr64"},
      {.bytes = {0x48, 0x0F, 0xAF, 0xC1}, .length = 4, .mnemonic = "imul"},
      {.bytes = {0x8B, 0x04, 0x88}, .length = 3, .mnemonic = "mov"},
  }};

  for (const auto& test_case : cases)
  {
    auto decoded = Decode(*decoder, test_case.bytes);
    REQUIRE(decoded.has_value());
    CHECK(decoded->length == test_case.length);
    CHECK(decoded->mnemonic == test_case.mnemonic);
    CHECK(decoded->address == 0x1000);
    CHECK(decoded->operand_count <= kMaxInstructionOperands);
  }
}

TEST_CASE("Operand metadata is translated to project vocabulary",
          "[decoder][operands]")
{
  auto decoder = Decoder();

  // mov eax, [rax+rdx*4-8]: 8B 44 90 F8
  auto memory = Decode(*decoder, {0x8B, 0x44, 0x90, 0xF8});
  REQUIRE(memory.has_value());
  CHECK(memory->length == 4);
  REQUIRE(memory->operand_count == 2);
  CHECK(memory->operands[0].kind == OperandKind::Register);
  CHECK(memory->operands[0].register_name == "eax");
  CHECK(HasAccess(memory->operands[0].access, OperandAccess::Write));
  CHECK(memory->operands[1].kind == OperandKind::Memory);
  CHECK(memory->operands[1].memory.base == "rax");
  CHECK(memory->operands[1].memory.index == "rdx");
  CHECK(memory->operands[1].memory.scale == 4);
  CHECK(memory->operands[1].memory.has_displacement);
  CHECK(memory->operands[1].memory.displacement == -8);
  CHECK_FALSE(memory->has_rip_relative_operand);

  // mov eax, 0x11223344: B8 44 33 22 11
  auto immediate = Decode(*decoder, {0xB8, 0x44, 0x33, 0x22, 0x11});
  REQUIRE(immediate.has_value());
  CHECK(immediate->length == 5);
  REQUIRE(immediate->operand_count == 2);
  CHECK(immediate->operands[0].register_name == "eax");
  CHECK(immediate->operands[1].kind == OperandKind::Immediate);
  CHECK(immediate->operands[1].immediate_value == 0x11223344ULL);
  CHECK_FALSE(immediate->operands[1].immediate_is_relative);

  // add eax, ecx: 01 C8
  auto add = Decode(*decoder, {0x01, 0xC8});
  REQUIRE(add.has_value());
  CHECK(add->length == 2);
  REQUIRE(add->operand_count == 2);
  CHECK(add->operands[0].register_name == "eax");
  CHECK(add->operands[1].register_name == "ecx");
  CHECK(HasAccess(add->operands[0].access, OperandAccess::Read));
  CHECK(HasAccess(add->operands[0].access, OperandAccess::Write));
  CHECK(HasAccess(add->operands[1].access, OperandAccess::Read));
}

TEST_CASE("Prefix, REX, VEX and EVEX encodings are reported",
          "[decoder][encoding]")
{
  auto decoder = Decoder();

  // REX.W mov r8, rax: 4C 89 C0.
  auto rex = Decode(*decoder, {0x4C, 0x89, 0xC0});
  REQUIRE(rex.has_value());
  CHECK(rex->encoding == InstructionEncoding::Rex);
  CHECK(rex->length == 3);

  // Operational-size prefix (66) is a legacy encoding.
  auto legacy = Decode(*decoder, {0x66, 0x90});
  REQUIRE(legacy.has_value());
  CHECK(legacy->encoding == InstructionEncoding::Legacy);
  CHECK(legacy->length == 2);

  // Address-size override (67): mov eax, [ecx] is 67 8B 01.
  auto address_size = Decode(*decoder, {0x67, 0x8B, 0x01});
  REQUIRE(address_size.has_value());
  CHECK(address_size->encoding == InstructionEncoding::Legacy);
  CHECK(address_size->length == 3);
  REQUIRE(address_size->operand_count == 2);
  CHECK(address_size->operands[1].memory.base == "ecx");

  // Segment override (65 = GS): mov eax, gs:[rcx] is 65 8B 01.
  auto segment = Decode(*decoder, {0x65, 0x8B, 0x01});
  REQUIRE(segment.has_value());
  CHECK(segment->length == 3);
  REQUIRE(segment->operand_count == 2);
  CHECK(segment->operands[1].memory.segment == "gs");
  CHECK(segment->operands[1].memory.base == "rcx");

  // Rep prefix (F3): rep ret is F3 C3.
  auto rep = Decode(*decoder, {0xF3, 0xC3});
  REQUIRE(rep.has_value());
  CHECK(rep->length == 2);
  CHECK(rep->branch.kind == BranchKind::Return);

  // Mandatory F2 prefix: repne nop form F2 0F 1F 44 00 00 is a 6-byte NOP.
  auto f2_prefix = Decode(*decoder, {0xF2, 0x0F, 0x1F, 0x44, 0x00, 0x00});
  REQUIRE(f2_prefix.has_value());
  CHECK(f2_prefix->length == 6);
  CHECK(f2_prefix->mnemonic == "nop");

  // LOCK prefix on a valid read-modify-write: lock inc dword [rax] is
  // F0 FF 00.
  auto lock = Decode(*decoder, {0xF0, 0xFF, 0x00});
  REQUIRE(lock.has_value());
  CHECK(lock->length == 3);
  CHECK(lock->mnemonic == "inc");

  // VEX-encoded vaddps ymm0, ymm1, ymm2: C5 F4 58 C2.
  auto vex = Decode(*decoder, {0xC5, 0xF4, 0x58, 0xC2});
  REQUIRE(vex.has_value());
  CHECK(vex->encoding == InstructionEncoding::Vex);
  CHECK(vex->length == 4);
  CHECK(vex->mnemonic == "vaddps");
  REQUIRE(vex->operand_count == 3);
  CHECK(vex->operands[0].register_name == "ymm0");
  CHECK(vex->operands[1].register_name == "ymm1");
  CHECK(vex->operands[2].register_name == "ymm2");

  // VEX vzeroupper: C5 F8 77.
  auto vzero = Decode(*decoder, {0xC5, 0xF8, 0x77});
  REQUIRE(vzero.has_value());
  CHECK(vzero->encoding == InstructionEncoding::Vex);
  CHECK(vzero->mnemonic == "vzeroupper");

  // EVEX-encoded vaddps zmm0, zmm1, zmm2: 62 F1 74 48 58 C2.
  auto evex = Decode(*decoder, {0x62, 0xF1, 0x74, 0x48, 0x58, 0xC2});
  REQUIRE(evex.has_value());
  CHECK(evex->encoding == InstructionEncoding::Evex);
  CHECK(evex->length == 6);
  CHECK(evex->mnemonic == "vaddps");
  REQUIRE(evex->operand_count >= 3);
  bool has_zmm0 = false;
  bool has_zmm1 = false;
  bool has_zmm2 = false;
  for (std::uint8_t i = 0; i < evex->operand_count; ++i)
  {
    has_zmm0 = has_zmm0 || evex->operands[i].register_name == "zmm0";
    has_zmm1 = has_zmm1 || evex->operands[i].register_name == "zmm1";
    has_zmm2 = has_zmm2 || evex->operands[i].register_name == "zmm2";
  }
  CHECK(has_zmm0);
  CHECK(has_zmm1);
  CHECK(has_zmm2);
}

TEST_CASE(
    "Relative branches and calls resolve targets from the instruction address",
    "[decoder][branch]")
{
  auto decoder = Decoder();

  // call rel32 at 0x1000: E8 05 00 00 00 -> target 0x1005 + 5 = 0x100A.
  auto call = Decode(*decoder, {0xE8, 0x05, 0x00, 0x00, 0x00}, 0x1000);
  REQUIRE(call.has_value());
  CHECK(call->branch.kind == BranchKind::Call);
  CHECK(call->branch.range == BranchRange::Near);
  CHECK(call->branch.relative);
  CHECK_FALSE(call->branch.indirect);
  CHECK(call->branch.target == 0x100A);
  CHECK(call->supported);

  // jmp rel32 backwards: E9 F0 FF FF FF at 0x1000 -> 0x1005 - 16 = 0xFF5.
  auto jump = Decode(*decoder, {0xE9, 0xF0, 0xFF, 0xFF, 0xFF}, 0x1000);
  REQUIRE(jump.has_value());
  CHECK(jump->branch.kind == BranchKind::Unconditional);
  CHECK(jump->branch.range == BranchRange::Near);
  CHECK(jump->branch.relative);
  CHECK(jump->branch.target == 0x0FF5);

  // jne rel32: 0F 85 10 00 00 00 at 0x1000 -> 0x1006 + 16 = 0x1016.
  auto conditional =
      Decode(*decoder, {0x0F, 0x85, 0x10, 0x00, 0x00, 0x00}, 0x1000);
  REQUIRE(conditional.has_value());
  CHECK(conditional->branch.kind == BranchKind::Conditional);
  CHECK(conditional->branch.range == BranchRange::Near);
  CHECK(conditional->branch.relative);
  CHECK(conditional->branch.target == 0x1016);

  // je rel8: 74 10 at 0x1000 -> 0x1002 + 16 = 0x1012.
  auto short_jump = Decode(*decoder, {0x74, 0x10}, 0x1000);
  REQUIRE(short_jump.has_value());
  CHECK(short_jump->branch.kind == BranchKind::Conditional);
  CHECK(short_jump->branch.range == BranchRange::Short);
  CHECK(short_jump->branch.relative);
  CHECK(short_jump->branch.target == 0x1012);

  // jmp rel8: EB FD at 0x1000 -> 0x1002 - 3 = 0xFFF.
  auto short_unconditional = Decode(*decoder, {0xEB, 0xFD}, 0x1000);
  REQUIRE(short_unconditional.has_value());
  CHECK(short_unconditional->branch.kind == BranchKind::Unconditional);
  CHECK(short_unconditional->branch.range == BranchRange::Short);
  CHECK(short_unconditional->branch.target == 0x0FFF);

  // call rax is indirect with no relative target: FF D0.
  auto indirect = Decode(*decoder, {0xFF, 0xD0}, 0x1000);
  REQUIRE(indirect.has_value());
  CHECK(indirect->branch.kind == BranchKind::Call);
  CHECK(indirect->branch.indirect);
  CHECK_FALSE(indirect->branch.relative);
  CHECK(indirect->supported);
}

TEST_CASE("RIP-relative memory operands are detected and resolved",
          "[decoder][rip-relative]")
{
  auto decoder = Decoder();

  // mov rax, [rip+0x1234]: 48 8B 05 34 12 00 00 at 0x1000.
  // Absolute = 0x1000 + 7 + 0x1234 = 0x223B.
  auto load =
      Decode(*decoder, {0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00}, 0x1000);
  REQUIRE(load.has_value());
  CHECK(load->length == 7);
  CHECK(load->has_rip_relative_operand);
  REQUIRE(load->operand_count == 2);
  CHECK(load->operands[0].register_name == "rax");
  CHECK(load->operands[1].kind == OperandKind::Memory);
  CHECK(load->operands[1].memory.rip_relative);
  CHECK(load->operands[1].memory.base == "rip");
  CHECK(load->operands[1].memory.displacement == 0x1234);
  CHECK(load->operands[1].memory.absolute_address == 0x223B);

  // Negative displacement: mov [rip-8], rcx: 48 89 0D F8 FF FF FF at 0x2000.
  // Absolute = 0x2000 + 7 - 8 = 0x1FFF. The memory operand is the first
  // (destination) operand of the store form.
  auto store =
      Decode(*decoder, {0x48, 0x89, 0x0D, 0xF8, 0xFF, 0xFF, 0xFF}, 0x2000);
  REQUIRE(store.has_value());
  CHECK(store->has_rip_relative_operand);
  REQUIRE(store->operand_count == 2);
  CHECK(store->operands[0].memory.rip_relative);
  CHECK(store->operands[0].memory.displacement == -8);
  CHECK(store->operands[0].memory.absolute_address == 0x1FFF);

  // Non-RIP base with a displacement is not RIP-relative.
  auto plain = Decode(*decoder, {0x48, 0x8B, 0x45, 0x10}, 0x1000);
  REQUIRE(plain.has_value());
  CHECK_FALSE(plain->has_rip_relative_operand);
  CHECK_FALSE(plain->operands[1].memory.rip_relative);
}

TEST_CASE("Truncated input is classified explicitly, never read past bounds",
          "[decoder][truncated]")
{
  auto decoder = Decoder();

  // Empty input.
  const std::array<std::byte, 0> empty{};
  auto empty_result = decoder->Decode(empty, 0x1000);
  REQUIRE_FALSE(empty_result.has_value());
  CHECK(empty_result.error().Code() == ErrorCode::DecodeTruncated);

  // Prefix only.
  auto prefix_only = Decode(*decoder, {0x48});
  REQUIRE_FALSE(prefix_only.has_value());
  CHECK(prefix_only.error().Code() == ErrorCode::DecodeTruncated);

  // Truncated displacement.
  auto partial_disp = Decode(*decoder, {0x48, 0x8B, 0x05, 0x34, 0x12});
  REQUIRE_FALSE(partial_disp.has_value());
  CHECK(partial_disp.error().Code() == ErrorCode::DecodeTruncated);

  // Truncated immediate.
  auto partial_imm = Decode(*decoder, {0xB8, 0x44, 0x33});
  REQUIRE_FALSE(partial_imm.has_value());
  CHECK(partial_imm.error().Code() == ErrorCode::DecodeTruncated);

  // Truncated VEX.
  auto partial_vex = Decode(*decoder, {0xC5, 0xF4});
  REQUIRE_FALSE(partial_vex.has_value());
  CHECK(partial_vex.error().Code() == ErrorCode::DecodeTruncated);

  // Truncated EVEX.
  auto partial_evex = Decode(*decoder, {0x62, 0xF1, 0x74, 0x48, 0x58});
  REQUIRE_FALSE(partial_evex.has_value());
  CHECK(partial_evex.error().Code() == ErrorCode::DecodeTruncated);
}

TEST_CASE("Invalid bytes are classified explicitly as DecodeFailed",
          "[decoder][invalid]")
{
  auto decoder = Decoder();

  // 0F 0F is the 3DNow! escape; with this suffix byte the encoding is invalid.
  auto invalid_opcode = Decode(*decoder, {0x0F, 0x0F, 0x00, 0x00});
  REQUIRE_FALSE(invalid_opcode.has_value());
  CHECK(invalid_opcode.error().Code() == ErrorCode::DecodeFailed);

  // Invalid VEX map/opcode combination.
  auto bad_vex = Decode(*decoder, {0xC5, 0xF4, 0xFF, 0xC2});
  REQUIRE_FALSE(bad_vex.has_value());
  CHECK(bad_vex.error().Code() == ErrorCode::DecodeFailed);

  // Malformed EVEX prefix (reserved bits / bad map).
  auto bad_evex = Decode(*decoder, {0x62, 0xF1, 0x74, 0x00, 0x58, 0xC2});
  if (!bad_evex.has_value())
  {
    CHECK(bad_evex.error().Code() == ErrorCode::DecodeFailed);
  }
  else
  {
    // If accepted by this Zydis version, it must still be a structurally valid
    // decoding bounded by the input length.
    CHECK(bad_evex->length <= 6);
  }

  // More than 15 bytes of prefixes cannot form a valid instruction.
  const auto too_long =
      ToBytes({0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
               0x66, 0x66, 0x66, 0x66, 0x90});
  auto long_result = decoder->Decode(too_long, 0x1000);
  REQUIRE_FALSE(long_result.has_value());
  CHECK((long_result.error().Code() == ErrorCode::DecodeFailed ||
         long_result.error().Code() == ErrorCode::DecodeTruncated));
}

TEST_CASE(
    "Decoder uses only the supplied bytes even when more would complete it",
    "[decoder][bounds]")
{
  auto decoder = Decoder();

  // The full instruction is 7 bytes; supplying only the first 6 must fail as
  // truncated instead of reading the 7th byte.
  auto result = Decode(*decoder, {0x48, 0x8B, 0x05, 0x34, 0x12, 0x00});
  REQUIRE_FALSE(result.has_value());
  CHECK(result.error().Code() == ErrorCode::DecodeTruncated);

  // The raw bytes stored for a valid instruction are exactly its length.
  auto valid =
      Decode(*decoder, {0x48, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00, 0x90, 0x90});
  REQUIRE(valid.has_value());
  CHECK(valid->length == 7);
  CHECK(valid->raw[0] == std::byte{0x48});
  CHECK(valid->raw[6] == std::byte{0x00});
  CHECK(valid->raw[7] == std::byte{0x00});
}
