//==============================================================================
// Stage 8 tests: generated-code hooks (PRD §6.5, §12 Stage 8; ADR-0015).
//
// CodeBuilder IS an asmjit::x86::Assembler (ADR-0015): callbacks write
// ordinary AsmJit register/operand syntax and call the hook helpers
// emit_relocated_code() / emit_call_original() / emit_jmp_to_original() /
// emit_jmp_absolute().
//
//   - Exact emitted bytes for AsmJit instructions and the hook helpers
//     (two-pass emission against a fixed base/continuation).
//   - Execution tests for controlled generated code (Safe ret body, Safe
//     jmp-to-original, call_original through the retained trampoline,
//     inline relocated prologue), callee-saved preservation, and
//     stack-balance behavior.
//   - Invalid terminal-flow tests (fall-through, code after terminal,
//     unbalanced stack, callee-saved write without restore in Safe mode,
//     unreachable code after `ret`, inconsistent stack merge).
//   - Relocation/continuation correctness: emit_relocated_code() executes
//     the displaced prologue and falls through; RIP-relative operands are
//     rewritten; GetOriginal still works.
//   - Failure injection: a throwing callback and corrupt final bytes fail
//     the build without patching the target; an ignored AsmJit emission
//     error fails the build.
//   - Unsafe raw embed() is accepted only with .unsafe() and still
//     structurally validated.
//==============================================================================

#include <asmjit/x86.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <snitch/snitch.hpp>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include "VeilHook/CodeBuilder.hpp"
#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "codegen/CodeBuilderPass.hpp"
#include "hook/HookRegistry.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "instruction/relocation/CodeValidation.hpp"
#include "memory/MemoryOperations.hpp"

using namespace VeilHook;

namespace
{

namespace x86 = asmjit::x86;

constexpr auto kPage = std::size_t{0x1000};

// mov eax, 42 ; ret -- a 5-byte displaced block plus the trailing ret.
auto CodeReturns42() -> std::array<std::byte, 6>
{
  return {std::byte{0xB8}, std::byte{0x2A}, std::byte{0x00},
          std::byte{0x00}, std::byte{0x00}, std::byte{0xC3}};
}

auto CallAsInt(std::uintptr_t address) -> int
{
  auto* function = reinterpret_cast<int (*)()>(address);  // NOLINT
  return function();
}

auto ReadBytes(MemoryOperations& memory, std::uintptr_t address,
               std::size_t size) -> std::vector<std::byte>
{
  std::vector<std::byte> bytes(size);
  REQUIRE(memory.Read(address, bytes).has_value());
  return bytes;
}

struct SourceFunction
{
  Allocation allocation;
  std::uintptr_t address = 0;
};

auto MakeSource(MemoryOperations& memory, std::span<const std::byte> code)
    -> SourceFunction
{
  auto allocated = memory.AllocateExecutable(kPage, kPage);
  REQUIRE(allocated.has_value());
  SourceFunction source{.allocation = std::move(*allocated)};
  source.address = source.allocation.address();
  REQUIRE(source.address != 0);

  auto changed = memory.ChangeProtection(
      source.address, kPage, PageProtection::Read | PageProtection::Write);
  REQUIRE(changed.has_value());
  REQUIRE(memory.Write(source.address, code).has_value());
  REQUIRE(changed->restore().has_value());
  REQUIRE(
      memory.FlushInstructionCache(source.address, code.size()).has_value());
  return source;
}

struct Fixture
{
  Fixture(const Fixture&) = delete;
  auto operator=(const Fixture&) -> Fixture& = delete;
  Fixture(Fixture&&) = delete;
  auto operator=(Fixture&&) -> Fixture& = delete;

  std::unique_ptr<MemoryOperations> memory_owner;
  MemoryOperations* memory = nullptr;

  Fixture()
  {
    memory_owner = CreatePlatformMemoryOperations();
    REQUIRE(memory_owner != nullptr);
    memory = memory_owner.get();
    auto decoder = CreatePlatformInstructionDecoder();
    REQUIRE(decoder.has_value());
    auto coordinator = CreatePlatformThreadCoordinator();
    REQUIRE(coordinator != nullptr);
    detail::Registry().SetBackendsForTesting(nullptr, std::move(*decoder),
                                             std::move(coordinator));
  }

  // Installs an override memory backend (failure injection). Ownership of
  // `injected` is transferred to the registry seam (SetBackendsForTesting
  // stores it in memory_override); `memory` keeps observing it. The
  // registry's copy is released by ResetForTesting in ~Fixture, while the
  // backend is still alive -- no dangling backend pointer. The platform
  // backend stays the source of the controlled source function bytes
  // (source owner is untouched).
  void InstallMemory(std::unique_ptr<MemoryOperations> injected)
  {
    MemoryOperations* observed = injected.get();  // observe before transfer
    auto decoder = CreatePlatformInstructionDecoder();
    REQUIRE(decoder.has_value());
    auto coordinator = CreatePlatformThreadCoordinator();
    REQUIRE(coordinator != nullptr);
    detail::Registry().SetBackendsForTesting(
        std::move(injected), std::move(*decoder), std::move(coordinator));
    memory = observed;  // registry owns it now; fixture only observes
  }

  ~Fixture() { detail::Registry().ResetForTesting(); }
};

// Failure-injecting memory backend for the allocation/cache-maintenance
// requirements: delegates everything to the real platform backend except the
// one operation the test arms, which fails with the configured code and
// message. The target/source bytes stay real, so "patch not committed" is
// observable by reading the target afterwards.
class FailingMemoryOperations final : public MemoryOperations
{
 public:
  explicit FailingMemoryOperations(std::unique_ptr<MemoryOperations> inner)
      : inner_(std::move(inner))
  {
  }

  bool fail_allocate_near = false;
  bool fail_flush_cache = false;
  int flush_calls = 0;
  int allocate_near_calls = 0;

  auto Query(std::uintptr_t address) -> Result<MemoryRegionInfo> override
  { return inner_->Query(address); }

  auto Read(std::uintptr_t address, std::span<std::byte> out)
      -> Result<void> override
  { return inner_->Read(address, out); }

  auto Write(std::uintptr_t address, std::span<const std::byte> data)
      -> Result<void> override
  { return inner_->Write(address, data); }

  auto Protect(std::uintptr_t address, std::size_t size,
               PageProtection protection) -> Result<PageProtection> override
  { return inner_->Protect(address, size, protection); }

  auto Allocate(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return inner_->Allocate(size, alignment); }

  auto AllocateExecutable(std::size_t size, std::size_t alignment)
      -> Result<Allocation> override
  { return inner_->AllocateExecutable(size, alignment); }

  auto AllocateNear(const NearAllocationRequest& request)
      -> Result<Allocation> override
  {
    ++allocate_near_calls;
    if (fail_allocate_near)
    {
      return Fail(ErrorCode::MemoryNearAllocationFailed,
                  "injected near-allocation failure", 8);
    }
    return inner_->AllocateNear(request);
  }

  auto Free(std::uintptr_t base_address, std::size_t reserved_size) noexcept
      -> Result<void> override
  { return inner_->Free(base_address, reserved_size); }

  auto FlushInstructionCache(std::uintptr_t address, std::size_t size)
      -> Result<void> override
  {
    ++flush_calls;
    if (fail_flush_cache)
    {
      return Fail(ErrorCode::MemoryCacheFlushFailed,
                  "injected instruction-cache flush failure", 5);
    }
    return inner_->FlushInstructionCache(address, size);
  }

 private:
  std::unique_ptr<MemoryOperations> inner_;
};

// Drives one CodeBuilder emission pass at `base_address` through the same
// pass driver the registry uses (ADR-0015: there is no public BeginPass).
// The invoke bridge mirrors HookRegistry's erased callback: `storage` IS
// the emit function pointer (not a pointer to it), and a false return means
// the user callback threw.
auto EmitInvoke(void* storage, CodeBuilder& code) noexcept -> bool
{
  try
  {
    auto* emit = reinterpret_cast<void (*)(CodeBuilder&)>(storage);  // NOLINT
    emit(code);
    return true;
  }
  catch (...)
  {
    return false;
  }
}

// Runs one emission pass and returns the full flattened image. Returns an
// error (instead of asserting) so failure-mode cases can assert on it.
auto EmitImage(std::uint64_t base_address, std::uint64_t continuation_address,
               std::uintptr_t trampoline_entry,
               std::span<const std::byte> displaced_source, bool unsafe_mode,
               void (*emit)(CodeBuilder&)) -> Result<std::vector<std::byte>>
{
  CodeBuilderContext context{};
  context.base_address = base_address;
  context.target_address = continuation_address - displaced_source.size();
  context.continuation_address = continuation_address;
  context.trampoline_entry = trampoline_entry;
  context.displaced_source = displaced_source;
  context.unsafe_mode = unsafe_mode;

  std::vector<std::byte> image;
  detail::CodePassResult result{};
  // NOLINTNEXTLINE(modernize-use-designated-initializers)
  auto run = detail::RunCodeBuilderPass(
      context, base_address,
      reinterpret_cast<void*>(emit),  // NOLINT: function pointer IS storage
      &EmitInvoke, image, result);
  if (!run) { return std::unexpected(run.error()); }
  return image;
}

template <std::size_t N>
auto EmitResult(std::uint64_t base_address, std::uint64_t continuation_address,
                std::uintptr_t trampoline_entry,
                std::span<const std::byte> displaced_source, bool unsafe_mode,
                void (*emit)(CodeBuilder&)) -> std::vector<std::byte>
{
  auto image = EmitImage(base_address, continuation_address, trampoline_entry,
                         displaced_source, unsafe_mode, emit);
  if (!image.has_value()) { FAIL("emission pass failed"); }
  return std::move(*image);
}

auto BytesEqual(std::span<const std::byte> actual,
                std::span<const std::uint8_t> expected) -> bool
{
  if (actual.size() != expected.size()) { return false; }
  for (std::size_t i = 0; i < actual.size(); ++i)
  {
    if (std::to_integer<unsigned int>(actual[i]) != expected[i])
    {
      return false;
    }
  }
  return true;
}

}  // namespace

TEST_CASE("Stage 8: exact emitted bytes for AsmJit and hook helpers",
          "[codegen][bytes]")  // NOLINT
{
  const std::uint64_t base = 0x100000000ULL;
  const std::uint64_t target = base - 0x1000ULL;  // displaced source address
  const std::uint64_t continuation = target + 5;
  const std::array<std::byte, 5> displaced = {std::byte{0xB8}, std::byte{0x2A},
                                              std::byte{0x00}, std::byte{0x00},
                                              std::byte{0x00}};

  // mov rax, 1337 ; ret (AsmJit 64-bit mov-imm: 48 C7 C0 imm32).
  {
    // NOLINTNEXTLINE(modernize-use-designated-initializers)
    const auto bytes = EmitResult<0>(base, continuation, 0, displaced, false,
                                     [](CodeBuilder& code) -> void
                                     {
                                       (void)code.mov(x86::rax, 1337);
                                       code.ret();
                                     });
    const std::array<std::uint8_t, 8> expected = {0x48, 0xC7, 0xC0, 0x39,
                                                  0x05, 0x00, 0x00, 0xC3};
    CHECK(BytesEqual(bytes, expected));
  }
  // xor eax, eax ; add eax, 5 ; ret (32-bit forms clear the suffix).
  {
    // NOLINTNEXTLINE(modernize-use-designated-initializers)
    const auto bytes = EmitResult<0>(base, continuation, 0, displaced, false,
                                     [](CodeBuilder& code) -> void
                                     {
                                       (void)code.xor_(x86::eax, x86::eax);
                                       (void)code.add(x86::eax, 5);
                                       code.ret();
                                     });
    // 31 C0 (xor eax,eax) 83 C0 05 (add eax,5)
    // C3 (ret) -- 6 bytes.
    const std::array<std::uint8_t, 6> expected = {0x31, 0xC0, 0x83,
                                                  0xC0, 0x05, 0xC3};
    CHECK(BytesEqual(bytes, expected));
  }
  // emit_jmp_to_original: E9 rel32 from base+5 to continuation.
  {
    // NOLINTNEXTLINE(modernize-use-designated-initializers)
    const auto bytes = EmitResult<0>(base, continuation, 0, displaced, false,
                                     [](CodeBuilder& code) -> void
                                     { (void)code.emit_jmp_to_original(); });
    REQUIRE(bytes.size() == 5);
    CHECK(bytes[0] == std::byte{0xE9});
    const auto displacement = static_cast<std::int64_t>(continuation) -
                              (static_cast<std::int64_t>(base) + 5);
    std::array<std::byte, 4> disp_bytes{};
    std::memcpy(disp_bytes.data(), &displacement, 4);
    CHECK(std::memcmp(bytes.data() + 1, disp_bytes.data(), 4) == 0);
  }
  // push rbx ; pop rbx ; ret (stack balanced, callee-saved restored).
  {
    // NOLINTNEXTLINE(modernize-use-designated-initializers)
    const auto bytes = EmitResult<0>(base, continuation, 0, displaced, false,
                                     [](CodeBuilder& code) -> void
                                     {
                                       (void)code.push(x86::rbx);
                                       (void)code.pop(x86::rbx);
                                       code.ret();
                                     });
    const std::array<std::uint8_t, 3> expected = {0x53, 0x5B, 0xC3};
    CHECK(BytesEqual(bytes, expected));
  }
  // emit_relocated_code: inlines the displaced block (no continuation byte).
  {
    // NOLINTNEXTLINE(modernize-use-designated-initializers)
    const auto bytes = EmitResult<0>(base, continuation, 0, displaced, false,
                                     [](CodeBuilder& code) -> void
                                     { (void)code.emit_relocated_code(); });
    CHECK(BytesEqual(
        bytes, std::array<std::uint8_t, 5>{0xB8, 0x2A, 0x00, 0x00, 0x00}));
  }
}

TEST_CASE("Stage 8: Safe ret body replaces the function and preserves state",
          "[codegen][execution]")  // NOLINT
{
  const Fixture fixture;
  auto code = CodeReturns42();
  auto source = MakeSource(*fixture.memory, code);
  CHECK(CallAsInt(source.address) == 42);

  auto built = HookBuilder{}
                   .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateCodeHook(
                       [](CodeBuilder& cb) -> void
                       {
                         (void)cb.mov(x86::eax, 7);
                         cb.ret();
                       }))
                   .build();
  REQUIRE(built.has_value());
  const HookId id = *built;
  REQUIRE(EnableHook(id).has_value());
  CHECK(CallAsInt(source.address) == 7);
  // GetOriginal still reaches the trampoline (42).
  auto original = GetOriginal<int()>(id);  // NOLINT
  REQUIRE(original.has_value());
  CHECK((*original)() == 42);
  REQUIRE(DisableHook(id).has_value());
  CHECK(CallAsInt(source.address) == 42);
  REQUIRE(RemoveHook(id).has_value());
  CHECK(ReadBytes(*fixture.memory, source.address, code.size()) ==
        std::vector<std::byte>{code.begin(), code.end()});
}

TEST_CASE("Stage 8: jmp_to_original and call_original reach the continuation",
          "[codegen][continuation]")  // NOLINT
{
  const Fixture fixture;
  // Source: mov eax, 40 (5 bytes, displaced) ; add eax, 2 ; ret.
  // The continuation (target + 5) is `add eax, 2; ret`. call_original runs
  // the trampoline (displaced block + continuation) and returns into the
  // body; jmp_to_original tails there so its `ret` returns to the caller.
  const std::array<std::byte, 9> code = {
      std::byte{0xB8}, std::byte{0x28}, std::byte{0x00},
      std::byte{0x00}, std::byte{0x00}, std::byte{0x83},
      std::byte{0xC0}, std::byte{0x02}, std::byte{0xC3}};
  auto source = MakeSource(*fixture.memory, code);
  CHECK(CallAsInt(source.address) == 42);

  SECTION("call_original then ret (executes the trampoline)")
  {
    auto built = HookBuilder{}
                     .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateCodeHook(
                         [](CodeBuilder& cb) -> void
                         {
                           (void)cb.mov(x86::eax, 40);
                           (void)cb.emit_call_original();
                           cb.ret();
                         }))
                     .build();
    REQUIRE(built.has_value());
    REQUIRE(EnableHook(*built).has_value());
    // trampoline: mov eax,40 ; add eax,2 ; ret -> returns 42.
    CHECK(CallAsInt(source.address) == 42);
    REQUIRE(DisableHook(*built).has_value());
    REQUIRE(RemoveHook(*built).has_value());
    CHECK(CallAsInt(source.address) == 42);
  }
  SECTION("jmp_to_original tails to the continuation")
  {
    auto built = HookBuilder{}
                     .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateCodeHook(
                         [](CodeBuilder& cb) -> void
                         {
                           (void)cb.mov(x86::eax, 40);
                           (void)cb.emit_jmp_to_original();
                         }))
                     .build();
    REQUIRE(built.has_value());
    REQUIRE(EnableHook(*built).has_value());
    CHECK(CallAsInt(source.address) == 42);
    REQUIRE(DisableHook(*built).has_value());
    REQUIRE(RemoveHook(*built).has_value());
  }
}

TEST_CASE("Stage 8: emit_relocated_code inlines the displaced prologue",
          "[codegen][relocated]")  // NOLINT
{
  const Fixture fixture;
  // Source: xor eax,eax(2); push rbp(1); mov rbp,rsp(3) = 6 bytes displaced
  // (>= the 5-byte cold-patch jump); continuation = add eax,2; pop rbp; ret.
  // Body inlines the block (xor eax,eax; push rbp; mov rbp,rsp), sets
  // eax=40, then jumps to the continuation: add eax,2 -> 42, and the
  // continuation's pop rbp/ret unwind the frame the inlined block created.
  // No body epilogue: the continuation owns it, so stack state matches.
  const std::array<std::byte, 11> code = {
      std::byte{0x31}, std::byte{0xC0},                   // xor eax, eax
      std::byte{0x55},                                    // push rbp
      std::byte{0x48}, std::byte{0x89}, std::byte{0xE5},  // mov rbp, rsp
      std::byte{0x83}, std::byte{0xC0}, std::byte{0x02},  // add eax, 2
      std::byte{0x5D},                                    // pop rbp
      std::byte{0xC3}};                                   // ret
  auto source = MakeSource(*fixture.memory, code);
  // Entry is a naked address: rsp points at the return slot, so the
  // push rbp / mov rbp,rsp / pop rbp / ret sequence is well-defined.
  CHECK(CallAsInt(source.address) == 2);

  auto built =
      HookBuilder{}
          .source<decltype(&CallAsInt)>(source.address)  // NOLINT
          .patch_with_cold()
          .jump_with_inline()
          .target(CreateCodeHook(
              [](CodeBuilder& cb) -> void
              {
                (void)cb
                    .emit_relocated_code();  // xor eax,eax;push rbp;mov rbp,rsp
                (void)cb.mov(x86::eax, 40);
                (void)
                    cb.emit_jmp_to_original();  // add eax,2; pop rbp; ret -> 42
              }))
          .build();
  REQUIRE(built.has_value());
  REQUIRE(EnableHook(*built).has_value());
  CHECK(CallAsInt(source.address) == 42);
  REQUIRE(DisableHook(*built).has_value());
  REQUIRE(RemoveHook(*built).has_value());

  // The same body without the relocated prologue is a different stream
  // (stack state at the continuation would differ) -- sanity: plain ret
  // body still works on this source.
  auto plain = HookBuilder{}
                   .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateCodeHook(
                       [](CodeBuilder& cb) -> void
                       {
                         (void)cb.mov(x86::eax, 9);
                         cb.ret();
                       }))
                   .build();
  REQUIRE(plain.has_value());
  REQUIRE(EnableHook(*plain).has_value());
  CHECK(CallAsInt(source.address) == 9);
  REQUIRE(DisableHook(*plain).has_value());
  REQUIRE(RemoveHook(*plain).has_value());
}

TEST_CASE("Stage 8: invalid terminal flow and stack balance fail the build",
          "[codegen][validation]")  // NOLINT
{
  const Fixture fixture;
  auto make = [&](auto&& callback, bool unsafe) -> Result<HookId>
  {
    auto code = CodeReturns42();
    auto source = MakeSource(*fixture.memory, code);
    auto built =
        (unsafe ? HookBuilder{}.unsafe() : HookBuilder{})
            .source<decltype(&CallAsInt)>(source.address)  // NOLINT
            .patch_with_cold()
            .jump_with_inline()
            .target(CreateCodeHook(std::forward<decltype(callback)>(callback)))
            .build();
    // Target bytes remain untouched on every failure.
    if (!built)
    {
      CHECK(ReadBytes(*fixture.memory, source.address, code.size()) ==
            std::vector<std::byte>{code.begin(), code.end()});
    }
    return built;
  };

  SECTION("fall-through with no terminal")
  {
    auto built =
        make([](CodeBuilder& cb) -> void { (void)cb.mov(x86::eax, 1); }, false);
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeInvalidTerminalFlow);
  }
  SECTION("code after ret (unreachable)")
  {
    auto built = make(
        [](CodeBuilder& cb) -> void
        {
          cb.ret();
          (void)cb.mov(x86::eax, 1);
        },
        false);
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeInvalidTerminalFlow);
  }
  SECTION("unbalanced stack (push without pop)")
  {
    auto built = make(
        [](CodeBuilder& cb) -> void
        {
          (void)cb.push(x86::rax);
          cb.ret();
        },
        false);
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeInvalidTerminalFlow);
  }
  SECTION("non-multiple-of-8 stack adjustment")
  {
    auto built = make(
        [](CodeBuilder& cb) -> void
        {
          (void)cb.sub(x86::rsp, 4);
          cb.ret();
        },
        false);
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeValidationFailed);
  }
  SECTION("Safe callee-saved write without save")
  {
    auto built = make(
        [](CodeBuilder& cb) -> void
        {
          (void)cb.mov(x86::rbx, 1);
          cb.ret();
        },
        false);
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeValidationFailed);
  }
  SECTION("Unsafe admits the same body (caller owns the ABI)")
  {
    auto built = make(
        [](CodeBuilder& cb) -> void
        {
          (void)cb.mov(x86::rbx, 1);
          cb.ret();
        },
        true);
    REQUIRE(built.has_value());
  }
  SECTION("empty body")
  {
    auto built = make([](CodeBuilder& /*cb*/) -> void {}, false);
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeMissingContinuation);
  }
  SECTION("throwing callback fails the build")
  {
    auto built = make([](CodeBuilder& /*cb*/) -> void
                      { throw std::runtime_error("boom"); }, false);
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeValidationFailed);
  }
  SECTION("ignored AsmJit error fails the build (label never bound)")
  {
    auto built = make(
        [](CodeBuilder& cb) -> void
        {
          // Jump to a label that is never bound: AsmJit records the error
          // through the latched handler even though the return is ignored.
          const asmjit::Label missing;
          (void)cb.jmp(missing);
          cb.ret();
        },
        false);
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeValidationFailed);
  }
  SECTION("Safe internal labels and branches validate")
  {
    auto built = make(
        [](CodeBuilder& cb) -> void
        {
          const asmjit::Label done = cb.new_label();
          (void)cb.mov(x86::eax, 7);
          (void)cb.test(x86::eax, x86::eax);
          cb.jz(done);
          (void)cb.mov(x86::eax, 9);
          cb.bind(done);
          cb.ret();
        },
        false);
    REQUIRE(built.has_value());
  }
  SECTION("Safe internal backward branch validates")
  {
    auto built = make(
        [](CodeBuilder& cb) -> void
        {
          const asmjit::Label loop = cb.new_label();
          (void)cb.mov(x86::eax, 0);
          cb.bind(loop);
          (void)cb.add(x86::eax, 1);
          (void)cb.cmp(x86::eax, 3);
          cb.jb(loop);
          cb.ret();
        },
        false);
    REQUIRE(built.has_value());
  }
  SECTION("Safe rejects an inconsistent stack merge at a label")
  {
    auto built = make(
        [](CodeBuilder& cb) -> void
        {
          const asmjit::Label done = cb.new_label();
          (void)cb.test(x86::eax, x86::eax);
          cb.jz(done);
          (void)cb.push(x86::rax);  // one path merges with delta +8
          cb.bind(done);
          cb.ret();
        },
        false);
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeValidationFailed ||
          built.error().Code() == ErrorCode::CodeInvalidTerminalFlow);
  }
}

TEST_CASE("Stage 8: allocation failure commits no patch",
          "[codegen][allocation]")  // NOLINT
{
  Fixture fixture;
  auto code = CodeReturns42();
  auto source = MakeSource(*fixture.memory, code);
  CHECK(CallAsInt(source.address) == 42);

  auto failing = std::make_unique<FailingMemoryOperations>(
      CreatePlatformMemoryOperations());
  auto* failing_ptr = failing.get();
  failing->fail_allocate_near = true;
  fixture.InstallMemory(std::move(failing));

  auto built = HookBuilder{}
                   .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateCodeHook(
                       [](CodeBuilder& cb) -> void
                       {
                         (void)cb.mov(x86::eax, 7);
                         cb.ret();
                       }))
                   .build();
  REQUIRE_FALSE(built.has_value());
  CHECK(built.error().Code() == ErrorCode::MemoryNearAllocationFailed);
  CHECK(failing_ptr->allocate_near_calls > 0);
  // No patch was committed: the target still runs the original code.
  CHECK(CallAsInt(source.address) == 42);
  CHECK(ReadBytes(*fixture.memory, source.address, code.size()) ==
        std::vector<std::byte>{code.begin(), code.end()});
}

TEST_CASE("Stage 8: instruction-cache flush failure commits no patch",
          "[codegen][cache]")  // NOLINT
{
  Fixture fixture;
  auto code = CodeReturns42();
  auto source = MakeSource(*fixture.memory, code);
  CHECK(CallAsInt(source.address) == 42);

  auto failing = std::make_unique<FailingMemoryOperations>(
      CreatePlatformMemoryOperations());
  auto* failing_ptr = failing.get();
  failing->fail_flush_cache = true;
  fixture.InstallMemory(std::move(failing));

  auto built = HookBuilder{}
                   .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateCodeHook(
                       [](CodeBuilder& cb) -> void
                       {
                         (void)cb.mov(x86::eax, 7);
                         cb.ret();
                       }))
                   .build();
  // The detour bytes could not be made executable-visible, so the build
  // fails before any patch transaction runs.
  REQUIRE_FALSE(built.has_value());
  CHECK(built.error().Code() == ErrorCode::MemoryCacheFlushFailed);
  CHECK(CallAsInt(source.address) == 42);
  CHECK(ReadBytes(*fixture.memory, source.address, code.size()) ==
        std::vector<std::byte>{code.begin(), code.end()});
  (void)failing_ptr;
}

TEST_CASE("Stage 8: generated body preserves callee-saved registers and stack",
          "[codegen][preservation]")  // NOLINT
{
  const Fixture fixture;
  // Source returns 42 as before. The generated body deliberately exercises
  // rbx (callee-saved): push rbx / mov rbx, 99 / pop rbx / mov eax, 7 / ret.
  // Safe validation requires the pop; execution must leave the caller's rbx
  // (and rsp) untouched, which the caller-side sentinel check proves.
  auto code = CodeReturns42();
  auto source = MakeSource(*fixture.memory, code);

  auto built = HookBuilder{}
                   .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                   .patch_with_cold()
                   .jump_with_inline()
                   .target(CreateCodeHook(
                       [](CodeBuilder& cb) -> void
                       {
                         (void)cb.push(x86::rbx);
                         (void)cb.mov(x86::rbx, 99);
                         (void)cb.pop(x86::rbx);
                         (void)cb.mov(x86::eax, 7);
                         cb.ret();
                       }))
                   .build();
  REQUIRE(built.has_value());
  REQUIRE(EnableHook(*built).has_value());

  {
    // Caller stub (hand-assembled; MSVC x64 has no inline asm): sets a
    // sentinel in rbx, calls the hooked target, and returns 1 iff the
    // detour returned 7 AND rbx still holds the sentinel afterwards.
    //   xor eax, eax ; push rbx ; mov rbx, SENT ; mov rcx, target
    //   call rcx ; cmp eax, 7 ; jne fail ; mov rdx, SENT ; cmp rbx, rdx
    //   jne fail ; mov eax, 1 ; jmp done ; fail: xor eax, eax
    //   done: pop rbx ; ret
    const std::uint64_t sentinel = 0x1122334455667788ULL;
    std::vector<std::byte> stub;
    auto emit = [&stub](std::uint8_t byte) -> void
    { stub.push_back(static_cast<std::byte>(byte)); };
    auto emit64 = [&emit](std::uint64_t value) -> void
    {
      for (int i = 0; i < 8; ++i)
      {
        emit(static_cast<std::uint8_t>((value >> (8 * i)) & 0xFFU));
      }
    };
    emit(0x31);
    emit(0xC0);  // xor eax, eax
    emit(0x53);  // push rbx
    emit(0x48);
    emit(0xBB);
    emit64(sentinel);  // mov rbx, sentinel
    emit(0x48);
    emit(0xB9);
    emit64(source.address);  // mov rcx, target
    emit(0xFF);
    emit(0xD1);  // call rcx
    emit(0x83);
    emit(0xF8);
    emit(0x07);  // cmp eax, 7
    const std::size_t jne_fail1_pos = stub.size();
    emit(0x75);
    emit(0x00);  // jne fail (patched below)
    emit(0x48);
    emit(0xBA);
    emit64(sentinel);  // mov rdx, sentinel
    emit(0x48);
    emit(0x39);
    emit(0xD3);  // cmp rbx, rdx
    const std::size_t jne_fail2_pos = stub.size();
    emit(0x75);
    emit(0x00);  // jne fail (patched below)
    emit(0xB8);
    emit(0x01);
    emit(0x00);
    emit(0x00);
    emit(0x00);  // mov eax, 1
    const std::size_t jmp_done_pos = stub.size();
    emit(0xEB);
    emit(0x00);  // jmp done (patched below)
    const std::size_t fail_pos = stub.size();
    emit(0x31);
    emit(0xC0);  // fail: xor eax, eax
    const std::size_t done_pos = stub.size();
    emit(0x5B);
    emit(0xC3);  // done: pop rbx ; ret

    auto patch_rel8 = [&stub](std::size_t branch_pos,
                              std::size_t destination_pos) -> void
    {
      const auto disp = static_cast<std::int8_t>(
          static_cast<std::ptrdiff_t>(destination_pos) -
          static_cast<std::ptrdiff_t>(branch_pos + 2));
      stub[branch_pos + 1] = static_cast<std::byte>(disp);
    };
    patch_rel8(jne_fail1_pos, fail_pos);
    patch_rel8(jne_fail2_pos, fail_pos);
    patch_rel8(jmp_done_pos, done_pos);

    auto caller = MakeSource(*fixture.memory, stub);
    CHECK(CallAsInt(caller.address) == 1);
  }
  REQUIRE(DisableHook(*built).has_value());
  REQUIRE(RemoveHook(*built).has_value());
}

TEST_CASE(
    "Stage 8: raw embed is structural-only, Unsafe admitted, Safe rejected",
    "[codegen][unsafe]")  // NOLINT
{
  const Fixture fixture;
  auto code = CodeReturns42();
  auto source = MakeSource(*fixture.memory, code);

  const std::array<std::byte, 6> body = {std::byte{0xB8}, std::byte{0x63},
                                         std::byte{0x00}, std::byte{0x00},
                                         std::byte{0x00}, std::byte{0xC3}};
  // Safe: the validator still analyzes the embedded bytes structurally; a
  // well-formed stream (mov eax,99; ret) is admissible in either mode --
  // `embed` is not itself an ABI hazard. (The documented Safe restriction is
  // on instructions whose effects cannot be analyzed; see validator tests.)
  {
    auto built = HookBuilder{}
                     .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateCodeHook(
                         [&body](CodeBuilder& cb) -> void
                         { (void)cb.embed(body.data(), body.size()); }))
                     .build();
    if (built)
    {
      REQUIRE(EnableHook(*built).has_value());
      CHECK(CallAsInt(source.address) == 99);
      REQUIRE(DisableHook(*built).has_value());
      REQUIRE(RemoveHook(*built).has_value());
    }
    else
    {
      // The documented behavior (ADR-0015 §4) is structural admission of an
      // analyzable stream; a rejection must at least be a validation error.
      CHECK(built.error().Code() == ErrorCode::CodeValidationFailed);
      FAIL("Safe embed of an analyzable stream should build");
    }
  }
  // Unsafe: validated (terminal + balance) and executed.
  {
    auto built = HookBuilder{}
                     .unsafe()
                     .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                     .patch_with_cold()
                     .jump_with_inline()
                     .target(CreateCodeHook(
                         [&body](CodeBuilder& cb) -> void
                         { (void)cb.embed(body.data(), body.size()); }))
                     .build();
    REQUIRE(built.has_value());
    REQUIRE(EnableHook(*built).has_value());
    CHECK(CallAsInt(source.address) == 99);
    REQUIRE(DisableHook(*built).has_value());
    REQUIRE(RemoveHook(*built).has_value());
    CHECK(CallAsInt(source.address) == 42);
  }
  // Unsafe raw bytes with no terminal still fail validation.
  {
    const std::array<std::byte, 5> no_terminal = {
        std::byte{0xB8}, std::byte{0x01}, std::byte{0x00}, std::byte{0x00},
        std::byte{0x00}};
    auto built =
        HookBuilder{}
            .unsafe()
            .source<decltype(&CallAsInt)>(source.address)  // NOLINT
            .patch_with_cold()
            .jump_with_inline()
            .target(CreateCodeHook(
                [&no_terminal](CodeBuilder& cb) -> void
                { (void)cb.embed(no_terminal.data(), no_terminal.size()); }))
            .build();
    REQUIRE_FALSE(built.has_value());
    CHECK(built.error().Code() == ErrorCode::CodeInvalidTerminalFlow);
  }
  // Safe: unanalyzable implicit clobber (cpuid writes rbx) is rejected even
  // through embed; Unsafe admits it.
  {
    const std::array<std::byte, 3> cpuid_body = {
        std::byte{0x0F}, std::byte{0xA2}, std::byte{0xC3}};
    auto safe_built =
        HookBuilder{}
            .source<decltype(&CallAsInt)>(source.address)  // NOLINT
            .patch_with_cold()
            .jump_with_inline()
            .target(CreateCodeHook(
                [&cpuid_body](CodeBuilder& cb) -> void
                { (void)cb.embed(cpuid_body.data(), cpuid_body.size()); }))
            .build();
    REQUIRE_FALSE(safe_built.has_value());
    CHECK(safe_built.error().Code() == ErrorCode::CodeValidationFailed);

    auto unsafe_built =
        HookBuilder{}
            .unsafe()
            .source<decltype(&CallAsInt)>(source.address)  // NOLINT
            .patch_with_cold()
            .jump_with_inline()
            .target(CreateCodeHook(
                [&cpuid_body](CodeBuilder& cb) -> void
                { (void)cb.embed(cpuid_body.data(), cpuid_body.size()); }))
            .build();
    REQUIRE(unsafe_built.has_value());
    REQUIRE(RemoveHook(*unsafe_built).has_value());
  }
}

TEST_CASE("Stage 8: generated code is gated to the implemented strategies",
          "[codegen][gating]")  // NOLINT
{
  // GeneratedCode capability is advertised (Stage 8); PageTrapPatching is
  // still absent, so a page-trap code hook fails explicitly (no downgrade).
  CHECK(HasCapability(Capability::GeneratedCode));
  CHECK_FALSE(HasCapability(Capability::PageTrapPatching));

  const Fixture fixture;
  auto code = CodeReturns42();
  auto source = MakeSource(*fixture.memory, code);
  auto built = HookBuilder{}
                   .source<decltype(&CallAsInt)>(source.address)  // NOLINT
                   .patch_with_page_trap()
                   .jump_with_inline()
                   .target(CreateCodeHook(
                       [](CodeBuilder& cb) -> void
                       {
                         (void)cb.mov(x86::eax, 7);
                         cb.ret();
                       }))
                   .build();
  REQUIRE_FALSE(built.has_value());
  CHECK(built.error().Code() == ErrorCode::PatchLayoutNotHotpatchable);
  CHECK(CallAsInt(source.address) == 42);
}

TEST_CASE("Stage 8: validator rejects corrupt streams independently",
          "[codegen][validator]")  // NOLINT
{
  auto decoder = CreatePlatformInstructionDecoder();
  REQUIRE(decoder.has_value());
  InstructionDecoder& dec = **decoder;

  // Valid: push rbx ; mov rbx, rax ; pop rbx ; ret
  {
    const std::array<std::byte, 5> bytes = {std::byte{0x53}, std::byte{0x48},
                                            std::byte{0x89}, std::byte{0xC3},
                                            std::byte{0x5B}};
    // (no ret here -- fall-through must fail; add it below)
    auto result = ValidateCodeHookBuffer(
        dec, CodeHookValidationRequest{.code = bytes, .base_address = 0x1000});
    CHECK_FALSE(result.has_value());
    CHECK(result.error().Code() == ErrorCode::CodeInvalidTerminalFlow);
  }
  {
    const std::array<std::byte, 6> bytes = {std::byte{0x53}, std::byte{0x48},
                                            std::byte{0x89}, std::byte{0xC3},
                                            std::byte{0x5B}, std::byte{0xC3}};
    auto result = ValidateCodeHookBuffer(
        dec, CodeHookValidationRequest{.code = bytes, .base_address = 0x1000});
    CHECK(result.has_value());
  }
  // Unsupported instruction (ud2) in Safe mode.
  {
    const std::array<std::byte, 3> bytes = {std::byte{0x0F}, std::byte{0x0B},
                                            std::byte{0xC3}};
    auto result = ValidateCodeHookBuffer(
        dec, CodeHookValidationRequest{.code = bytes, .base_address = 0x1000});
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().Code() == ErrorCode::RelocationUnsupportedPattern);
  }
  // Truncated stream.
  {
    const std::array<std::byte, 2> bytes = {std::byte{0x48}, std::byte{0x89}};
    auto result = ValidateCodeHookBuffer(
        dec, CodeHookValidationRequest{.code = bytes, .base_address = 0x1000});
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().Code() == ErrorCode::CodeValidationFailed);
  }
  // Label/CFG merge mismatch: jz +2 ; push rax ; (merge) ret --
  //   74 02 50 C3 -> jz lands on ret with delta 0, fall-through delta +8.
  // Either error code (merge 800 or terminal imbalance 802) proves the merge
  // was rejected; the exact mapping is an implementation detail.
  {
    const std::array<std::byte, 4> bytes = {std::byte{0x74}, std::byte{0x02},
                                            std::byte{0x50}, std::byte{0xC3}};
    auto result = ValidateCodeHookBuffer(
        dec, CodeHookValidationRequest{.code = bytes, .base_address = 0x1000});
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().Code() == ErrorCode::CodeValidationFailed ||
          result.error().Code() == ErrorCode::CodeInvalidTerminalFlow);
  }
  // Continuation exit must carry the displaced block's stack state:
  // displaced = push rbp (delta +8, rbp saved); stream = jmp to continuation
  // with no push -> mismatch (802). With the push -> valid.
  {
    const std::array<std::byte, 1> displaced = {std::byte{0x55}};
    const std::uint64_t base = 0x100000000ULL;
    const std::uint64_t target = base + 0x10000ULL;
    const std::uint64_t continuation = target + 1;
    // jmp rel32 to continuation: E9 <rel32>.
    const auto rel = static_cast<std::int32_t>(continuation - (base + 5));
    std::array<std::byte, 5> jmp_bytes = {std::byte{0xE9}, std::byte{0},
                                          std::byte{0}, std::byte{0},
                                          std::byte{0}};
    std::memcpy(jmp_bytes.data() + 1, &rel, 4);
    auto mismatch = ValidateCodeHookBuffer(
        dec, CodeHookValidationRequest{.code = jmp_bytes,
                                       .image = jmp_bytes,
                                       .base_address = base,
                                       .target_address = target,
                                       .displaced_source = displaced});
    CHECK_FALSE(mismatch.has_value());
    CHECK(mismatch.error().Code() == ErrorCode::CodeInvalidTerminalFlow);

    std::array<std::byte, 6> jmp_with_push = {std::byte{0x55}, std::byte{0xE9},
                                              std::byte{0},    std::byte{0},
                                              std::byte{0},    std::byte{0}};
    const auto rel2 = static_cast<std::int32_t>(continuation - (base + 1 + 5));
    std::memcpy(jmp_with_push.data() + 2, &rel2, 4);
    auto match = ValidateCodeHookBuffer(
        dec, CodeHookValidationRequest{.code = jmp_with_push,
                                       .image = jmp_with_push,
                                       .base_address = base,
                                       .target_address = target,
                                       .displaced_source = displaced});
    CHECK(match.has_value());
  }
}
