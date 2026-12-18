//==============================================================================
// Stage 8 CodeBuilder implementation (PRD §6.5, §12 Stage 8; ADR-0015).
//
// `CodeBuilder` derives from asmjit::x86::Assembler (public header), so user
// code emits ordinary AsmJit instructions against a CodeHolder the registry
// owns for the pass. This translation unit implements only the hook-specific
// surface: the emission context, the latched error handler, and the four
// helpers (emit_relocated_code / emit_call_original / emit_jmp_to_original /
// emit_jmp_absolute). The registry drives passes, flattening, and copies;
// structural validation of the final stream lives in
// src/instruction/relocation/CodeValidation.cpp.
//==============================================================================

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "VeilHook/CodeBuilder.hpp"
#include "VeilHook/Error.hpp"
#include "codegen/CodeBuilderPass.hpp"
#include "instruction/decoder/InstructionDecoder.hpp"
#include "instruction/relocation/Relocation.hpp"

namespace VeilHook
{

namespace
{

// Latches the first AsmJit emission error so ignoring return values cannot
// silently publish malformed code (ADR-0015 §4). The message is a literal
// per error code: Error views must outlive the builder (literals do).
class LatchingErrorHandler final : public asmjit::ErrorHandler
{
 public:
  void handle_error(asmjit::Error err, const char* /*message*/,
                    asmjit::BaseEmitter* /*origin*/) override  // NOLINT
  {
    if (first_error == asmjit::Error::kOk) { first_error = err; }
  }

  asmjit::Error first_error = asmjit::Error::kOk;
};

constexpr auto AsmJitErrorMessage(asmjit::Error err) noexcept
    -> std::string_view
{
  using asmjit::Error;
  switch (err)
  {
    case Error::kInvalidLabel:
      return "code builder emission failed: invalid or unbound label";
    case Error::kLabelAlreadyBound:
      return "code builder emission failed: label already bound";
    case Error::kInvalidArgument:
      return "code builder emission failed: invalid operand";
    case Error::kInvalidState:
      return "code builder emission failed: invalid assembler state";
    case Error::kOutOfMemory:
      return "code builder emission failed: out of memory";
    default: return "code builder emission failed (asmjit error)";
  }
}

}  // namespace

struct CodeBuilder::Impl
{
  CodeBuilderContext context;
  LatchingErrorHandler error_handler;
  Error stored_error;
  bool relocated_emitted = false;

  [[nodiscard]] auto Failure() const noexcept -> Error { return stored_error; }

  auto RecordAsmJitError(asmjit::Error err) noexcept -> asmjit::Error
  {
    if (err != asmjit::Error::kOk && stored_error.IsOk())
    {
      stored_error = Error{ErrorCode::CodeValidationFailed,
                           "code builder emission failed (asmjit error)"};
    }
    return err;
  }
};

namespace
{

// The current text-section offset (bytes emitted so far on this pass).
auto CurrentOffset(CodeBuilder& builder) noexcept -> std::size_t
{
  auto* holder = builder.code();
  if (holder == nullptr || holder->text_section() == nullptr) { return 0; }
  return holder->text_section()->buffer().size();
}

}  // namespace

CodeBuilder::CodeBuilder(asmjit::CodeHolder& code,
                         const CodeBuilderContext& context)
    : asmjit::x86::Assembler(&code), impl_(std::make_unique<Impl>())
{
  impl_->context = context;
  set_error_handler(&impl_->error_handler);
}

CodeBuilder::~CodeBuilder() = default;

auto CodeBuilder::RecordAsmJitError(asmjit::Error err) noexcept -> asmjit::Error
{ return impl_->RecordAsmJitError(err); }

auto CodeBuilder::error() const noexcept -> Error
{
  if (!impl_->stored_error.IsOk()) { return impl_->stored_error; }
  if (impl_->error_handler.first_error != asmjit::Error::kOk)
  {
    return Error{ErrorCode::CodeValidationFailed,
                 AsmJitErrorMessage(impl_->error_handler.first_error)};
  }
  return impl_->stored_error;
}

auto CodeBuilder::relocated_emitted() const noexcept -> bool
{ return impl_->relocated_emitted; }

auto CodeBuilder::current_offset() const noexcept -> std::size_t
{ return CurrentOffset(const_cast<CodeBuilder&>(*this)); }

auto CodeBuilder::emit_relocated_code() -> asmjit::Error
{
  auto& impl = *impl_;
  if (impl.relocated_emitted)
  {
    impl.stored_error = Error{ErrorCode::CodeValidationFailed,
                              "relocated code may be emitted at most once"};
    return asmjit::Error::kInvalidState;
  }
  if (impl.context.displaced_source.empty() || impl.context.target_address == 0)
  {
    impl.stored_error = Error{ErrorCode::CodeValidationFailed,
                              "no displaced source is available to relocate"};
    return asmjit::Error::kInvalidState;
  }

  auto decoder = CreatePlatformInstructionDecoder();
  if (!decoder)
  {
    impl.stored_error = decoder.error();
    return asmjit::Error::kInvalidState;
  }
  auto relocator = CreatePlatformRelocator();
  if (!relocator)
  {
    impl.stored_error = relocator.error();
    return asmjit::Error::kInvalidState;
  }

  const std::size_t offset = CurrentOffset(*this);
  const std::uint64_t block_base = impl.context.base_address + offset;
  const RelocationRequest request{
      .source_address = impl.context.target_address,
      .source_bytes = impl.context.displaced_source,
      .minimum_displaced_size = impl.context.displaced_source.size(),
      .trampoline_address = block_base,
      .mode = RelocationMode::InlineBlock,
  };
  auto planned = (*relocator)->Plan(**decoder, request);
  if (!planned)
  {
    impl.stored_error = planned.error();
    return asmjit::Error::kInvalidState;
  }

  impl.relocated_emitted = true;
  const auto* bytes =
      reinterpret_cast<const std::uint8_t*>(planned->bytes.data());  // NOLINT
  return RecordAsmJitError(embed(bytes, planned->bytes.size()));
}

auto CodeBuilder::emit_call_original() -> asmjit::Error
{
  auto& impl = *impl_;
  return RecordAsmJitError(call(impl.context.trampoline_entry));
}

auto CodeBuilder::emit_jmp_to_original() -> asmjit::Error
{
  auto& impl = *impl_;
  return RecordAsmJitError(jmp(impl.context.continuation_address));
}

auto CodeBuilder::emit_jmp_absolute(std::uint64_t address) -> asmjit::Error
{ return RecordAsmJitError(jmp(address)); }

namespace detail
{

auto RunCodeBuilderPass(const CodeBuilderContext& context,
                        std::uint64_t pass_base, void* storage,
                        bool (*invoke)(void*, CodeBuilder&) noexcept,
                        std::vector<std::byte>& image, CodePassResult& result)
    -> Result<void>
{
  asmjit::Environment env;
  env.set_arch(asmjit::Arch::kX64);

  asmjit::CodeHolder code;
  if (auto err = code.init(env, pass_base); err != asmjit::Error::kOk)
  {
    return Fail(ErrorCode::CodeValidationFailed, AsmJitErrorMessage(err));
  }

  // NOLINTNEXTLINE(modernize-use-designated-initializers)
  CodeBuilder builder{code, context};

  if (!invoke(storage, builder))
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "code hook callback threw during emission");
  }
  if (const Error error = builder.error(); !error.IsOk())
  {
    return Fail(error.Code(), error.Message().empty()
                                  ? "code builder emission failed"
                                  : error.Message().data());
  }

  if (auto err = builder.finalize(); err != asmjit::Error::kOk)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "code builder pass finalization failed");
  }
  if (auto err = code.flatten(); err != asmjit::Error::kOk)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "code builder pass flattening failed");
  }
  if (auto err = code.relocate_to_base(pass_base); err != asmjit::Error::kOk)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "code builder pass relocation failed");
  }

  const std::size_t total = code.code_size();
  image.assign(total, std::byte{0});
  if (total != 0)
  {
    if (auto err = code.copy_flattened_data(image.data(), image.size());
        err != asmjit::Error::kOk)
    {
      return Fail(ErrorCode::CodeValidationFailed,
                  "code builder pass byte copy failed");
    }
  }

  const auto* text = code.text_section();
  const std::size_t text_size =
      text != nullptr ? text->buffer().size() : std::size_t{0};
  // Text is always the first section after flatten(); when no address table
  // exists the whole image is code.
  result.code_size = code.section_count() <= 1 ? total : text_size;
  return Ok();
}

}  // namespace detail

}  // namespace VeilHook
