// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_ZYDISDECODER_HPP
#define VEILHOOK_ZYDISDECODER_HPP

//==============================================================================
// Zydis-backed x64 decoder backend (Stage 2; ADR-0004).
//
// Zydis is an implementation detail: only ZydisDecoder.cpp includes Zydis
// headers. Callers use the project-owned vocabulary from
// instruction/decoder/InstructionDecoder.hpp.
//==============================================================================

#include <memory>

#include "instruction/decoder/InstructionDecoder.hpp"

namespace VeilHook::x64
{

// Creates the Zydis-backed x64 decoder for the supported configuration.
[[nodiscard]] VEILHOOK_API auto CreateZydisDecoder()
    -> Result<std::unique_ptr<InstructionDecoder>>;

}  // namespace VeilHook::x64

#endif  // VEILHOOK_ZYDISDECODER_HPP
