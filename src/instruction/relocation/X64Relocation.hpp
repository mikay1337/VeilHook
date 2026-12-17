// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_X64RELOCATION_HPP
#define VEILHOOK_X64RELOCATION_HPP

//==============================================================================
// x64 relocation backend (Stage 3; ADR-0004).
//
// The header exposes only project-owned relocation types. Instruction encoding
// rules stay in X64Relocation.cpp; no Zydis type reaches this layer.
//==============================================================================

#include <memory>

#include "instruction/decoder/InstructionDecoder.hpp"
#include "instruction/relocation/Relocation.hpp"

namespace VeilHook::x64
{

// Plans and validates an x64 relocation. The decoder must report X64 mode.
[[nodiscard]] VEILHOOK_API auto PlanX64Relocation(
    InstructionDecoder& decoder, const RelocationRequest& request)
    -> Result<RelocationPlan>;

[[nodiscard]] VEILHOOK_API auto CreateX64Relocator()
    -> Result<std::unique_ptr<InstructionRelocator>>;

}  // namespace VeilHook::x64

#endif  // VEILHOOK_X64RELOCATION_HPP
