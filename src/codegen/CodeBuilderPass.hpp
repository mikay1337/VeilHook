// The preferred llvm-header-guard style embeds the absolute checkout path,
// which is not portable across machines.
// NOLINTNEXTLINE(llvm-header-guard)
#ifndef VEILHOOK_CODEBUILDERPASS_HPP
#define VEILHOOK_CODEBUILDERPASS_HPP

// Internal pass driver for Stage 8 code-hook emission (ADR-0015). Declared
// here (not in the public header) so HookRegistry can run one emission pass
// without the public CodeBuilder exposing pass control.

#include <cstddef>
#include <cstdint>
#include <vector>

#include "VeilHook/CodeBuilder.hpp"
#include "VeilHook/Error.hpp"
#include "VeilHook/Export.hpp"

namespace VeilHook::detail
{

struct CodePassResult
{
  std::size_t code_size = 0;
};

// Runs one emission pass: initializes a CodeHolder against `pass_base`,
// builds a CodeBuilder from `context`, invokes `invoke(storage, builder)`
// (false means the user callback threw), finalizes, flattens, relocates to
// `pass_base`, and copies the flattened image out. `image` is the full image
// (code region, then any AsmJit address-table data); `result.code_size` is
// the executable text region size. Any failure fails the build before any
// patch is committed.
[[nodiscard]] VEILHOOK_API auto RunCodeBuilderPass(
    const CodeBuilderContext& context, std::uint64_t pass_base, void* storage,
    bool (*invoke)(void*, CodeBuilder&) noexcept, std::vector<std::byte>& image,
    CodePassResult& result) -> Result<void>;

}  // namespace VeilHook::detail

#endif  // VEILHOOK_CODEBUILDERPASS_HPP
