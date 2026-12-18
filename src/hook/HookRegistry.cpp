//==============================================================================
// Stage 5 hook registry and lifecycle (PRD §6.7, §8; ADR-0005, ADR-0008,
// ADR-0012).
//
// Build prepares everything (trampoline, detached detour stub, patch plan)
// and atomically reserves the HookId without touching the target. Enable
// and disable run the Stage 4 transactions; publication happens only in
// the transaction's Publish step. Verified rollback releases the
// reservation; an indeterminate outcome quarantines the entry.
//
// Locking: every public transition holds the registry mutex for its whole
// duration (ADR-0012: concurrent lifecycle calls for one hook serialize;
// only one build/enable transaction may own an address). Internal helpers
// that assume the lock is held are named *Locked and never re-lock. Remove
// of an enabled hook runs the disable transaction inline instead of calling
// the public Disable (which would re-lock).
//
// Noexcept facade (mirrors MemoryOperations::ChangeProtection): HookRegistry
// methods are noexcept; Impl bodies may allocate (vectors, pairs) and are
// wrapped by try/catch(...) converting resource exhaustion into
// InternalInvariantViolated. Early cleanup relies on Allocation/Trampoline/
// ProtectionGuard destructors, which record release failures on the backend;
// GetOriginal/Enable/Disable/Remove allocate nothing beyond these guards on
// the success path, so a caught failure cannot leave a half-registered entry.
//==============================================================================

#include "hook/HookRegistry.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "VeilHook/CodeBuilder.hpp"
#include "VeilHook/Error.hpp"
#include "VeilHook/Hook.hpp"
#include "VeilHook/Platform.hpp"
#include "VeilHook/RegisterContext.hpp"
#include "codegen/CodeBuilderPass.hpp"
#include "instruction/relocation/CodeValidation.hpp"
#include "instruction/relocation/Relocation.hpp"
#include "memory/MemoryOperations.hpp"

namespace VeilHook::detail
{

namespace
{

constexpr auto kColdPatchJumpSize = std::size_t{5};
constexpr auto kStubAlignment = std::size_t{16};

auto FitsRel32(std::uint64_t from_end, std::uint64_t target) noexcept -> bool
{
  const auto delta = target - from_end;
  return delta <= static_cast<std::uint64_t>(kX64MaxRel32Displacement) ||
         delta >= kX64MinRel32AsUnsigned;
}

auto SaturatingSub(std::uint64_t lhs, std::uint64_t rhs) noexcept
    -> std::uint64_t
{ return lhs < rhs ? 0 : lhs - rhs; }

auto SaturatingAddSigned(std::uint64_t base, std::int64_t delta) noexcept
    -> std::uint64_t
{
  if (delta >= 0)
  {
    return (base > std::numeric_limits<std::uint64_t>::max() -
                       static_cast<std::uint64_t>(delta))
               ? std::numeric_limits<std::uint64_t>::max()
               : base + static_cast<std::uint64_t>(delta);
  }
  const auto magnitude =
      static_cast<std::uint64_t>(-(delta + 1)) + std::uint64_t{1};
  return SaturatingSub(base, magnitude);
}

// Builds the detached detour stub: an absolute jump to the callback. The
// stub lives in near memory so the target's rel32 patch jump can reach it;
// the callback itself may be anywhere. Layout (MSVC x64 ABI):
//   mov rax, imm64     ; 48 B8 <callback address>
//   jmp rax            ; FF E0
// The patch is a jmp, so the callback observes the same stack and register
// state the original function would have seen, apart from rax (clobbered
// by the stub's mov). Stage 6 removes even that clobber.
//
// Cleanup on every error path is RAII: Allocation/ProtectionGuard destructors
// record release failures on the backend (MemoryOperations). An allocation
// failure here cannot leak silently -- the backend records it.
auto WriteStubBytes(MemoryOperations& memory, Allocation& allocation,
                    std::span<const std::byte> stub) -> Result<void>
{
  auto changed =
      memory.ChangeProtection(allocation.address(), stub.size(),
                              PageProtection::Read | PageProtection::Write);
  if (!changed) { return std::unexpected(changed.error()); }
  auto guard = std::move(*changed);
  auto written = memory.Write(allocation.address(), stub);
  if (!written) { return std::unexpected(written.error()); }
  if (auto restored = guard.restore(); !restored)
  {
    return std::unexpected(restored.error());
  }
  if (auto flushed =
          memory.FlushInstructionCache(allocation.address(), stub.size());
      !flushed)
  {
    return std::unexpected(flushed.error());
  }
  return Ok();
}

auto AllocateStub(MemoryOperations& memory, std::uint64_t target_address,
                  std::size_t stub_size)
    -> Result<std::pair<Allocation, std::uintptr_t>>
{
  const auto patch_base = target_address + kColdPatchJumpSize;
  const auto low =
      std::max(SaturatingAddSigned(patch_base, kX64MinRel32Displacement),
               std::uint64_t{0x10000});
  auto high = SaturatingAddSigned(patch_base, kX64MaxRel32Displacement);
  high = std::min(high, std::numeric_limits<std::uint64_t>::max() - 1);
  if (low > high)
  {
    return Fail(ErrorCode::MemoryNearAllocationFailed,
                "no detour stub address satisfies rel32 reachability");
  }

  NearAllocationRequest request{};
  request.anchor = static_cast<std::uintptr_t>(target_address);
  request.lowest_address = static_cast<std::uintptr_t>(low);
  request.highest_address_exclusive = static_cast<std::uintptr_t>(high + 1);
  request.size = stub_size;
  request.alignment = kStubAlignment;

  auto allocated = memory.AllocateNear(request);
  if (!allocated) { return std::unexpected(allocated.error()); }
  auto allocation = std::move(*allocated);
  const auto stub_address = static_cast<std::uint64_t>(allocation.address());
  if (stub_address == 0 || !FitsRel32(patch_base, stub_address) ||
      allocation.size() < stub_size)
  {
    return Fail(ErrorCode::MemoryNearAllocationFailed,
                "detour stub is outside the rel32 reachable range");
  }
  const auto entry_address = allocation.address();
  return std::pair<Allocation, std::uintptr_t>{std::move(allocation),
                                               entry_address};
}

// Builds the detached detour stub: an absolute jump to the callback.
auto BuildDetourStub(MemoryOperations& memory, std::uint64_t target_address,
                     std::uintptr_t callback_address)
    -> Result<std::pair<Allocation, std::uintptr_t>>
{
  constexpr std::array<std::byte, 12> kStubTemplate{
      std::byte{0x48}, std::byte{0xB8}, std::byte{0},    std::byte{0},
      std::byte{0},    std::byte{0},    std::byte{0},    std::byte{0},
      std::byte{0},    std::byte{0},    std::byte{0xFF}, std::byte{0xE0}};

  if (callback_address == 0)
  {
    return Fail(ErrorCode::RelocationFailed,
                "detour callback address is required");
  }
  auto allocated = AllocateStub(memory, target_address, kStubTemplate.size());
  if (!allocated) { return std::unexpected(allocated.error()); }
  auto allocation = std::move(allocated->first);
  auto stub = kStubTemplate;
  std::memcpy(stub.data() + 2, &callback_address, sizeof(callback_address));
  if (auto written = WriteStubBytes(memory, allocation, stub); !written)
  {
    return std::unexpected(written.error());
  }
  return std::pair<Allocation, std::uintptr_t>{std::move(allocation),
                                               allocated->second};
}

// Retargets the Stage 4 plan's replacement jump (built against the
// trampoline) at the detour stub, which then jumps to the callback.
struct StubWriter
{
  std::vector<std::byte>& bytes;
  auto u8(std::uint8_t value) -> void { bytes.push_back(std::byte{value}); }
  auto u32(std::uint32_t value) -> void
  {
    for (int i = 0; i < 4; ++i)
    {
      bytes.push_back(
          std::byte{static_cast<std::uint8_t>((value >> (i * 8)) & 0xffU)});
    }
  }
  auto u64(std::uint64_t value) -> void
  {
    for (int i = 0; i < 8; ++i)
    {
      bytes.push_back(
          std::byte{static_cast<std::uint8_t>((value >> (i * 8)) & 0xffU)});
    }
  }
  auto imm64(std::uint64_t value) -> void { u64(value); }
  auto rel32(std::uint64_t from_end, std::uint64_t target) -> void
  { u32(static_cast<std::uint32_t>(target - from_end)); }
  [[nodiscard]] auto size() const noexcept -> std::size_t
  { return bytes.size(); }
};

auto EmitMovRegImm64(StubWriter& w, std::uint8_t reg64, std::uint64_t value)
    -> void
{
  // 49/4C rex already includes W; opcode B8+rd.
  w.u8(static_cast<std::uint8_t>(0x48 | ((reg64 >= 8) ? 1 : 0)));
  w.u8(static_cast<std::uint8_t>(0xB8 | (reg64 & 7U)));
  w.imm64(value);
}

auto EmitMovRegReg(StubWriter& w, std::uint8_t dst, std::uint8_t src) -> void
{
  // mov dst, src : 4x 89 /r (mod=3, reg=src, rm=dst). REX.R (0x04) extends
  // the reg field (src); REX.B (0x01) extends the r/m field (dst).
  const auto rex = static_cast<std::uint8_t>(0x48 | ((src >= 8) ? 0x04U : 0U) |
                                             ((dst >= 8) ? 0x01U : 0U));
  w.u8(rex);
  w.u8(0x89);
  w.u8(static_cast<std::uint8_t>(0xC0 | ((src & 7U) << 3U) | (dst & 7U)));
}

auto EmitMovXmmReg(StubWriter& w, std::uint8_t dst, std::uint8_t src) -> void
{
  // movups dst, src : REX 0F 28 /r with mod=3. Unlike GP 89 /r, 0F 28 stores
  // the DESTINATION in the reg field and the SOURCE in r/m: reg=dst,
  // rm=src. REX.R (0x04) extends reg (dst); REX.B (0x01) extends rm (src).
  // Base REX is 0x40 (no W); 0x44 would force REX.R on every move.
  const auto rex = static_cast<std::uint8_t>(0x40 | ((dst >= 8) ? 0x04U : 0U) |
                                             ((src >= 8) ? 0x01U : 0U));
  w.u8(rex);
  w.u8(0x0F);
  w.u8(0x28);
  w.u8(static_cast<std::uint8_t>(0xC0 | ((dst & 7U) << 3U) | (src & 7U)));
}

// (call rax is emitted inline in BuildOwnedDetourStub.)

auto EmitMovRegToStack(StubWriter& w, std::uint8_t reg, std::uint64_t disp)
    -> void
{
  // mov [rsp+disp], reg : 4x 89 /r with mod=01 disp8, or mod=10 disp32.
  // REX.R (0x04) extends the reg field (the source register).
  w.u8(static_cast<std::uint8_t>(0x48 | ((reg >= 8) ? 0x04U : 0U)));
  w.u8(0x89);
  if (disp < 128U)
  {
    w.u8(static_cast<std::uint8_t>(0x44 | ((reg & 7U) << 3U)));
    w.u8(0x24);
    w.u8(static_cast<std::uint8_t>(disp));
  }
  else
  {
    w.u8(static_cast<std::uint8_t>(0x84 | ((reg & 7U) << 3U)));
    w.u8(0x24);
    w.u32(static_cast<std::uint32_t>(disp));
  }
}

auto EmitMovStackToReg(StubWriter& w, std::uint8_t reg, std::uint64_t disp)
    -> void
{
  // mov reg, [rsp+disp] : 4x 8B /r with SIB 24. REX.R (0x04) extends the
  // reg field (the destination register).
  w.u8(static_cast<std::uint8_t>(0x48 | ((reg >= 8) ? 0x04U : 0U)));
  w.u8(0x8B);
  if (disp < 128U)
  {
    w.u8(static_cast<std::uint8_t>(0x44 | ((reg & 7U) << 3U)));
    w.u8(0x24);
    w.u8(static_cast<std::uint8_t>(disp));
  }
  else
  {
    w.u8(static_cast<std::uint8_t>(0x84 | ((reg & 7U) << 3U)));
    w.u8(0x24);
    w.u32(static_cast<std::uint32_t>(disp));
  }
}

// Builds the Stage 9 register-context detour (ADR-0016).
//
// Frame discipline: the detour is entered with the exact pre-call state the
// original function would have seen (rsp = entry_rsp, 8 mod 16; the only
// incoming transfer is the patch's jmp, which pushes nothing). The detour
// (1) sub rsp, FRAME (FRAME = sizeof(X64SavedContext), rounded up to 16);
// (2) records the incoming rsp (= rsp + FRAME) as the saved rsp slot and the
// hook site as rip; (3) `lock inc [r10]` on the bundle's inflight counter
// (r10 = bundle pointer, loaded before the sub, preserved across the call in
// its callee-saved... r10 is caller-saved, so the thunk's frame is free to
// clobber it — the guard decrements inflight through the *stored* bundle
// pointer argument, not r10, so nothing here needs r10 after the inc);
// (4) saves all 16 GPRs, rflags (pushfq/pop), and xmm0..xmm5 into the frame
// at their canonical offsets; (5) `call rax` = thunk(bundle, &context) —
// rcx = bundle, rdx = context (rsp+0 at the call, i.e. &context); the
// sub keeps `call` ABI-aligned (entry rsp 8 mod 16, FRAME multiple of 16,
// so callee rsp = entry - FRAME - 8 = 0 mod 16 as required); (6) restores
// xmm0..5, rflags, and all GPRs except rsp; (7) restores rsp from the saved
// slot (== entry_rsp); (8) `jmp [rip+0]` to the trampoline entry (inline
// absolute address — deliberately not the continuation: the restored
// registers, including mutated ones, must be live when the displaced block
// executes). The thunk decrements inflight before returning.
auto BuildRegisterDetourStub(MemoryOperations& memory,
                             std::uint64_t target_address,
                             const HookBuildRequest& request,
                             std::uintptr_t trampoline_entry)
    -> Result<std::pair<Allocation, std::uintptr_t>>
{
  if (request.register_bundle == nullptr || request.callback_address == 0 ||
      trampoline_entry == 0)
  {
    return Fail(ErrorCode::RelocationFailed,
                "register detour requires bundle, thunk and trampoline");
  }

  constexpr std::size_t kContextSize = sizeof(X64SavedContext);
  static_assert(
      kContextSize % 16 == 0,
      "saved-context frame must be a multiple of 16 bytes (ADR-0016)");
  // Win64 shadow space: the thunk may spill rcx/rdx/r8/r9 into the 32 bytes
  // above its entry rsp. Reserve that region below the context so callee
  // spills can never overwrite saved slots (the context sits at rsp+40:
  // 8 bytes alignment padding + 32 bytes shadow space). The frame total
  // (40 + context, context ≣ 0 mod 16) is ≣ 8 mod 16, so after `sub rsp`
  // the detour's rsp is 0 mod 16 and the `call` leaves the thunk entered
  // with rsp ≡ 8 mod 16 — the Win64 ABI alignment the callee expects.
  constexpr std::uint64_t kShadow = 32;
  constexpr std::uint64_t kAlignPad = 8;
  constexpr std::uint64_t kCtxOff = kAlignPad + kShadow;  // 40
  constexpr std::uint64_t kFrame = kCtxOff + kContextSize;
  static_assert(kFrame % 16 == 8, "detour frame must be 8 mod 16 (ADR-0016)");
  constexpr std::uint64_t kGprBase = kCtxOff + offsetof(X64SavedContext, gprs);
  constexpr std::uint64_t kRflagsOff = kCtxOff + kRflagsOffset;
  constexpr std::uint64_t kRipOff = kCtxOff + kRipOffset;
  constexpr std::uint64_t kXmmBase = kCtxOff + kXmmBaseOffset;

  constexpr std::uint8_t kRax = 0;
  constexpr std::uint8_t kRc = 1;
  constexpr std::uint8_t kRdx = 2;
  constexpr std::uint8_t kR11 = 11;
  constexpr std::uint8_t kRsp = 4;

  std::vector<std::byte> code;
  code.reserve(1024);
  StubWriter w{code};

  // Emission order (single pass; no fixups):
  //   r10 = bundle; lock inc [r10]; sub rsp, FRAME; save rip/rsp/GPRs/rflags/
  //   xmm into the frame; call thunk; restore xmm/rflags/GPRs; restore rsp
  //   from its slot; restore rax through r11; jmp [rip+0] -> trampoline.
  //
  // rax is saved into its slot before any scratch use, and every source value
  // is read before it is overwritten. The `mov [rsp+disp], reg` forms used
  // here (StubWriter helpers) address the post-sub frame, so the pre-sub
  // rax save targets [entry_rsp - FRAME + slot] only after the sub — rax must
  // therefore be saved AFTER the sub but BEFORE the imm64/lea scratch loads.
  // The sequence below does exactly that; nothing before the sub touches rax.
  // Save the ORIGINAL r10 first (slot 10) — the prelude loads r10 with the
  // bundle pointer, and nothing may overwrite the slot-10 save afterwards.
  // (The entry rsp has not been adjusted yet, so the slot is addressed at
  // the frame-relative displacement: -FRAME + kGprBase + 10*8 by the time
  // rsp is adjusted. Simplest correct order: adjust rsp first, then save
  // everything uniformly. The bundle pointer goes to r11 — a register the
  // saves below preserve through their slots — and the thunk-argument setup
  // moves r11 -> rcx.)
  EmitMovRegImm64(w, kR11,
                  reinterpret_cast<std::uint64_t>(request.register_bundle));
  w.u8(0xF0);
  w.u8(0x41);
  w.u8(0xFF);  // lock inc dword [r11]: F0 41 FF 03 (rm=3 -> r11)
  w.u8(0x03);
  // sub rsp, FRAME (after the inc so r11 was loaded pre-sub; r11 survives).
  w.u8(0x48);
  w.u8(0x81);
  w.u8(0xEC);
  w.u32(static_cast<std::uint32_t>(kFrame));
  // Save rax into its slot before any scratch load clobbers it.
  EmitMovRegToStack(w, kRax, kGprBase + 0);
  // rip slot.
  EmitMovRegImm64(w, kRax, target_address);
  EmitMovRegToStack(w, kRax, kRipOff);
  // rsp slot: lea rax, [rsp+FRAME] (the pre-sub entry rsp).
  w.u8(0x48);
  w.u8(0x8D);
  w.u8(0x84);
  w.u8(0x24);
  w.u32(static_cast<std::uint32_t>(kFrame));
  EmitMovRegToStack(w, kRax, kGprBase + (kRspIndex * 8ULL));
  // Remaining GPRs 1..15 except rsp. NOTE: r11's slot now holds the bundle
  // pointer (loaded above); the restore loop reloads r11 from the slot, so
  // the *thunk setup* must copy r11 -> rcx BEFORE the restore loop runs —
  // it does (the call sequence above). The original r11 incoming value is
  // overwritten in the slot: r11 is caller-saved scratch, and the Stage 6
  // shim already clobbers it the same way. Documented in ADR-0016.
  for (std::uint8_t reg = 1; reg < 16; ++reg)
  {
    if (reg == kRsp) { continue; }
    EmitMovRegToStack(w, reg,
                      kGprBase + (static_cast<std::uint64_t>(reg) * 8ULL));
  }
  // rflags: pushfq ; pop rax ; mov [rsp+kRflagsOff], rax.
  w.u8(0x9C);  // pushfq
  w.u8(0x58);  // pop rax
  EmitMovRegToStack(w, kRax, kRflagsOff);
  // xmm0..xmm5: movups [rsp+disp], xmmI. Encoding: [REX] 0F 11 /r,
  // mod=10 (disp32), reg=xmmI, rm=100 (SIB follows), SIB=0x24 ([rsp]).
  // xmm6+ would need REX.R; I < 6 here by construction.
  for (std::uint8_t i = 0; i < 6; ++i)
  {
    if (i >= 8) { w.u8(0x44); }
    w.u8(0x0F);
    w.u8(0x11);
    w.u8(static_cast<std::uint8_t>(0x84 | ((i & 7U) << 3U)));
    w.u8(0x24);
    w.u32(static_cast<std::uint32_t>(kXmmBase +
                                     (static_cast<std::uint64_t>(i) * 16ULL)));
  }

  // Call thunk(bundle, context): rcx = bundle (=r11, preserved above),
  // rdx = rsp + kCtxOff (&context — the context starts above the reserved
  // alignment padding + shadow space). Arguments are (dst, src) pairs:
  // bundle rides in r11 to rcx.  //
  // NOLINT(readability-suspicious-call-argument)
  EmitMovRegReg(w, kRc, kR11);  // NOLINT(readability-suspicious-call-argument)
  EmitMovRegReg(w, kRdx, kRsp);
  w.u8(0x48);  // add rdx, kCtxOff: 48 83 C2 28
  w.u8(0x83);
  w.u8(0xC2);
  w.u8(static_cast<std::uint8_t>(kCtxOff));
  EmitMovRegImm64(w, kRax, request.callback_address);
  // call rax: FF D0 (the `mov rax, imm64` above used kRax=0.)
  w.u8(0xFF);
  w.u8(0xD0);
  // (inflight-- happens in the thunk's DispatchGuard.)

  // Restore xmm0..xmm5: movups xmmI, [rsp+disp]  (0F 10 /r mod=10 SIB 24).
  for (std::uint8_t i = 0; i < 6; ++i)
  {
    if (i >= 8) { w.u8(0x44); }
    w.u8(0x0F);
    w.u8(0x10);
    w.u8(static_cast<std::uint8_t>(0x84 | ((i & 7U) << 3U)));
    w.u8(0x24);
    w.u32(static_cast<std::uint32_t>(kXmmBase +
                                     (static_cast<std::uint64_t>(i) * 16ULL)));
  }

  // Restore rflags: mov rax, [rsp+kRflagsOff]; push rax; popfq.
  EmitMovStackToReg(w, kRax, kRflagsOff);
  w.u8(0x50);  // push rax
  w.u8(0x9D);  // popfq

  // Restore GPRs 1..15 except rsp (rsp restored last, from its slot).
  for (std::uint8_t reg = 1; reg < 16; ++reg)
  {
    if (reg == kRsp) { continue; }
    EmitMovStackToReg(w, reg,
                      kGprBase + (static_cast<std::uint64_t>(reg) * 8ULL));
  }
  (void)kR11;

  // Restore rax and r11 from their slots BEFORE rsp is restored (the frame
  // is addressed through the not-yet-restored rsp), then restore rsp itself:
  // mov rsp, [rsp+rsp_slot_disp] reads the slot before rsp changes (single
  // instruction), so rsp := entry_rsp exactly.
  // mov rax, [rsp+kGprBase]: 48 8B 84 24 disp32 (reg=0).
  w.u8(0x48);
  w.u8(0x8B);
  w.u8(0x84);
  w.u8(0x24);
  w.u32(static_cast<std::uint32_t>(kGprBase + 0ULL));
  // mov rsp, [rsp+rsp_slot_disp]: 48 8B A4 24 disp32 (reg=4=rsp).
  w.u8(0x48);
  w.u8(0x8B);
  w.u8(0xA4);
  w.u8(0x24);
  w.u32(static_cast<std::uint32_t>(kGprBase + (kRspIndex * 8ULL)));

  // jmp [rip+0] ; .quad trampoline_entry  (FF 25 00 00 00 00 <imm64>)
  w.u8(0xFF);
  w.u8(0x25);
  w.u32(0);
  const std::uint64_t tramp = trampoline_entry;
  w.u64(tramp);

  auto allocated = AllocateStub(memory, target_address, code.size());
  if (!allocated) { return std::unexpected(allocated.error()); }
  auto allocation = std::move(allocated->first);
  if (auto written = WriteStubBytes(memory, allocation, code); !written)
  {
    return std::unexpected(written.error());
  }
  return std::pair<Allocation, std::uintptr_t>{std::move(allocation),
                                               allocated->second};
}
auto BuildOwnedDetourStub(MemoryOperations& memory,
                          std::uint64_t target_address,
                          const HookBuildRequest& request,
                          std::uintptr_t trampoline_entry)
    -> Result<std::pair<Allocation, std::uintptr_t>>
{
  if (request.owned_bundle == nullptr || request.callback_address == 0 ||
      trampoline_entry == 0)
  {
    return Fail(ErrorCode::RelocationFailed,
                "owned detour requires bundle, thunk and trampoline");
  }

  constexpr std::uint8_t kRc = 1;
  constexpr std::uint8_t kRdx = 2;
  constexpr std::uint8_t kR8 = 8;
  constexpr std::uint8_t kR9 = 9;
  constexpr std::uint8_t kR10 = 10;
  constexpr std::uint8_t kR11 = 11;
  constexpr std::uint8_t kRax = 0;

  const std::array<std::uint8_t, 4> gp_regs = {kRc, kRdx, kR8, kR9};
  const int argc = request.argument_count;

  // Windows x64 mapping. At stub entry rsp points at the caller return
  // address; original a4.. sit at [rsp+40], [rsp+48], ... (past caller's
  // 32-byte shadow space). Thunk call: (bundle, a0, a1, ...): bundle takes
  // rcx, original a0/a1/a2 land in rdx/r8/r9, a3+ go on the thunk stack.
  //
  // Frame (single sub, no push -- a push would corrupt the return address
  // the epilogue `ret` pops). The shim frame must hold a 32-byte shadow
  // space for the thunk call plus one 8-byte slot per thunk stack argument
  // (original a3..). Sizing F = 40 + 8*max(0, argc-3), rounded up to 16,
  // keeps every slot strictly below the caller return-address cell at
  // entry_rsp (writing there would make the epilogue `ret` jump into the
  // argument value). Entry rsp == 8 (mod 16); any multiple-of-16 sub keeps
  // `call rax` ABI-aligned into the thunk. Shim-frame offsets from shim
  // rsp S (post-sub; entry_rsp = S+F; callee_rsp = S-8):
  //   thunk stack slot for a_k (k>=3): [callee_rsp+40+(k-3)*8] = [S+32+(k-3)*8]
  //   original a_k (k>=4): [entry_rsp+40+(k-4)*8] = [S+F+40+(k-4)*8]
  const int stack_slots = std::max(0, argc - 3);
  const auto frame_size = static_cast<std::uint64_t>(
      static_cast<std::uint64_t>((40 + (stack_slots * 8)) + 15) / 16U * 16U);
  const auto thunk_stack_disp = [](int k) -> std::uint64_t
  { return 32ULL + static_cast<std::uint64_t>((k - 3) * 8); };
  const auto original_stack_disp = [frame_size](int k) -> std::uint64_t
  { return frame_size + 40ULL + static_cast<std::uint64_t>((k - 4) * 8); };

  std::vector<std::byte> code;
  code.reserve(512);
  StubWriter w{code};

  // Bundle -> r10; original a0 -> r11 (survives the whole rotation).
  EmitMovRegImm64(w, kR10,
                  reinterpret_cast<std::uint64_t>(request.owned_bundle));
  EmitMovRegReg(w, kR11, kRc);

  // Frame: single sub (see mapping note above). No push: the epilogue
  // `ret` must pop the ORIGINAL caller return address.
  w.u8(0x48);
  w.u8(0x83);
  w.u8(0xEC);
  w.u8(static_cast<std::uint8_t>(frame_size));
  (void)trampoline_entry;

  w.u8(0xF0);
  w.u8(0x41);
  w.u8(0xFF);
  w.u8(0x02);  // lock inc dword [r10]

  // Spill original a3 (now thunk stack slot 0) before rotation clobbers r9.
  if (argc >= 4)
  {
    EmitMovRegReg(w, kRax, kR9);
    EmitMovRegToStack(w, kRax, thunk_stack_disp(3));
  }

  // GP rotation (descending shift, sources stay intact): thunk GP slot i
  // (1-based: bundle=0) receives original a_{i-1}, which still sits in
  // gp_regs[i-1]. Runs i = min(argc,3) .. 1 so a1 lands in r8, a2 in r9;
  // a3 was spilled to the stack above. rcx is overwritten with the bundle
  // only after the loop (sources read original rcx first).
  for (int i = std::min(argc, 3); i >= 1; --i)
  {
    EmitMovRegReg(w, gp_regs[i], gp_regs[i - 1]);
  }
  // NOLINTNEXTLINE(readability-suspicious-call-argument)
  EmitMovRegReg(w, kRc /*dst: rcx*/, kR10 /*src: bundle ptr*/);

  // Stack arguments a4.., descending so sources stay intact.
  for (int k = argc - 1; k >= 4; --k)
  {
    EmitMovStackToReg(w, kR11, original_stack_disp(k));
    EmitMovRegToStack(w, kR11, thunk_stack_disp(k));
  }

  // XMM rotation for FP arguments among the first four, descending.
  // Thunk xmm slot i (i>=1) receives original a_{i-1}: shift while the
  // FP class of a_{i-1} (mask bit i-1) is set. Lower slots first read as
  // sources before being overwritten, in descending order.
  for (int i = std::min(argc, 4); i >= 1; --i)
  {
    if (((request.argument_class_mask >> static_cast<unsigned>(i - 1)) & 1U) ==
        0U)
    {
      continue;
    }
    EmitMovXmmReg(w, static_cast<std::uint8_t>(i),
                  static_cast<std::uint8_t>(i - 1));
  }

  // Call thunk(bundle, args...); guard decrements inflight; restore; ret.
  EmitMovRegImm64(w, kRax, request.callback_address);
  w.u8(0xFF);
  w.u8(0xD0);
  // inflight-- happens exactly once, in the thunk's DispatchGuard
  // destructor (Hook.hpp). No lock dec here: that would double-decrement.
  w.u8(0x48);
  w.u8(0x83);
  w.u8(0xC4);
  w.u8(static_cast<std::uint8_t>(frame_size));
  w.u8(0xC3);

  auto allocated = AllocateStub(memory, target_address, code.size());
  if (!allocated) { return std::unexpected(allocated.error()); }
  auto allocation = std::move(allocated->first);
  if (auto written = WriteStubBytes(memory, allocation, code); !written)
  {
    return std::unexpected(written.error());
  }
  return std::pair<Allocation, std::uintptr_t>{std::move(allocation),
                                               allocated->second};
}

auto RetargetPlanToStub(PatchPlan& plan, std::uintptr_t stub_address)
    -> Result<void>
{
  if (stub_address == 0)
  {
    return Fail(ErrorCode::RelocationFailed, "detour stub address is zero");
  }
  const auto stub = static_cast<std::uint64_t>(stub_address);
  // ADR-0013: page-trap plans patch at the entry exactly like coldpatch;
  // both retarget the entry jump. (The former patch-above branch -- jump
  // in the padding slot + EB F9 entry -- was removed with the strategy.)
  const auto jump_from_end = plan.target_address + kColdPatchJumpSize;
  if (!FitsRel32(jump_from_end, stub))
  {
    return Fail(ErrorCode::RelocationOutOfRange,
                "detour stub is not reachable by a rel32 patch jump");
  }
  // FitsRel32 already proved the displacement fits int32; copy only the
  // 4 displacement bytes of the 5-byte jump (beyond the 0xE9 opcode).
  const auto displacement = static_cast<std::int32_t>(stub - jump_from_end);
  plan.replacement_bytes.assign(kColdPatchJumpSize, std::byte{0});
  plan.replacement_bytes[0] = std::byte{0xE9};
  std::memcpy(plan.replacement_bytes.data() + 1, &displacement,
              sizeof(displacement));
  plan.trampoline_address = stub;
  return Ok();
}

// Builds a Stage 8 generated-code detour (ADR-0015): two-pass emission
// through CodeBuilder (an AsmJit assembler), allocation near the target
// sized by the sizing pass, re-emission against the allocation address,
// CFG structural validation of the final stream, then publication. The
// trampoline is created separately by the caller and retained for
// emit_call_original / GetOriginal; generated bytes never replace it. Any
// failure here leaves the target untouched (build is atomic).
auto BuildGeneratedCodeDetour(MemoryOperations& memory,
                              InstructionDecoder& decoder,
                              std::uint64_t target_address,
                              const Trampoline& trampoline,
                              const HookBuildRequest& request)
    -> Result<std::pair<Allocation, std::uintptr_t>>
{
  const bool unsafe_mode = request.safety == SafetyMode::Unsafe;
  const std::uint64_t continuation_address = trampoline.continuation_address();
  // Synthetic sizing base near (but not equal to) the continuation: AsmJit
  // picks jmp/call encoding widths from the base-to-target distance; this
  // base keeps both passes choosing identical widths (ADR-0015 §2.3,
  // carried by ADR-0015 §3).
  const std::uint64_t sizing_base = continuation_address + 0x10000ULL;

  std::vector<std::byte> image;
  detail::CodePassResult pass_result{};

  auto run_pass = [&](std::uint64_t base) -> Result<void>
  {
    CodeBuilderContext context{};
    context.base_address = base;
    context.target_address = target_address;
    context.continuation_address = continuation_address;
    context.trampoline_entry = trampoline.address();
    context.displaced_source = trampoline.displaced_bytes();
    context.unsafe_mode = unsafe_mode;

    // NOLINTNEXTLINE(modernize-use-designated-initializers)
    if (auto run = detail::RunCodeBuilderPass(
            context, base, request.code_callback_storage,
            request.invoke_code_callback, image, pass_result);
        !run)
    {
      return std::unexpected(run.error());
    }
    return Ok();
  };

  if (auto sized = run_pass(sizing_base); !sized)
  {
    return std::unexpected(sized.error());
  }
  const std::size_t image_size = image.size();
  if (image_size == 0)
  {
    return Fail(ErrorCode::CodeMissingContinuation,
                "generated code hook produced no code");
  }
  const std::size_t sizing_code_size = pass_result.code_size;

  // Allocate near the target so the entry rel32 jump reaches the body and
  // jmp/call-to-original rel32 encodings reach the continuation.
  auto allocated = AllocateStub(memory, target_address, image_size);
  if (!allocated) { return std::unexpected(allocated.error()); }

  // Final pass against the real allocation address.
  Allocation allocation = std::move(allocated->first);
  const std::uintptr_t detour_address = allocated->second;
  if (auto final = run_pass(detour_address); !final)
  {
    return std::unexpected(final.error());
  }
  if (image.size() != image_size || pass_result.code_size != sizing_code_size)
  {
    return Fail(ErrorCode::CodeValidationFailed,
                "generated code size changed between emission passes");
  }

  const std::span<const std::byte> code_region{image.data(),
                                               pass_result.code_size};
  const std::span<const std::byte> full_image{image.data(), image.size()};

  // Validate the final stream before publication (ADR-0004 §E; ADR-0015).
  auto validated = ValidateCodeHookBuffer(
      decoder, CodeHookValidationRequest{
                   .code = code_region,
                   .image = full_image,
                   .base_address = detour_address,
                   .target_address = target_address,
                   .displaced_source = trampoline.displaced_bytes(),
                   .unsafe_mode = unsafe_mode});
  if (!validated) { return std::unexpected(validated.error()); }

  if (auto written = WriteStubBytes(memory, allocation, full_image); !written)
  {
    return std::unexpected(written.error());
  }
  return std::pair<Allocation, std::uintptr_t>{std::move(allocation),
                                               detour_address};
}

auto LifecycleErrorFor(const HookEntry* entry) noexcept -> Error
{
  if (entry == nullptr)
  {
    return Error{ErrorCode::HookNotFound, "no hook is registered for the id"};
  }
  return Error{ErrorCode::HookInvalid,
               "hook is quarantined after an indeterminate outcome"};
}

// Runs the disable transaction for an enabled entry. Caller holds the
// registry lock. On a committed unpatch the entry is Prepared (the sink
// runs in the transaction's Publish step); a verified rollback leaves it
// Enabled with the caller's error; an indeterminate outcome quarantines.
auto DisableLocked(HookEntry& entry, MemoryOperations& memory,
                   ThreadCoordinator& coordinator) -> Result<void>
{
  const PublicationSink unpublish = [&]() -> Result<void>
  {
    entry.state = HookEntry::State::Prepared;
    return Ok();
  };
  auto result =
      ExecuteDisableTransaction(memory, &coordinator, entry.plan, unpublish);
  if (!result) { return std::unexpected(result.error()); }
  if (result->outcome == PatchOutcome::Committed)
  {
    // Disable success is reported with the RolledBack terminal phase and
    // an empty error (PatchTransaction.cpp). Committed cannot occur for a
    // disable, but treat it as success defensively.
    return Ok();
  }
  if (result->outcome == PatchOutcome::Indeterminate)
  {
    entry.state = HookEntry::State::Quarantined;
    return std::unexpected(result->error);
  }
  // RolledBack: either a committed unpatch (empty error) or a genuine
  // rollback that restored the patched bytes (error set, still Enabled).
  if (result->error.IsOk())
  {
    entry.state = HookEntry::State::Prepared;
    return Ok();
  }
  return std::unexpected(result->error);
}

}  // namespace

struct HookRegistry::Impl
{
  std::mutex mutex;
  // Sorted by HookId for deterministic batch order (ADR-0012 §4).
  std::vector<HookEntry> entries;

  std::unique_ptr<MemoryOperations> memory_override;
  std::unique_ptr<InstructionDecoder> decoder_override;
  std::unique_ptr<ThreadCoordinator> coordinator_override;

  [[nodiscard]] auto Find(HookId id) -> HookEntry*
  {
    for (auto& entry : entries)
    {
      if (entry.id == id) { return &entry; }
    }
    return nullptr;
  }

  [[nodiscard]] auto Find(HookId id) const -> const HookEntry*
  {
    for (const auto& entry : entries)
    {
      if (entry.id == id) { return &entry; }
    }
    return nullptr;
  }

  auto Erase(HookId id) -> void
  {
    std::erase_if(entries, [id](const HookEntry& entry) -> bool
                  { return entry.id == id; });
  }

  auto Memory() -> MemoryOperations&
  {
    if (memory_override == nullptr)
    {
      memory_override = CreatePlatformMemoryOperations();
    }
    return *memory_override;
  }

  auto Decoder() -> Result<InstructionDecoder*>
  {
    if (decoder_override == nullptr)
    {
      auto created = CreatePlatformInstructionDecoder();
      if (!created) { return std::unexpected(created.error()); }
      decoder_override = std::move(*created);
    }
    return decoder_override.get();
  }

  auto Coordinator() -> ThreadCoordinator&
  {
    if (coordinator_override == nullptr)
    {
      coordinator_override = CreatePlatformThreadCoordinator();
    }
    return *coordinator_override;
  }

  auto Build(const HookBuildRequest& request) -> Result<HookId>
  {
    if (!HasCapability(Capability::FunctionHook))
    {
      return Fail(ErrorCode::UnsupportedCapability,
                  "function hooking is not available in this configuration");
    }
    if (request.dispatch_kind == HookDispatchKind::GeneratedCode)
    {
      if (!HasCapability(Capability::GeneratedCode))
      {
        return Fail(ErrorCode::UnsupportedCapability,
                    "generated code hooks are not available in this "
                    "configuration");
      }
      if (request.code_callback_storage == nullptr ||
          request.invoke_code_callback == nullptr)
      {
        return Fail(ErrorCode::NotConfigured,
                    "code hook callback has not been configured");
      }
      // Generated code is the one Safe path that also admits the explicit
      // Unsafe opt-in (PRD §6.5 example shape, ADR-0015 §3): Unsafe changes
      // only validation strictness, never the transaction guarantees.
    }
    else if (request.dispatch_kind == HookDispatchKind::RegisterContext)
    {
      if (!HasCapability(Capability::RegisterContext))
      {
        return Fail(ErrorCode::RegisterContextUnsupported,
                    "register hooks are not available in this configuration");
      }
      if (request.register_bundle == nullptr ||
          request.destroy_register_bundle == nullptr)
      {
        return Fail(ErrorCode::RegisterHookInvalidParameter,
                    "register hook bundle has not been configured");
      }
      if (request.safety == SafetyMode::Unsafe)
      {
        return Fail(ErrorCode::RegisterContextUnsupported,
                    "unsafe mode is not supported for register hooks in "
                    "this stage");
      }
    }
    else if (request.safety == SafetyMode::Unsafe)
    {
      return Fail(ErrorCode::UnsupportedCapability,
                  "unsafe mode is not part of the stage 5 documented subset");
    }
    if (request.patch == PatchKind::PageTrap &&
        !HasCapability(Capability::PageTrapPatching))
    {
      return Fail(ErrorCode::PatchLayoutNotHotpatchable,
                  "page-trap patching is not available in this "
                  "configuration (execution gate not yet proven, "
                  "ADR-0013 §7.4)");
    }
    if (request.redirect != RedirectKind::InlineJump)
    {
      return Fail(ErrorCode::PatchStrategyUnavailable,
                  "unsupported redirect strategy in this stage");
    }
    if (request.target_address == 0)
    {
      return Fail(ErrorCode::SourceNull, "hook source address is required");
    }
    if (request.dispatch_kind != HookDispatchKind::GeneratedCode &&
        request.callback_address == 0)
    {
      return Fail(ErrorCode::NotConfigured,
                  "hook target callback has not been configured");
    }

    const auto id = static_cast<HookId>(request.target_address);

    // Atomic reservation (ADR-0012 §3.1): exactly one build wins per address
    // per runtime instance, even while the winner is only prepared/disabled.
    if (Find(id) != nullptr)
    {
      return Fail(ErrorCode::HookAlreadyExists,
                  "a hook already owns this target address in this runtime "
                  "instance");
    }

    auto& memory = Memory();
    auto decoder = Decoder();
    if (!decoder) { return std::unexpected(decoder.error()); }
    // Decoder() returns an InstructionDecoder* (Result<T&> is illegal);
    // dereference it once for the backend factories below.
    InstructionDecoder& decoder_ref = **decoder;

    auto trampoline = CreatePlatformTrampoline(
        decoder_ref, memory,
        TrampolineRequest{.target_address = request.target_address,
                          .minimum_displaced_size = kColdPatchJumpSize});
    if (!trampoline) { return std::unexpected(trampoline.error()); }

    Result<std::pair<Allocation, std::uintptr_t>> stub =
        Fail(ErrorCode::PatchStrategyUnavailable, "unsupported dispatch kind");
    if (request.dispatch_kind == HookDispatchKind::GeneratedCode)
    {
      stub = BuildGeneratedCodeDetour(
          memory, decoder_ref, request.target_address, *trampoline, request);
    }
    else if (request.dispatch_kind == HookDispatchKind::Owned)
    {
      stub = BuildOwnedDetourStub(memory, request.target_address, request,
                                  trampoline->address());
    }
    else if (request.dispatch_kind == HookDispatchKind::RegisterContext)
    {
      stub = BuildRegisterDetourStub(memory, request.target_address, request,
                                     trampoline->address());
    }
    else
    {
      stub = BuildDetourStub(memory, request.target_address,
                             request.callback_address);
    }
    if (!stub) { return std::unexpected(stub.error()); }

    auto plan =
        request.patch == PatchKind::PageTrap
            ? BuildPageTrapPlan(decoder_ref, memory, request.target_address,
                                kColdPatchJumpSize, *trampoline)
            : BuildColdPatchPlan(decoder_ref, memory, request.target_address,
                                 kColdPatchJumpSize, *trampoline,
                                 PatchStrategy::ColdPatch);
    if (!plan) { return std::unexpected(plan.error()); }
    if (auto retargeted = RetargetPlanToStub(*plan, stub->second); !retargeted)
    {
      return std::unexpected(retargeted.error());
    }

    HookEntry entry;
    entry.id = id;
    entry.state = HookEntry::State::Prepared;
    entry.trampoline.emplace(std::move(*trampoline));
    entry.detour_allocation.emplace(std::move(stub->first));
    entry.detour_address = stub->second;
    entry.plan = std::move(*plan);
    entry.callable_storage = request.callable_storage;
    entry.destroy_callable_storage = request.destroy_callable_storage;
    if (request.owned_bundle != nullptr)
    {
      auto* bundle = static_cast<OwnedHookBundleBase*>(request.owned_bundle);
      bundle->control.trampoline_entry =
          entry.trampoline.has_value() ? entry.trampoline->address() : 0;
      bundle->control.hook_id = id;
    }
    if (request.register_bundle != nullptr)
    {
      auto* bundle =
          static_cast<RegisterHookBundleBase*>(request.register_bundle);
      bundle->control.trampoline_entry =
          entry.trampoline.has_value() ? entry.trampoline->address() : 0;
      bundle->control.hook_id = id;
    }
    entry.owned_bundle = request.owned_bundle;
    entry.destroy_owned_bundle = request.destroy_owned_bundle;
    entry.is_code_hook =
        request.dispatch_kind == HookDispatchKind::GeneratedCode;
    entry.code_callback_storage = request.code_callback_storage;
    entry.destroy_code_callback_storage = request.destroy_code_callback_storage;
    entry.is_register_hook =
        request.dispatch_kind == HookDispatchKind::RegisterContext;
    entry.register_bundle = request.register_bundle;
    entry.destroy_register_bundle = request.destroy_register_bundle;

    // Insert sorted by id so batch order is deterministic (the range
    // projection is HookEntry::id, since entries are keyed by it).
    const auto position =
        std::ranges::lower_bound(entries, id, {}, &HookEntry::id);
    entries.insert(position, std::move(entry));
    return id;
  }

  auto Enable(HookId id) -> Result<void>
  {
    if (id == kInvalidHookId)
    {
      return Fail(ErrorCode::HookInvalid, "hook id is invalid");
    }
    auto* entry = Find(id);
    if (entry == nullptr || entry->state == HookEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }
    if (entry->state == HookEntry::State::Enabled)
    {
      return Fail(ErrorCode::HookAlreadyEnabled, "hook is already enabled");
    }

    const PublicationSink publish = [&]() -> Result<void>
    {
      entry->state = HookEntry::State::Enabled;
      return Ok();
    };
    const TransactionRequest request{
        .plan = entry->plan, .publish = publish, .controls = {}};
    auto result = ExecutePatchTransaction(Memory(), &Coordinator(), request);
    if (!result) { return std::unexpected(result.error()); }

    if (result->outcome == PatchOutcome::Committed) { return Ok(); }
    if (result->outcome == PatchOutcome::Indeterminate)
    {
      entry->state = HookEntry::State::Quarantined;
      return std::unexpected(result->error);
    }
    // Verified rollback: release the reservation; the caller must rebuild.
    void* const storage = entry->callable_storage;
    auto* const deleter = entry->destroy_callable_storage;
    void* const bundle = entry->owned_bundle;
    auto* const bundle_deleter = entry->destroy_owned_bundle;
    void* const code_storage = entry->code_callback_storage;
    auto* const code_deleter = entry->destroy_code_callback_storage;
    void* const register_bundle = entry->register_bundle;
    auto* const register_deleter = entry->destroy_register_bundle;
    Erase(id);
    if (deleter != nullptr) { deleter(storage); }
    if (bundle_deleter != nullptr) { bundle_deleter(bundle); }
    if (code_deleter != nullptr) { code_deleter(code_storage); }
    if (register_deleter != nullptr) { register_deleter(register_bundle); }
    return std::unexpected(result->error);
  }

  auto Disable(HookId id) -> Result<void>
  {
    if (id == kInvalidHookId)
    {
      return Fail(ErrorCode::HookInvalid, "hook id is invalid");
    }
    auto* entry = Find(id);
    if (entry == nullptr || entry->state == HookEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }
    if (entry->state != HookEntry::State::Enabled)
    {
      return Fail(ErrorCode::HookNotEnabled, "hook is not enabled");
    }
    return DisableLocked(*entry, Memory(), Coordinator());
  }

  auto Remove(HookId id) -> Result<void>
  {
    if (id == kInvalidHookId)
    {
      return Fail(ErrorCode::HookInvalid, "hook id is invalid");
    }
    auto* entry = Find(id);
    if (entry == nullptr || entry->state == HookEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }

    if (entry->state == HookEntry::State::Enabled)
    {
      auto disabled = DisableLocked(*entry, Memory(), Coordinator());
      if (!disabled) { return disabled; }
      entry = Find(id);
      if (entry == nullptr)
      {
        return Fail(ErrorCode::HookNotFound, "hook vanished during removal");
      }
    }

    // Stage 6: an owned hook with dispatches still in flight cannot
    // reclaim its bundle or trampoline under the caller. Report deferred;
    // the caller retries RemoveHook after in-flight calls drain. (No
    // epilogue-driven removal: a patch transaction must never run on a
    // dispatching thread -- its return chain passes through the target.)
    if (entry->owned_bundle != nullptr)
    {
      auto* bundle = static_cast<OwnedHookBundleBase*>(entry->owned_bundle);
      if (bundle->control.inflight.load(std::memory_order_acquire) != 0)
      {
        return Fail(ErrorCode::ReclamationDeferred,
                    "callback still in flight; retry RemoveHook after "
                    "in-flight calls drain");
      }
    }
    if (entry->register_bundle != nullptr)
    {
      auto* bundle =
          static_cast<RegisterHookBundleBase*>(entry->register_bundle);
      if (bundle->control.inflight.load(std::memory_order_acquire) != 0)
      {
        return Fail(ErrorCode::ReclamationDeferred,
                    "register callback still in flight; retry RemoveHook "
                    "after in-flight calls drain");
      }
    }

    // Unpatched (or never patched). Reclamation safety (ADR-0008): coordinate
    // the trampoline range -- and, for Stage 8 generated-code hooks, the
    // detour allocation range as well -- so no thread can still be inside
    // either. A refusal (a suspended thread's IP lies in a range) defers
    // reclamation; the entry and its ownership remain and the ID is not
    // reusable.
    const InstructionRange trampoline_range{
        .begin = static_cast<std::uint64_t>(entry->entry_address()),
        .size = entry->trampoline.has_value() ? entry->trampoline->size()
                                              : std::size_t{0}};
    std::size_t detour_range_size = 0;
    if ((entry->is_code_hook || entry->is_register_hook) &&
        entry->detour_address != 0 && entry->detour_allocation.has_value())
    {
      detour_range_size = entry->detour_allocation->size();
    }
    const InstructionRange detour_range{
        .begin = static_cast<std::uint64_t>(entry->detour_address),
        .size = detour_range_size};
    if (trampoline_range.size != 0 || detour_range.size != 0)
    {
      std::array<InstructionRange, 2> ranges{trampoline_range, detour_range};
      std::size_t range_count = 0;
      if (trampoline_range.size != 0)
      {
        ranges[range_count++] = trampoline_range;
      }
      if (detour_range.size != 0) { ranges[range_count++] = detour_range; }
      auto session = Coordinator().BeginCoordination(
          std::span<const InstructionRange>(ranges.data(), range_count));
      if (!session)
      {
        return Fail(ErrorCode::ReclamationDeferred,
                    "trampoline may still be executing; reclamation deferred");
      }
      auto released = session->Release();
      if (!released)
      {
        return Fail(ErrorCode::ReclamationDeferred,
                    "could not prove trampoline quiescence; reclamation "
                    "deferred");
      }
    }

    void* const code_storage = entry->code_callback_storage;
    auto* const code_deleter = entry->destroy_code_callback_storage;
    void* const storage = entry->callable_storage;
    auto* const deleter = entry->destroy_callable_storage;
    void* const bundle = entry->owned_bundle;
    auto* const bundle_deleter = entry->destroy_owned_bundle;
    void* const register_bundle = entry->register_bundle;
    auto* const register_deleter = entry->destroy_register_bundle;
    Erase(id);
    if (deleter != nullptr) { deleter(storage); }
    if (bundle_deleter != nullptr) { bundle_deleter(bundle); }
    if (code_deleter != nullptr) { code_deleter(code_storage); }
    if (register_deleter != nullptr) { register_deleter(register_bundle); }
    return Ok();
  }

  auto EnableAll() -> Result<void>
  {
    std::vector<HookId> ids;
    ids.reserve(entries.size());
    for (const auto& entry : entries) { ids.push_back(entry.id); }

    std::optional<Error> first_error;
    for (const auto id : ids)
    {
      const auto* entry = Find(id);
      if (entry == nullptr) { continue; }
      if (entry->state == HookEntry::State::Enabled) { continue; }
      auto result = Enable(id);
      if (!result)
      {
        if (!first_error.has_value()) { first_error = result.error(); }
        if (result.error().IsIndeterminate()) { break; }
      }
    }
    if (first_error.has_value()) { return std::unexpected(*first_error); }
    return Ok();
  }

  auto DisableAll() -> Result<void>
  {
    std::vector<HookId> ids;
    ids.reserve(entries.size());
    for (const auto& entry : entries) { ids.push_back(entry.id); }

    std::optional<Error> first_error;
    for (const auto id : ids)
    {
      const auto* entry = Find(id);
      if (entry == nullptr) { continue; }
      if (entry->state != HookEntry::State::Enabled) { continue; }
      auto result = Disable(id);
      if (!result)
      {
        if (!first_error.has_value()) { first_error = result.error(); }
        if (result.error().IsIndeterminate()) { break; }
      }
    }
    if (first_error.has_value()) { return std::unexpected(*first_error); }
    return Ok();
  }

  [[nodiscard]] auto OriginalEntry(HookId id) const -> Result<std::uintptr_t>
  {
    if (id == kInvalidHookId)
    {
      return Fail(ErrorCode::HookInvalid, "hook id is invalid");
    }
    const auto* entry = Find(id);
    if (entry == nullptr || entry->state == HookEntry::State::Quarantined)
    {
      return std::unexpected(LifecycleErrorFor(entry));
    }
    const auto address = entry->entry_address();
    if (address == 0)
    {
      return Fail(ErrorCode::HookInvalid, "hook has no trampoline");
    }
    return address;
  }
};

namespace
{

template <typename Fn>
auto Guarded(Fn&& fn) -> decltype(fn())
{
  try
  {
    return fn();
  }
  catch (...)
  {
    // Vectors/interop can only throw on resource exhaustion. The public
    // lifecycle is noexcept by contract (PRD §8 table), so a caught failure
    // surfaces as a structured error instead of an escape -- never as a
    // silent success (mirrors MemoryOperations::ChangeProtection). The void
    // instantiation (ResetForTesting) has no error channel; the caught
    // failure there can only be an allocation failure while clearing, and
    // the entries are already gone or going.
    if constexpr (std::is_void_v<decltype(fn())>) { return; }
    else
    {
      return std::unexpected(
          Error{ErrorCode::InternalInvariantViolated,
                "registry operation could not allocate state"});
    }
  }
}

}  // namespace

HookRegistry::HookRegistry() : impl_(std::make_unique<Impl>()) {}

HookRegistry::~HookRegistry() = default;

auto Registry() noexcept -> HookRegistry&
{
  static HookRegistry registry;
  return registry;
}

void HookRegistry::SetBackendsForTesting(
    std::unique_ptr<MemoryOperations> memory,
    std::unique_ptr<InstructionDecoder> decoder,
    std::unique_ptr<ThreadCoordinator> coordinator) const
{
  const std::scoped_lock seam_lock(impl_->mutex);
  impl_->memory_override = std::move(memory);
  impl_->decoder_override = std::move(decoder);
  impl_->coordinator_override = std::move(coordinator);
}

void HookRegistry::ResetForTesting() const noexcept
{
  Guarded(
      [&]() -> void
      {
        const std::scoped_lock seam_lock(impl_->mutex);
        impl_->entries.clear();
        impl_->memory_override.reset();
        impl_->decoder_override.reset();
        impl_->coordinator_override.reset();
      });
}

auto HookRegistry::Build(const HookBuildRequest& request) const noexcept
    -> Result<HookId>
{
  return Guarded(
      [&]() -> Result<HookId>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Build(request);
      });
}

auto HookRegistry::Enable(HookId id) const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Enable(id);
      });
}

auto HookRegistry::Disable(HookId id) const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Disable(id);
      });
}

auto HookRegistry::Remove(HookId id) const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->Remove(id);
      });
}

auto HookRegistry::EnableAll() const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->EnableAll();
      });
}

auto HookRegistry::DisableAll() const noexcept -> Result<void>
{
  return Guarded(
      [&]() -> Result<void>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->DisableAll();
      });
}

auto HookRegistry::OriginalEntry(HookId id) const noexcept
    -> Result<std::uintptr_t>
{
  return Guarded(
      [&]() -> Result<std::uintptr_t>
      {
        const std::scoped_lock registry_lock(impl_->mutex);
        return impl_->OriginalEntry(id);
      });
}

}  // namespace VeilHook::detail

namespace VeilHook
{

VEILHOOK_API auto EnableHook(HookId id) noexcept -> Result<void>
{ return detail::Registry().Enable(id); }

VEILHOOK_API auto DisableHook(HookId id) noexcept -> Result<void>
{ return detail::Registry().Disable(id); }

VEILHOOK_API auto RemoveHook(HookId id) noexcept -> Result<void>
{ return detail::Registry().Remove(id); }

VEILHOOK_API auto EnableAll() noexcept -> Result<void>
{ return detail::Registry().EnableAll(); }

VEILHOOK_API auto DisableAll() noexcept -> Result<void>
{ return detail::Registry().DisableAll(); }

namespace detail
{

VEILHOOK_API auto BuildHook(HookBuildRequest request) noexcept -> Result<HookId>
{ return Registry().Build(request); }

VEILHOOK_API auto GetOriginalEntry(HookId id) noexcept -> Result<std::uintptr_t>
{ return Registry().OriginalEntry(id); }

}  // namespace detail

}  // namespace VeilHook
