//==============================================================================
// Win32 page-trap backend (Stage 7; ADR-0013).
//
// Owns the Windows surface of the PAGE_READWRITE + VEH strategy:
//   - RegisterPageTrapHandler: AddVectoredExceptionHandler registration.
//   - BuildPageTrapGateArenas: the shared execution-gate poll stub, the
//     context-restore tail, and the deterministic failure stub, laid out
//     contiguously in ONE manager-owned executable page so every
//     inter-stub displacement is known at build time.
//   - PageTrapHandler: the vectored exception handler. It recognizes
//     execute access violations (STATUS_ACCESS_VIOLATION, access kind 8)
//     on armed managed pages, parks the faulting context in a per-thread
//     TLS frame buffer, increments the gate's parked-waiter count, and
//     redirects RIP to the execution gate. Everything else is forwarded
//     untouched (EXCEPTION_CONTINUE_SEARCH).
//
// The handler path performs NO allocation, NO blocking lock, and NO Win32
// calls -- it only reads the lock-free registry and edits the faulting
// CONTEXT (ADR-0013 §4.4, §7.3). The gate poll itself is pure user-mode
// code spinning on the GateData state word; nothing in the gate blocks on
// a lock held by the patching thread.
//
// Execution-gate contract (stubs manager-owned, leaked with the manager;
// see PageTrap.hpp for the GateData layout):
//   Poll stub entry: R10 = GateData*, rsp = parked frame (see below).
//     loop until [r10] != Armed(1): cmp 2 (Resolved) -> restore tail;
//     cmp 4 (Failed) -> jmp [r10+16] (failure stub). Armed (1) keeps
//     waiting; 0 (disarmed) also keeps waiting -- the transaction only
//     ever publishes Resolved/Failed while threads are parked.
//   Restore tail: entered with rsp = parked frame base; restores every
//     parked register (RAX..R11 incl. R11), XMM0-15, and RFLAGS, decrements
//     the parked-waiter count, switches rsp back to the faulting value,
//     and transfers to the faulting RIP with rsp exactly restored.
//   Failure stub: ud2 -- deterministic fatal exception, never stale code.
//
// Parked frame layout (offsets from the frame base = rsp on gate entry).
// The frame lives in a per-thread TLS buffer (GateFrameStorage), NOT on
// the faulting stack: by the time a VEH handler runs, the faulting
// thread's stack below rsp already holds the exception-dispatch chain
// (RtlDispatchException, RaiseException...) plus the handler's own call
// frames -- parking there overwrites live dispatcher/handler state and
// returns into garbage (proven 2026-12-18: the gate-park probe crashed
// with an invalid instruction at a deep rsp in a system DLL, context
// still holding Debug 0xCC fill -- the handler's own return path was
// destroyed by its frame stores). The TLS buffer is bounded by
// construction (no stack-limit heuristic needed) and the faulting stack
// is never written; after `ret` consumes the fault-RIP slot, the
// faulting stack is bit-identical to the faulting state (ADR-0013 §3.5).
//   +0    RAX     +8   RCX    +16  RDX    +24  RBX
//   +32   RSPf    +40  RBP    +48  RSI    +56  RDI
//   +64   R8      +72  R9     +80  R10    +88  R11
//   +96   RFLAGS  +104 XMM0..XMM15 (16 bytes each, +104..+360)
//   +360  fault RIP (loaded into R11 first, then pushed after the switch)
// Total 368 bytes. The TLS block (GateFrameStorage) has 16 bytes of slack
// BELOW this base and 16 bytes above its end: restore-tail step 3 pushes
// at base-8 before the step-3 slot is consumed by the stack switch, so the
// base needs headroom below it (see ParkedFrameBase).
//
// Restore-tail order (load ordering is load-bearing; see BuildRestoreTail).
// entry rsp = TLS frame base F, parked slots at F+off. R10 = GateData*.
//   1. mov r11, [rsp+360]              ; fault RIP -> r11 (survives to 6)
//   2. sub dword [r10+32], 1           ; parked_waiters-- (R10 still live)
//   3. mov rcx, [rsp+32]; push rcx     ; saved faulting RSP (frame now +8)
//   4. GP restores from [rsp+8+off]: rax, rcx (after its carrier use),
//      rdx, rbx, rbp, rsi, rdi, r8, r9, r10 (parked) -- NOT r11.
//   5. XMM0-15 from [rsp+8+104+16N] (REX.R for xmm8-15); push qword
//      [rsp+8+96]; popfq (net stack change 0).
//   6. mov r10, [rsp+8+88]             ; stage parked R11 in r10 (free
//                                      ; since step 4; no fixed-distance
//                                      ; load survives the stack switch)
//      mov rsp, [rsp]                  ; saved faulting RSP slot at top;
//      push r11                        ; fault RIP at [faulting_rsp-8]
//      mov r11, r10                    ; parked R11 back into place.
//   7. ret                             ; rsp = faulting rsp, RIP exact.
//
// Emitted order: 1, 2, 3, 4, 5, 6, 7.
//==============================================================================

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <utility>
#include <vector>

#include "patch/PageTrap.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

#include "VeilHook/Error.hpp"

namespace VeilHook
{

namespace
{

//------------------------------------------------------------------------------
// Gate code generation
//------------------------------------------------------------------------------

struct GateWriter
{
  std::vector<std::byte> code;
  auto u8(std::uint8_t byte) -> void { code.push_back(std::byte{byte}); }
  auto u32(std::uint32_t value) -> void
  {
    for (int i = 0; i < 4; ++i)
    {
      code.push_back(static_cast<std::byte>((value >> (i * 8)) & 0xffU));
    }
  }
};

// Poll stub: spins until the gate state leaves Armed(1). R10 = GateData*.
//   poll:  mov rcx, [r10]            ; 49 8B 0A
//          cmp rcx, 4                ; 48 83 F9 04   (Failed)
//          je fail                   ; 74 08   (+8 from next ip)
//          cmp rcx, 2                ; 48 83 F9 02   (Resolved)
//          je resume                 ; 74 0B   (+11 from next ip)
//          jmp poll                  ; EB F2  (-14 from next ip)
//   fail:  lock dec dword [r10+32]   ; F0 41 FF 4A 20 (parked_waiters--:
//                                     atomic, so the record/GateData
//                                     reclaim once the dying threads
//                                     drain -- FailPageTraps contract)
//          jmp qword [r10+16]        ; 49 FF 62 10
//   resume: jmp rel32 restore_tail   ; E9 rel32
// Layout (offsets): poll 0..16 (17 bytes: mov3 cmp4 je2 cmp4 je2 jmp2),
// fail at 17 (lock-dec 5 + jmp 4 = 9 bytes -> resume at 26). je-fail at
// 7-8: next_ip 9, disp +8 -> 17 (skips cmp4+je2+jmp2 = 8). je-resume at
// 13-14: next_ip 15, disp +11 -> 26. The back-edge displacement is
// computed below.
auto BuildPollStub(std::uint64_t stub_base, std::uint64_t restore_tail)
    -> std::vector<std::byte>
{
  GateWriter w;
  w.u8(0x49);
  w.u8(0x8B);
  w.u8(0x0A);  // mov rcx, [r10]   (3)
  w.u8(0x48);
  w.u8(0x83);
  w.u8(0xF9);
  w.u8(0x04);  // cmp rcx, 4 (Failed) (4)
  w.u8(0x74);
  w.u8(0x08);  // je fail (+8)     (2)
  w.u8(0x48);
  w.u8(0x83);
  w.u8(0xF9);
  w.u8(0x02);  // cmp rcx, 2 (Resolved) (4)
  w.u8(0x74);
  w.u8(0x0B);  // je resume (+11)  (2)
  // jmp poll: back-edge to offset 0. disp = 0 - (current_size + 2).
  const auto back =
      static_cast<std::uint8_t>(-static_cast<std::int32_t>(w.code.size()) - 2);
  w.u8(0xEB);
  w.u8(back);  // jmp poll         (2)
  // fail: parked_waiters-- (atomic; see layout comment), then jmp [r10+16]
  w.u8(0xF0);
  w.u8(0x41);
  w.u8(0xFF);
  w.u8(0x4A);
  w.u8(0x20);
  w.u8(0x49);
  w.u8(0xFF);
  w.u8(0x62);
  w.u8(0x10);
  // resume: jmp rel32 restore_tail
  const std::uint64_t from_end = stub_base + w.code.size() + 5;
  const auto rel = static_cast<std::int64_t>(restore_tail) -
                   static_cast<std::int64_t>(from_end);
  w.u8(0xE9);
  w.u32(static_cast<std::uint32_t>(rel));
  return w.code;
}

// Restore tail. Emitted order (see the contract comment at the top):
// 1 load fault RIP to r11, 2 parked--, 3 save faulting RSP, 4 GP
// restores (not r11), 5 XMM+flags, 6 stage parked R11 in r10, switch
// stack, push fault RIP, restore r11, 7 ret.
// Frame geometry: the handler parks at F = this thread's TLS frame base
// (never on the faulting stack -- see the file-header contract). Entry
// rsp = F; parked slots at F+off.
auto BuildRestoreTail() -> std::vector<std::byte>
{
  GateWriter w;
  auto load8 = [&w](std::size_t disp, std::uint8_t rex, std::uint8_t opcode,
                    std::uint8_t modrm) -> void
  {
    // mov rXX, [rsp+disp8]; disp <= 96 fits i8 for GP offsets (max 88+8).
    w.u8(rex);
    w.u8(opcode);
    w.u8(modrm);
    w.u8(0x24);
    w.u8(static_cast<std::uint8_t>(disp));
  };
  // 1. mov r11, [rsp+360] (fault RIP; frame base = entry rsp. disp32:
  //    4C 8B 9C 24 <360> -- REX.W (64-bit; 0x44 would truncate the fault
  //    RIP to 32 bits), REX.R extends the reg field to R11, REX.B stays
  //    0 or the SIB base (100=rsp) becomes R12. ModRM 0x9C =
  //    10 011 100 (mod=disp32, reg=011->r11 via REX.R, rm=SIB):
  //    0xBC would be reg=111 -> r15 (the bug that made the gate resume
  //    into the parked-R11 value; proven 2026-12-18).)
  w.u8(0x4C);
  w.u8(0x8B);
  w.u8(0x9C);
  w.u8(0x24);
  w.u32(360);
  // parked_waiters-- while r10 = GateData*. LOCK DEC dword [r10+32]:
  // an atomic decrement (a plain sub is a read-modify-write race when
  // two threads leave the same gate; the parked counter is the
  // reclamation authority, so a lost update could undercount and allow
  // reuse while a thread still polls). F0 41 FF 4A 20: LOCK, REX.B
  // (extends rm to r10; no REX.R/W needed -- dword operand, reg field
  // is the /1 opcode extension, not a register), DEC, ModRM 0x4A =
  // 01 001 010 (mod=disp8, /1, rm=[r10]), disp8 0x20. No register is
  // clobbered, so stack geometry below is unchanged.
  w.u8(0xF0);
  w.u8(0x41);
  w.u8(0xFF);
  w.u8(0x4A);
  w.u8(0x20);
  // 3. mov rcx, [rsp+32]; push rcx (saved faulting RSP; frame now at +8)
  load8(32, 0x48, 0x8B, 0x4C);
  w.u8(0x51);
  // 4. GP restores from [rsp+8+parked] (skip r11). EVERY load uses
  //    mod=01 (disp8): ModRM reg field carries the destination (rax=000,
  //    rcx=001... mod=01 reg rm=100 is 0x44 | reg<<3), which names
  //    [rsp+disp8] -- disp8==0 would be [rsp] with NO disp byte under
  //    mod=00 (rbp/rsp-based rm=101), corrupting esp-based addressing.
  load8(0 + 8, 0x48, 0x8B, 0x44);   // rax: mov rax, [rsp+8] (mod=01)
  load8(8 + 8, 0x48, 0x8B, 0x4C);   // rcx (real value; after carrier use)
  load8(16 + 8, 0x48, 0x8B, 0x54);  // rdx
  load8(24 + 8, 0x48, 0x8B, 0x5C);  // rbx
  load8(40 + 8, 0x48, 0x8B, 0x6C);  // rbp
  load8(48 + 8, 0x48, 0x8B, 0x74);  // rsi
  load8(56 + 8, 0x48, 0x8B, 0x7C);  // rdi
  // Extended-reg loads take REX 0x4C (W+R): REX.R extends the reg field
  // to r8-r10, and REX.B MUST stay 0 or the SIB base (100=rsp) becomes
  // r12 (proven 2026-12-18: REX 0x49 faulted with fault-address 0x48).
  load8(64 + 8, 0x4C, 0x8B, 0x44);  // r8
  load8(72 + 8, 0x4C, 0x8B, 0x4C);  // r9
  load8(80 + 8, 0x4C, 0x8B, 0x54);  // r10 (parked)
  // 5. XMM restores: movdqu xmmN, [rsp+8+104+16N] (disp32 form:
  //    F3 [REX.R=1 iff N>=8] 0F 6F <modRM=10,reg=N&7,100> 24 <disp32>).
  //    WITHOUT the REX.R the encoding names xmm0-7 for every N>=8.
  for (int i = 0; i < 16; ++i)
  {
    w.u8(0xF3);
    if (i >= 8)
    {
      w.u8(0x44);
    }  // REX.R: reg field extended by 8 (0x44 =
       // 0100 0100: R=1, no W/X/B needed)
    w.u8(0x0F);
    w.u8(0x6F);
    w.u8(static_cast<std::uint8_t>(
        0x80U | (static_cast<std::uint32_t>(i & 7) << 3) | 0x04U));
    w.u8(0x24);
    w.u32(static_cast<std::uint32_t>(8 + 104 +
                                     (static_cast<std::size_t>(i) * 16)));
  }
  // Flags: push qword [rsp+8+96]; popfq (net stack change 0)
  w.u8(0xFF);
  w.u8(0x74);
  w.u8(0x24);
  w.u8(static_cast<std::uint8_t>(8 + 96));
  w.u8(0x9D);
  // 6. Stack switch. BEFORE it, stage the parked R11 in R10 (free since
  //    step 4 restored it): the post-switch load of parked R11 cannot
  //    use a fixed [rsp-N] displacement now that F is in TLS at an
  //    arbitrary distance from the faulting rsp. R10 = [rsp+8+88]
  //    (parked R11; the +8 accounts for the step-3 push).
  load8(88 + 8, 0x4C, 0x8B, 0x54);
  // mov rsp, [rsp] (saved faulting RSP slot is at the top; effective
  //    address uses the pre-instruction rsp). The frame is in TLS, not
  //    on the faulting stack, so this is a jump to a foreign stack --
  //    intended: the faulting stack itself was never written. ModRM
  //    reg field must be 100 (rsp): 48 8B 24 24. (48 8B 04 24 would be
  //    mov rax,[rsp] -- the switch silently not happening; proven by
  //    the fault context showing rax = saved_rsp.)
  w.u8(0x48);
  w.u8(0x8B);
  w.u8(0x24);
  w.u8(0x24);
  // push r11 (fault RIP now at [faulting_rsp-8]; REX.B extends the
  // PUSH operand register: 41 53 = push r11)
  w.u8(0x41);
  w.u8(0x53);
  // mov r11, r10 (parked R11, staged before the switch; REX.W+R+B:
  // 4D 8B DA = mov r11, r10 -- REX.B extends the r/m field to r10;
  // 0x4C would decode as mov r11, rdx.)
  w.u8(0x4D);
  w.u8(0x8B);
  w.u8(0xDA);
  // 8. ret -> RIP = fault RIP, rsp = faulting rsp.
  w.u8(0xC3);
  return w.code;
}

auto BuildFailureStub() -> std::vector<std::byte>
{
  GateWriter w;
  w.u8(0x0F);
  w.u8(0x0B);  // ud2
  return w.code;
}

//------------------------------------------------------------------------------
// Arena storage (manager-owned for the process life; never freed).
//
// All three stubs live in ONE contiguous allocation so the poll stub's
// rel32 to the restore tail is exact by construction (offsets are known
// before any address exists).
//------------------------------------------------------------------------------
struct GateArenas
{
  std::unique_ptr<Allocation> allocation;
  std::uint64_t base = 0;
  std::uint64_t poll_entry = 0;
  std::uint64_t tail_entry = 0;
  std::uint64_t failure_entry = 0;
};

auto Arenas() noexcept -> GateArenas&
{
  static auto* const arenas = new GateArenas();  // NOLINT
  return *arenas;
}

// Per-thread parked-frame storage (the gate entry rsp points here).
// thread_local POD: no constructor/destructor runs in the handler path,
// no allocation; the block is allocated by the loader/thread init when
// the thread starts. Proven-safe replacement for parking on the
// faulting stack, where the exception-dispatch chain and the handler's
// own frames occupy the space below rsp (see the file-header note).
struct alignas(16) GateFrameStorage
{
  // 16 bytes of LOW slack, then the 368-byte parked frame at +16
  // (see ThreadFrame), then 16 bytes of HIGH slack: the restore tail's
  // step-3 `push rcx` writes at entry_rsp-8 (one slot below the frame
  // base) before the step-3 push is consumed by the stack switch, so the
  // frame needs headroom BELOW its base as well as above its end.
  alignas(16) std::array<std::uint64_t, 50> words{};  // NOLINT
};

auto ThreadFrame() noexcept -> GateFrameStorage&
{
  thread_local GateFrameStorage storage{};
  return storage;
}

// The gate-entry rsp / parked-frame base: 16 bytes into the TLS block
// (above the low slack). All parked slots are relative to this base.
auto ParkedFrameBase() noexcept -> std::uint64_t*
{ return ThreadFrame().words.data() + 2; }

// Builds the full gate image (poll | restore tail | failure stub) for a
// page allocated at `base_address`, so every displacement is computable
// before the bytes are written.
auto BuildGateImage(std::uint64_t base_address)
    -> std::pair<std::vector<std::byte>,
                 std::tuple<std::uint64_t, std::uint64_t, std::uint64_t>>
{
  const std::uint64_t tail_offset = 0x100;     // poll stub < 0x40 bytes
  const std::uint64_t failure_offset = 0x400;  // tail < 0x300 bytes
  auto poll = BuildPollStub(base_address, base_address + tail_offset);
  auto tail = BuildRestoreTail();
  auto failure = BuildFailureStub();
  std::vector<std::byte> image(static_cast<std::size_t>(failure_offset) +
                               failure.size());
  std::memcpy(image.data(), poll.data(), poll.size());
  std::memcpy(image.data() + tail_offset, tail.data(), tail.size());
  std::memcpy(image.data() + failure_offset, failure.data(), failure.size());
  return {std::move(image),
          {base_address, base_address + tail_offset,
           base_address + failure_offset}};
}

//------------------------------------------------------------------------------
// VEH page-trap handler
//------------------------------------------------------------------------------

auto PageTrapHandler(EXCEPTION_POINTERS* info) -> LONG
{
  // Defensive: never dereference a malformed record set.
  if (info == nullptr || info->ExceptionRecord == nullptr ||
      info->ContextRecord == nullptr)
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const EXCEPTION_RECORD& record = *info->ExceptionRecord;
  CONTEXT& context = *info->ContextRecord;

  // Filter: execute access violations only (ADR-0013 §4.4).
  if (record.ExceptionCode != 0xC0000005UL)  // STATUS_ACCESS_VIOLATION
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  if (record.NumberParameters < 2 ||
      record.ExceptionInformation[0] != 8)  // DEP execute violation
  {
    return EXCEPTION_CONTINUE_SEARCH;
  }
  const auto fault_address =
      static_cast<std::uint64_t>(record.ExceptionInformation[1]);

  auto& manager = PageTrap();
  manager.EnterHandler();
  PageTrapRecord* page_record = manager.Lookup(fault_address);  // NOLINT
  if (page_record == nullptr || page_record->gate_data == nullptr ||
      page_record->state_word.load(std::memory_order_acquire) != kPageTrapArmed)
  {
    manager.LeaveHandler();
    return EXCEPTION_CONTINUE_SEARCH;
  }

  // The parked frame lives in per-thread TLS storage (GateFrameStorage),
  // never on the faulting stack -- see the file-header contract. No
  // stack-space check is needed (the buffer exists by construction), and
  // nothing on the faulting stack is overwritten. Every recognized trap
  // is unconditionally parkable (the TLS buffer exists by construction).

  // Count this thread as parked BEFORE redirecting: the GateData (and its
  // record) must not be reclaimed while the gate polls it. The gate's
  // restore tail decrements the counter when the thread leaves the poll.
  page_record->gate_data->parked_waiters.fetch_add(1,
                                                   std::memory_order_acq_rel);
  page_record->gate_data->fault_rip.store(context.Rip,
                                          std::memory_order_relaxed);

  // Park the faulting context in this thread's TLS frame storage; see
  // the layout contract at the top of this file.
  auto* const frame = ParkedFrameBase();
  auto store = [frame](std::size_t index, std::uint64_t value) -> void
  { frame[index] = value; };
  store(0, context.Rax);
  store(1, context.Rcx);
  store(2, context.Rdx);
  store(3, context.Rbx);
  store(4, context.Rsp);  // faulting RSP (frame slot +32)
  store(5, context.Rbp);
  store(6, context.Rsi);
  store(7, context.Rdi);
  store(8, context.R8);
  store(9, context.R9);
  store(10, context.R10);
  store(11, context.R11);
  // +96: RFLAGS. CONTEXT.EFlags is 32-bit; the tail's push is qword, so
  // the high half must be zero (the masked store guarantees it).
  frame[12] = static_cast<std::uint64_t>(context.EFlags) & 0xFFFFFFFFULL;
  // XMM0-15 at +104 (CONTEXT.Xmm0 is the first of 16 consecutive M128A).
  std::memcpy(frame + 13, &context.Xmm0, 256);
  // Fault RIP slot at +360 (index 45).
  store(45, context.Rip);

  // Redirect: gate poll stub with the gate data in R10, rsp at the frame.
  context.R10 = reinterpret_cast<std::uint64_t>(page_record->gate_data);
  context.Rsp = reinterpret_cast<std::uint64_t>(frame);
  context.Rip = page_record->gate_address;

  manager.LeaveHandler();
  return static_cast<LONG>(EXCEPTION_CONTINUE_EXECUTION);
}

}  // namespace

//------------------------------------------------------------------------------
// Platform seams used by PageTrap.cpp
//------------------------------------------------------------------------------

auto RegisterPageTrapHandler([[maybe_unused]] PageTrapManager& manager) noexcept
    -> bool
{
  if (manager.handler_registered()) { return true; }
  void* handle = ::AddVectoredExceptionHandler(1, &PageTrapHandler);
  if (handle == nullptr) { return false; }
  manager.SetHandlerRegistered(handle);
  return true;
}

auto BuildPageTrapGateArenas(PageTrapManager& manager) -> Result<void>
{
  auto& arenas = Arenas();
  if (arenas.poll_entry != 0) { return Ok(); }

  auto memory = CreatePlatformMemoryOperations();
  if (memory == nullptr)
  {
    return Fail(ErrorCode::UnsupportedCapability,
                "page-trap gate memory backend is unavailable");
  }

  // One allocation, executable from birth (AllocateExecutable commits
  // PAGE_EXECUTE_READ). Write through a temporarily writable mapping,
  // restore execute-read, flush. The handler relies on the image being
  // stable and never freed -- the allocation is leaked via Arenas().
  auto allocated = memory->AllocateExecutable(0x1000, 0x1000);
  if (!allocated) { return std::unexpected(allocated.error()); }
  auto allocation = std::make_unique<Allocation>(std::move(*allocated));
  const std::uint64_t base = allocation->address();

  const auto [image, entries] = BuildGateImage(base);
  const auto [poll_entry, tail_entry, failure_entry] = entries;
  (void)tail_entry;  // internal; published via the poll stub's jump

  auto changed =
      memory->ChangeProtection(static_cast<std::uintptr_t>(base), 0x1000,
                               PageProtection::Read | PageProtection::Write);
  if (!changed) { return std::unexpected(changed.error()); }
  if (auto written = memory->Write(static_cast<std::uintptr_t>(base), image);
      !written)
  {
    if (auto cleanup = changed->restore(); !cleanup) { /* best effort */ }
    return std::unexpected(written.error());
  }
  // Restore protection explicitly (not via the guard's captured previous,
  // which is fine too) so the gate pages end PAGE_EXECUTE_READ.
  if (auto restored = changed->restore(); !restored)
  {
    return std::unexpected(restored.error());
  }
  if (auto flushed = memory->FlushInstructionCache(
          static_cast<std::uintptr_t>(base), image.size());
      !flushed)
  {
    return std::unexpected(flushed.error());
  }

  arenas.allocation = std::move(allocation);
  arenas.base = base;
  arenas.poll_entry = poll_entry;
  arenas.tail_entry = tail_entry;
  arenas.failure_entry = failure_entry;

  manager.SetGateStubAddresses(arenas.poll_entry, arenas.failure_entry);
  return Ok();
}

}  // namespace VeilHook
