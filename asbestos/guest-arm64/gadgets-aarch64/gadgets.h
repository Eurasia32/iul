#include "../../gadgets-generic.h"
#include "cpu-offsets.h"

// === DEBUG ISOLATION SWITCHES ===
// Check every store against watched pages, for about four instructions a store. Enable
// via TMPFS_RS_CLANG_ARGS='-DENABLE_WRITE_WATCHPOINT=1' (so both the gadgets and
// asbestos-diag's build.rs see it; arm via IUL_WATCH_PAGE/IUL_WATCH_PAGE2)
// =================================

// The interrupt numbers, from the one header that defines them. They were
// written out again here, beside an `#include` of that header in two of the
// files that include this one, and `entry.S` spelled `INT_JIT_CRASH` as `0x100`.
#include "emu/interrupt.h"

/*
 * ARM64-on-ARM64 Register Mapping
 *
 * When running ARM64 guest code on an ARM64 host, we can use a near-direct
 * mapping of registers. However, we still need to reserve some registers
 * for internal use:
 *
 * Host registers:
 *   x0-x7    - Scratch / function arguments
 *   x8       - Indirect result location (scratch for us)
 *   x9-x15   - Caller-saved temporaries
 *   x16-x17  - IP0/IP1, linker scratch
 *   x18      - Platform register (reserved on some platforms)
 *   x19-x28  - Callee-saved (we use these for guest state)
 *   x29      - Frame pointer
 *   x30      - Link register
 *   sp       - Stack pointer
 *
 * Guest register mapping:
 *   Since we need to preserve guest x0-x30 plus SP and PC, we use
 *   a combination of in-memory storage and cached hot registers.
 */

// CPU state pointer (always in x1 for consistency with x86 guest)
_cpu    .req x1
_tlb    .req x2

/*
 * The code stream, and what a gadget has when it starts
 *
 * A gadget is a word of the stream, its address, and at least one word of operands
 * after that. Both are loaded by the gadget before (`gret`): so _ops is the operand
 * word, and _pc is past it, at a second word of operands or at the next gadget.
 *
 * And _value is what the gadget before put in a general register, or stored, if it
 * did either (`Gen::left_in_value`). A gadget that begins with the load of its first
 * source into _value can then be entered *after* that load, and is, by the decoder,
 * when that source is that register: a third of all instructions use what the one
 * before them made. It is one load fewer, and more than that, the value does not go
 * through memory between the two, which takes longer than either.
 */
_pc     .req x28
_ops    .req x22
_value  .req x10

// Where the address space's generation is (`mmu->changes`), which every TLB
// lookup compares. fiber_enter sets it, and no gadget may use it: callee-saved,
// so the C functions gadgets call leave it alone.
_changes .req x27

// How many more blocks may run one into the next before the dispatch loop looks
// for a poke and at the clock. Counts down in `chain` (control.S) from what
// fiber_enter sets, and no gadget may use it: callee-saved, as _changes is.
_left   .req x26
#define BLOCKS_PER_ENTRY 1024

_addr   .req x7     // the guest's, and stays that through a lookup
_host   .req x11    // out of one, where the page is in the host,
_offset .req x8     // and how far into it

/*
 * The TLB lookup: _addr is the guest address, and it is at _offset from _host in the
 * host. Clobbers x9, x16, x17 and the flags.
 *
 * - One comparison is for the page and for the end of the access: how far _addr is
 *   from the page the entry has is less than a page, by the size of the access. So an
 *   access that straddles two pages misses, and the miss sees that it straddles.
 * - A tagged pointer is far from every page, so it misses, and the miss ignores its
 *   top byte, as the CPU does on a data access (TBI). It takes that long each time.
 *   Bits 55:48 are not ignored: no page has any, and the page table refuses them, as
 *   a real kernel faults on them (tests/guest bad_pc_addr).
 * - An entry that must not be stored through has, for the page that may be, one that
 *   nothing which hashes to the entry is in: see `not_writable` in crates/emu/tlb.
 * - The entry's generation is compared because another thread may have changed
 *   the mapping since it was filled: the host pointer is then to memory the
 *   page no longer has. (JavaScriptCore read a stale Structure that way.)
 *
 * The index is `crates/emu/tlb`'s `index` and must stay the same formula.
 */
.macro tlb_lookup type, bits, id
    eor x9, _addr, _addr, lsr #13
    ubfx x9, x9, #12, #13           // PAGE_BITS and TLB_BITS
    add x9, _tlb, x9, lsl #5        // 32 bytes an entry
    .ifc \type,load
        ldp _host, x16, [x9, #TLB_ENTRY_page]  // page, gen
    .else
        ldp x16, _host, [x9, #TLB_ENTRY_gen]   // gen, page_if_writable
    .endif
    ldr x17, [_changes]
    sub _offset, _addr, _host
    cmp _offset, #(0x1000 - \bits/8)
    ccmp x16, x17, #0, ls
    b.ne miss_\id
    ldr _host, [x9, #TLB_ENTRY_host]
.endm

/*
 * Around an access of \bits, in memory.S:
 *
 *     load_prep 64, name           store_prep 64, name
 *     ldr x10, [_host, _offset]    str x10, [_host, _offset]
 *     ...                          store_done 64, name
 *     jump                         ...
 *     load_slow 64, name           jump
 *                                  store_slow 64, name
 */
.macro load_prep bits, id
    tlb_lookup load, \bits, \id
found_\id:
.endm
// For an instruction that has no address with an offset in a register.
.macro whole_host
    add _host, _host, _offset
.endm
.macro load_slow bits, id
miss_\id:
    bl load_miss_\bits
    b found_\id
.endm

.macro store_prep bits, id
#if defined(ENABLE_WRITE_WATCHPOINT) && ENABLE_WRITE_WATCHPOINT
    adrp x8, NAME(g_watch_pages)@PAGE
    add x8, x8, NAME(g_watch_pages)@PAGEOFF
    ldp x8, x9, [x8]                  // watched pages 1 and 2, 0 for none
    cbz x8, 9f
    and x11, _addr, #0x00fffffffffff000
    cmp x11, x8
    b.eq 8f
    cbz x9, 9f
    cmp x11, x9
    b.ne 9f
8:  bl watched_store
9:
#endif
    tlb_lookup store, \bits, \id
found_\id:
.endm
// After the store itself: one that straddles two pages went to a buffer, and goes
// on from there. x16 tells, from store_prep on, so nothing in between may use it: 0
// for the buffer, and otherwise the generation the lookup compared, which is never 0
// (`emu_tlb::next_generation`).
.macro store_done bits, id
    .if \bits > 8
        cbz x16, rest_\id
stored_\id:
    .endif
.endm
.macro store_slow bits, id
miss_\id:
    bl store_miss_\bits
    b found_\id
    .if \bits > 8
rest_\id:
    bl store_rest_\bits
    b stored_\id
    .endif
.endm

// For compatibility, we use memory-based access for most guest registers
// Only a few hot registers are cached in host registers

.extern fiber_exit

.macro .gadget name
    .global NAME(gadget_\()\name)
    .align 4
    NAME(gadget_\()\name) :
.endm

// On to the gadget at \next.
.macro jump next
#ifdef IUL_GADGET_PROFILE
    // Profile: append next-gadget pointer to a ring buffer indexed by g_profile_idx.
    // The index and the ring are shared by every guest thread and updated
    // without an atomic, so with more than one thread running samples are lost
    // or overwritten -- a diagnostic that is approximate by design, not a
    // count. x11-x14 are free here, and x9 is \next.
    adrp x11, NAME(g_profile_idx)@PAGE
    ldr  x12, [x11, NAME(g_profile_idx)@PAGEOFF]
    adrp x13, NAME(g_profile_buf)@PAGE
    add  x13, x13, NAME(g_profile_buf)@PAGEOFF
    and  x14, x12, #0xffff           // ring index = idx & 65535
    str  \next, [x13, x14, lsl #3]
    add  x12, x12, #1
    str  x12, [x11, NAME(g_profile_idx)@PAGEOFF]
#endif
    br \next
.endm

// On to the gadget the code stream has next: _ops is its operands from `step` on.
.macro step
    ldp x9, _ops, [_pc], #16
.endm
.macro gret
    step
    jump x9
.endm

/*
 * The operand word. Its layout is at the top of control.S.
 *
 * A gadget that begins with `first` can be entered after it: see _value. It is found
 * by its first instruction (`Gen::start`), so it has to be the first.
 */
.macro first
    ldr _value, [_cpu, w22, uxtw]
.endm
.macro second r
    ubfx x11, _ops, #32, #8
    ldr \r, [_cpu, x11, lsl #3]
.endm
// _value to where the word says, and on.
.macro result
    ubfx x12, _ops, #40, #8
    step
    str _value, [_cpu, x12, lsl #3]
    jump x9
.endm

/*
 * Flag manipulation
 * Note: These must not use x8-x15 as they might be in use by calling code
 */
.macro load_flags
    ldr w17, [_cpu, #CPU_nzcv]
    msr nzcv, x17
.endm

.macro store_flags
    mrs x17, nzcv
    str w17, [_cpu, #CPU_nzcv]
.endm

/*
 * Around a call from a gadget that has nothing of its own in x0-x18 any more: what all
 * of them have there is kept in two registers that the function keeps. x30 is free,
 * since no gadget returns.
 */
.macro leave_gadgets
    mov x19, _cpu
    mov x20, _tlb
.endm
.macro enter_gadgets
    mov _cpu, x19
    mov _tlb, x20
.endm

/*
 * And from the middle of one: all of x0-x18, and x30 for the way back into it.
 */
.macro save_c
    stp x0, x1, [sp, -0xa0]!
    stp x2, x3, [sp, 0x10]
    stp x4, x5, [sp, 0x20]
    stp x6, x7, [sp, 0x30]
    stp x8, x9, [sp, 0x40]
    stp x10, x11, [sp, 0x50]
    stp x12, x13, [sp, 0x60]
    stp x14, x15, [sp, 0x70]
    stp x16, x17, [sp, 0x80]
    stp x18, lr, [sp, 0x90]
.endm

.macro restore_c
    ldp x18, lr, [sp, 0x90]
    ldp x16, x17, [sp, 0x80]
    ldp x14, x15, [sp, 0x70]
    ldp x12, x13, [sp, 0x60]
    ldp x10, x11, [sp, 0x50]
    ldp x8, x9, [sp, 0x40]
    ldp x6, x7, [sp, 0x30]
    ldp x4, x5, [sp, 0x20]
    ldp x2, x3, [sp, 0x10]
    ldp x0, x1, [sp], 0xa0
.endm

# vim: ft=gas
