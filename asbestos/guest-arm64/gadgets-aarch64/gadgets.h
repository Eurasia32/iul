#include "../../gadgets-generic.h"
#include "cpu-offsets.h"

// === DEBUG ISOLATION SWITCHES ===
// Uncomment to disable specific JIT optimizations for debugging:
// #define ENABLE_WRITE_WATCHPOINT  1    // Check every store against watched pages (arm via IUL_WATCH_PAGE/IUL_WATCH_PAGE2; ~4 insns per store when compiled in)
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
 *
 *   x19 is also how a cross-page access passes its size: the `crosspage_load`
 *   and `crosspage_store` paths set it before the `bl`, so a gadget's x19 does
 *   not survive a memory access that straddles a page. No gadget holds a value
 *   in x19 across its own `read_prep`/`write_prep` (scanned 2026-09-30); one
 *   that needs to must use another register.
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

// Current instruction pointer (guest PC)
_pc     .req x28

// Where the address space's generation is (`mmu->changes`), which every TLB
// lookup compares. fiber_enter sets it, and no gadget may use it: callee-saved,
// so the C functions gadgets call leave it alone.
_changes .req x27

// How many more blocks may run one into the next before the dispatch loop looks
// for a poke and at the clock. Counts down in `chain` (control.S) from what
// fiber_enter sets, and no gadget may use it: callee-saved, as _changes is.
_left   .req x26
#define BLOCKS_PER_ENTRY 1024

// Temporary registers for gadget use
_tmp    .req x0
_tmp2   .req x8
_addr   .req x7    // Changed from x3/x4 to x7 to avoid conflict with guest low registers

/*
 * The TLB lookup: x7 is the guest address, and leaves as the host's.
 * Clobbers x8-x10, x16, x17 and the flags. x10 leaves as `data_minus_addr`,
 * which the CLI's crash handler takes the guest address back out of x7 with.
 *
 * - The page looked for is the one the access *ends* on and the entry the one
 *   its start hashes to, so an access that straddles two pages misses, and the
 *   miss sees that it straddles. That needs two neighbouring pages never to
 *   share an entry, which is why the halves of the page number are added:
 *   exclusive-ored, the pages either side of every 128 GB did, and Go's heap
 *   begins on one.
 * - The entry's generation is compared because another thread may have changed
 *   the mapping since it was filled: the host pointer is then to memory the
 *   page no longer has. (JavaScriptCore read a stale Structure that way.)
 *
 * The index is `crates/emu/tlb`'s `index` and must stay the same formula.
 */
.macro tlb_lookup type, size, id
    .if \size > 8
        add x8, x7, #(\size/8-1)
        and x8, x8, #0xfffffffffffff000
    .else
        and x8, x7, #0xfffffffffffff000
    .endif
    lsr x9, x7, #12
    add w9, w9, w9, lsr #13
    ubfiz x9, x9, #5, #13           // TLB_BITS, and 32 bytes an entry
    add x9, x9, _tlb
    .ifc \type,read
        ldp x10, x16, [x9, #TLB_ENTRY_page]    // page, gen
    .else
        ldp x16, x10, [x9, #TLB_ENTRY_gen]     // gen, page_if_writable
    .endif
    ldr x17, [_changes]
    cmp x8, x10
    ccmp x16, x17, #0, eq
    b.ne handle_miss_\id
    ldr x10, [x9, #TLB_ENTRY_data_minus_addr]
    add x7, x10, x7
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
    // count. x10-x13 are free here, and x8 and x9 hold what \next can be.
    adrp x10, NAME(g_profile_idx)@PAGE
    ldr  x11, [x10, NAME(g_profile_idx)@PAGEOFF]
    adrp x12, NAME(g_profile_buf)@PAGE
    add  x12, x12, NAME(g_profile_buf)@PAGEOFF
    and  x13, x11, #0xffff           // ring index = idx & 65535
    str  \next, [x12, x13, lsl #3]
    add  x11, x11, #1
    str  x11, [x10, NAME(g_profile_idx)@PAGEOFF]
#endif
    br \next
.endm

// On to the gadget the code stream has next.
.macro gret
    ldr x8, [_pc], #8
    jump x8
.endm

/*
 * Memory Access Helpers
 *
 * These macros handle TLB lookups and memory access for the guest.
 */
.irp type, read,write

.macro \type\()_prep size, id
#ifdef ENABLE_WRITE_WATCHPOINT
    .ifc \type,write
    // Write watchpoint: compare guest page against watched page
    // x7 = guest address at this point (before TLB translation)
    // g_watch_page_val is loaded from a nearby literal pool
    adrp x8, NAME(g_watch_pages)@PAGE
    add x8, x8, NAME(g_watch_pages)@PAGEOFF
    ldp x8, x9, [x8]                  // watched pages 1 and 2
    cbz x8, 9f                        // skip if no watchpoint set
    and x10, x7, #0xfffffffffffff000  // guest page
    cmp x10, x8
    b.eq watch_hit_\id
    cbz x9, 9f
    cmp x10, x9
    b.eq watch_hit_\id
9:
    .endif
#endif
    tlb_lookup \type, \size, \id
back_\id:
.endm

.endr

// The one way out of a gadget whose access faulted: every path that answers
// INT_GPF for a guest access comes through here, the inline miss above and
// every gadget with a slow path of its own -- cross-page, the LSE atomics, the
// exclusives, LD2-4/ST2-4.
//
// Three things are recorded, and each was missing somewhere before this was
// one macro:
//
//   - the address, from `tlb->segfault_addr`, which the miss handler and the
//     C helpers leave for exactly this -- *where* in the access it faulted, so
//     the second page of a cross-page access, not the base the gadget had. An
//     alignment fault records its address there too.
//   - whether it was a write.
//   - the threaded-code cursor, which is the only record of *where in the
//     block* the fault happened: `cpu->pc` holds the block's start address and
//     nothing updates it mid-block. `name_the_faulting_instruction` turns it
//     back into the faulting instruction's pc. Ten exits did not store it, so
//     the pc fell back to the block's start and a handler that repaired the
//     page and returned re-ran every instruction before the fault -- stores
//     included. `tests/guest/src/bin/fault_pc.rs` is the check.
//
// It used to go in `LOCAL_value`, which is the crosspage scratch buffer: any
// access that straddles a page overwrites it.
.macro segfault_exit was_write
    ldr x8, [_tlb, #(-TLB_entries+TLB_segfault_addr)]
    str x8, [_cpu, #CPU_segfault_addr]
    mov w9, #\was_write
    strb w9, [_cpu, #CPU_segfault_was_write]
    str _pc, [_cpu, #CPU_fault_code_pc]
    mov w0, #INT_GPF
    b fiber_exit
.endm

.irp type, read,write
.macro \type\()_bullshit size, id
handle_miss_\id :
    .if \size > 8
        // Straddling two pages is a miss too: see tlb_lookup.
        and w8, w7, #0xfff
        cmp w8, #(0x1000-(\size/8))
        .ifc \type,read
            b.hi crosspage_load_\id
        .else
            b.hi crosspage_write_prep_\id
        .endif
    .endif
    bl NAME(handle_\type\()_miss)
    cbz x0, segfault_\type\()_\id
    mov _addr, x0
    .ifc \type,write
        mov x16, #1                 // not a crosspage store: see write_done
    .endif
    b back_\id
segfault_\type\()_\id :
    .ifc \type,read
        segfault_exit 0
    .else
        segfault_exit 1
    .endif
crosspage_load_\id :
    mov x19, #(\size/8)
    bl NAME(crosspage_load)
    b back_\id
.ifc \type,write
crosspage_write_prep_\id :
    str x7, [_cpu, #LOCAL_value_addr]
    add _addr, _cpu, #LOCAL_value
    mov x16, #0                     // see write_done
    b back_\id
crosspage_store_\id :
    mov x19, #(\size/8)
    bl NAME(crosspage_store)
    b back_write_done_\id
.endif
#ifdef ENABLE_WRITE_WATCHPOINT
.ifc \type,write
watch_hit_\id :
    // Write watchpoint hit: guest addr in x7 matches watched page
    // Save all state and call C handler
    // x24 = saved guest addr (set by caller before write_prep)
    // _pc = current position in code stream
    stp x19, x20, [sp, #-0x60]!
    stp x21, x22, [sp, #0x10]
    stp x23, x24, [sp, #0x20]
    stp x25, x26, [sp, #0x30]
    stp x27, x28, [sp, #0x40]
    str lr, [sp, #0x50]
    save_c
    mov x0, _cpu               // arg0: cpu_state
    mov x1, x7                 // arg1: guest store address (still in x7)
    mov x2, _pc                // arg2: code stream pointer (for PC recovery)
    bl NAME(jit_watch_write_hit)
    restore_c
    ldr lr, [sp, #0x50]
    ldp x27, x28, [sp, #0x40]
    ldp x25, x26, [sp, #0x30]
    ldp x23, x24, [sp, #0x20]
    ldp x21, x22, [sp, #0x10]
    ldp x19, x20, [sp], #0x60
    tlb_lookup write, \size, \id
    b back_\id
.endif
#endif
.endm

.endr

// After the store itself: one that straddles two pages went to a buffer, and
// goes on from there. x16 tells, from write_prep on, so nothing in between may
// use it: 0 for the buffer, and otherwise the generation the lookup compared,
// which is never 0 (`emu_tlb::next_generation`).
.macro write_done size, id
    cbz x16, crosspage_store_\id
back_write_done_\id :
.endm

/*
 * Guest Register Access Macros
 *
 * For ARM64 guest, we access registers directly from the cpu_state structure.
 */
.macro load_guest_reg host_reg, guest_idx
    ldr \host_reg, [_cpu, #(CPU_x0 + \guest_idx * 8)]
.endm

.macro store_guest_reg host_reg, guest_idx
    str \host_reg, [_cpu, #(CPU_x0 + \guest_idx * 8)]
.endm

.macro load_guest_sp host_reg
    ldr \host_reg, [_cpu, #CPU_sp]
.endm

.macro store_guest_sp host_reg
    str \host_reg, [_cpu, #CPU_sp]
.endm

.macro load_guest_pc host_reg
    ldr \host_reg, [_cpu, #CPU_pc]
.endm

.macro store_guest_pc host_reg
    str \host_reg, [_cpu, #CPU_pc]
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
 * Context save/restore for calling C functions
 * Must save all caller-saved registers (x0-x18) + LR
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
