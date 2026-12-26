/*
 * ARM64 guest loads and stores
 *
 * One gadget for an instruction. The operand word is the one at the top of
 * control.S -- where the base is, two more places, and an immediate -- and what
 * the places are is a table's business:
 *
 *              bits 0-31  bits 32-39             bits 40-47        bits 48-63
 *   immediate  the base   -                      what is moved     the offset
 *   register   the base   the index              what is moved     -
 *   pair       the base   the second of the two  the first         the offset
 *   lane       the base   the offset, itself     -                 where the lane is
 *
 * A place is in eights; a vector register's is in sixteens, and an index that is
 * extended from a word is in fours, because that is what the load of it scales by.
 * The offset is signed and in bytes. One that does not fit, and an address that is
 * known when the block is compiled, go through `fiber_frame.temp`.
 *
 * x7 is the guest address, tag and all, and stays that. x10 is where it is in the
 * host. x22 is the operands and x24 the next gadget, and both outlive a miss.
 */

#include "gadgets.h"

.text

.macro operands
    ldp x22, x24, [_pc], #16
.endm

/* The address, for a base with an offset. `pre` and `post` write the sum back. */
.macro address mode
    .ifc \mode,post
        ldr _addr, [_cpu, w22, uxtw]
    .else
        ldr x12, [_cpu, w22, uxtw]
        add _addr, x12, x22, asr #48
    .endif
.endm

/* After the access, so that one that faults has changed nothing. */
.macro writeback mode
    .ifc \mode,pre
        str _addr, [_cpu, w22, uxtw]
    .endif
    .ifc \mode,post
        add x12, _addr, x22, asr #48
        str x12, [_cpu, w22, uxtw]
    .endif
.endm

.macro address_index extend, shift
    ldr x12, [_cpu, w22, uxtw]
    ubfx x13, x22, #32, #8
    .ifc \extend,lsl
        ldr x13, [_cpu, x13, lsl #3]
    .endif
    .ifc \extend,uxtw
        ldr w13, [_cpu, x13, lsl #2]
    .endif
    .ifc \extend,sxtw
        ldrsw x13, [_cpu, x13, lsl #2]
    .endif
    add _addr, x12, x13, lsl #\shift
.endm

/* What is moved, between its place and x11, or q0. */
.macro take kind
    ubfx x12, x22, #40, #8
    .ifc \kind,x
        ldr x11, [_cpu, x12, lsl #3]
    .else
        ldr q0, [_cpu, x12, lsl #4]
    .endif
.endm
.macro put kind
    ubfx x12, x22, #40, #8
    .ifc \kind,x
        str x11, [_cpu, x12, lsl #3]
    .else
        str q0, [_cpu, x12, lsl #4]
    .endif
.endm

.macro load_body id, bits, insn, reg, kind
    load_prep \bits, \id
    \insn \reg, [_host]
    put \kind
.endm
.macro store_body id, bits, insn, reg, kind
    store_prep \bits, \id
    take \kind
    \insn \reg, [_host]
    store_done \bits, \id
.endm

/*
 * Every addressing mode of one load or store. \what is `load` or `store`; \shift is
 * that of an index that is scaled.
 */
.macro make_access what, name, bits, insn, reg, kind, shift
.irp mode, imm, pre, post
.gadget \name\()_\mode
    operands
    address \mode
    \what\()_body \name\()_\mode, \bits, \insn, \reg, \kind
    writeback \mode
    jump x24
    \what\()_slow \bits, \name\()_\mode
.endr
.irp extend, lsl, uxtw, sxtw
    make_index \what, \name, \bits, \insn, \reg, \kind, \shift, \extend
.endr
.endm

.macro make_index what, name, bits, insn, reg, kind, shift, extend
    make_indexed \what, \name\()_\extend, \bits, \insn, \reg, \kind, \extend, 0
    .if \shift
        make_indexed \what, \name\()_\extend\()_scaled, \bits, \insn, \reg, \kind, \extend, \shift
    .endif
.endm

.macro make_indexed what, id, bits, insn, reg, kind, extend, shift
.gadget \id
    operands
    address_index \extend, \shift
    \what\()_body \id, \bits, \insn, \reg, \kind
    jump x24
    \what\()_slow \bits, \id
.endm

make_access load,  ldr64,      64, ldr,   x11, x, 3
make_access load,  ldr32,      32, ldr,   w11, x, 2
make_access load,  ldr16,      16, ldrh,  w11, x, 1
make_access load,  ldr8,        8, ldrb,  w11, x, 0
make_access load,  ldrs32to64, 32, ldrsw, x11, x, 2
make_access load,  ldrs16to64, 16, ldrsh, x11, x, 1
make_access load,  ldrs16to32, 16, ldrsh, w11, x, 1
make_access load,  ldrs8to64,   8, ldrsb, x11, x, 0
make_access load,  ldrs8to32,   8, ldrsb, w11, x, 0
make_access store, str64,      64, str,   x11, x, 3
make_access store, str32,      32, str,   w11, x, 2
make_access store, str16,      16, strh,  w11, x, 1
make_access store, str8,        8, strb,  w11, x, 0

/* A load of part of a vector register clears the rest, here as there. */
make_access load,  ldr_q,     128, ldr,   q0, v, 4
make_access load,  ldr_d,      64, ldr,   d0, v, 3
make_access load,  ldr_s,      32, ldr,   s0, v, 2
make_access load,  ldr_h,      16, ldr,   h0, v, 1
make_access load,  ldr_b,       8, ldr,   b0, v, 0
make_access store, str_q,     128, str,   q0, v, 4
make_access store, str_d,      64, str,   d0, v, 3
make_access store, str_s,      32, str,   s0, v, 2
make_access store, str_h,      16, str,   h0, v, 1
make_access store, str_b,       8, str,   b0, v, 0

/* Pairs. One lookup is for both, so \bits is of the two together. */
.macro take_pair kind
    ubfx x12, x22, #40, #8
    ubfx x13, x22, #32, #8
    .ifc \kind,x
        ldr x11, [_cpu, x12, lsl #3]
        ldr x14, [_cpu, x13, lsl #3]
    .else
        ldr q0, [_cpu, x12, lsl #4]
        ldr q1, [_cpu, x13, lsl #4]
    .endif
.endm
.macro put_pair kind
    ubfx x12, x22, #40, #8
    ubfx x13, x22, #32, #8
    .ifc \kind,x
        str x11, [_cpu, x12, lsl #3]
        str x14, [_cpu, x13, lsl #3]
    .else
        str q0, [_cpu, x12, lsl #4]
        str q1, [_cpu, x13, lsl #4]
    .endif
.endm

.macro make_load_pair name, bits, insn, a, b, kind
.irp mode, imm, pre, post
.gadget \name\()_\mode
    operands
    address \mode
    load_prep \bits, \name\()_\mode
    \insn \a, \b, [_host]
    put_pair \kind
    writeback \mode
    jump x24
    load_slow \bits, \name\()_\mode
.endr
.endm
.macro make_store_pair name, bits, a, b, kind
.irp mode, imm, pre, post
.gadget \name\()_\mode
    operands
    address \mode
    store_prep \bits, \name\()_\mode
    take_pair \kind
    stp \a, \b, [_host]
    store_done \bits, \name\()_\mode
    writeback \mode
    jump x24
    store_slow \bits, \name\()_\mode
.endr
.endm
make_load_pair ldp64, 128, ldp,   x11, x14, x
make_load_pair ldp32,  64, ldp,   w11, w14, x
make_load_pair ldpsw,  64, ldpsw, x11, x14, x
make_load_pair ldp_q, 256, ldp,   q0, q1, v
make_load_pair ldp_d, 128, ldp,   d0, d1, v
make_load_pair ldp_s,  64, ldp,   s0, s1, v
make_store_pair stp64, 128, x11, x14, x
make_store_pair stp32,  64, w11, w14, x
make_store_pair stp_q, 256, q0, q1, v
make_store_pair stp_d, 128, d0, d1, v
make_store_pair stp_s,  64, s0, s1, v

/*
 * One element of a vector register, which is a place of its own in the frame, and
 * one that is loaded into all of them.
 */
.macro address_element
    ldr x12, [_cpu, w22, uxtw]
    ubfx x13, x22, #32, #8
    add _addr, x12, x13
.endm
.macro make_lane bits, load, store, w, arrangement
.gadget ld1_lane_\bits
    operands
    address_element
    load_prep \bits, ld1_lane_\bits
    \load \w\()11, [_host]
    lsr x12, x22, #48
    \store \w\()11, [_cpu, x12]
    jump x24
    load_slow \bits, ld1_lane_\bits
.gadget st1_lane_\bits
    operands
    address_element
    store_prep \bits, st1_lane_\bits
    lsr x12, x22, #48
    \load \w\()11, [_cpu, x12]
    \store \w\()11, [_host]
    store_done \bits, st1_lane_\bits
    jump x24
    store_slow \bits, st1_lane_\bits
.gadget ld1r_\bits
    operands
    address_element
    load_prep \bits, ld1r_\bits
    ld1r {v0.\arrangement}, [_host]
    lsr x12, x22, #48
    add x12, _cpu, x12
    str q0, [x12]
    jump x24
    load_slow \bits, ld1r_\bits
.endm
make_lane  8, ldrb, strb, w, 16b
make_lane 16, ldrh, strh, w, 8h
make_lane 32, ldr,  str,  w, 4s
make_lane 64, ldr,  str,  x, 2d

/* The upper half of a vector register, for the forms that are of 64 bits. */
.gadget clear_upper
    ldp x8, x9, [_pc], #16
    add x8, _cpu, x8
    str xzr, [x8, #8]
    jump x9

/*
 * ADRP Xd and LDR Xt, [Xd, #imm] after it: a global. Both addresses are known when
 * the block is compiled.
 * Code stream: [gadget][ops: where Xd is, and Xt as what is moved][Xd][the address]
 */
.gadget fused_adrp_ldr64
    ldp x22, x11, [_pc], #16
    ldr _addr, [_pc], #8
    str x11, [_cpu, w22, uxtw]
    load_body fused_adrp_ldr64, 64, ldr, x11, x
    gret
    load_slow 64, fused_adrp_ldr64

/*
 * The address of an access that is made elsewhere, in x7 without its tag.
 * Code stream: [gadget][ops: the base, and the offset]
 */
.gadget address
    operands
    address imm
    and _addr, _addr, #0x00ffffffffffffff
    jump x24

/*
 * slow_call code stream: [gadget][fn][arg]
 *
 * The one gadget a slow path is reached through: `fn(cpu, tlb, addr, arg)`,
 * an `emu_tlb::access::SlowFn`, which reads and writes the guest registers it
 * needs itself and answers 0 to carry on, 1 for a read fault and 2 for a write
 * fault with `tlb->segfault_addr` set. So this is the one exit those paths
 * share, and a family moved here keeps no assembly of its own: the LSE atomics,
 * CASP, LDXP and STXP, LD2-4 and ST2-4, IC IVAU.
 *
 * x19 carries the answer across `restore_c`.
 */
.gadget slow_call
    ldp x8, x9, [_pc], #16
    save_c
    mov x0, _cpu
    sub x1, _tlb, #TLB_entries
    mov x2, _addr
    mov x3, x9
    blr x8
    mov w19, w0
    restore_c
    cbnz w19, 1f
    gret
1:  cmp w19, #1
    b.eq load_fault
    b store_fault

/*
 * Memory barrier gadget for DMB/DSB/ISB and acquire/release semantics.
 * Since guest threads run as real host threads sharing the same physical
 * memory, guest memory ordering must be enforced with real host barriers.
 */
.gadget dmb
    dmb ish
    gret

/*
 * LDXR -- load exclusive, arming the monitor with the address and the value.
 *
 * One gadget per width, because the width decides two things besides the load:
 * how near the end of a page the access may start, and whether it is aligned
 * enough to be one access. There was a single gadget until 2026-12-25, which
 * asked the first question as if every width were four bytes: a byte at the end
 * of a page faulted when the next page was not there, and a doubleword four
 * bytes from the end was read past the page it had translated.
 *
 * An access that crosses a sixteen-byte granule is an alignment fault, as it is
 * in `emu_tlb::access`'s `atomic_aligned`, which has the measurement; one that
 * is unaligned inside a granule is not. That also covers a page crossing, so
 * the miss's cross-page arm is never taken here.
 */
.macro make_ldxr bits, load, w
.gadget ldxr\bits
    operands
    address imm
    and _addr, _addr, #0x00ffffffffffffff
.if \bits > 8
    and x8, _addr, #15
    cmp x8, #(16 - \bits / 8)
    b.hi ldxr_misaligned
.endif
    load_prep \bits, ldxr\bits
    \load \w\()11, [_host]
    str _addr, [_cpu, #CPU_excl_addr]
    str x11, [_cpu, #CPU_excl_val]
    put x
    jump x24
    load_slow \bits, ldxr\bits
.endm
make_ldxr  8, ldrb, w
make_ldxr 16, ldrh, w
make_ldxr 32, ldr,  w
make_ldxr 64, ldr,  x

// SIGBUS at the address the instruction named, which the miss handler has not
// been asked about: `segfault_was_align` is what says so to the fault handler.
ldxr_misaligned:
    str _addr, [_tlb, #(-TLB_entries+TLB_segfault_addr)]
    mov w8, #1
    strb w8, [_cpu, #CPU_segfault_was_align]
    b load_fault

/*
 * STXR -- store exclusive, as a compare-and-swap against what LDXR loaded.
 * Code stream: [gadget][ops: the base, Rt, and Rs as what is moved; log2 of the size]
 *
 * It is on every lock release, and through `slow_call` it measured 6.5% slower on
 * an LDXR/STXR loop (5.96 -> 6.35 ns, six rounds of six,
 * `tests/guest/src/bin/atomic_bench.rs`).
 *
 * A monitor that is armed for another address fails the store, but the address is
 * checked first, as the hardware does: see `c_exclusive_probe`.
 */
.gadget stxr
    operands
    ldr _addr, [_cpu, w22, uxtw]
    and _addr, _addr, #0x00ffffffffffffff
    lsr x23, x22, #48           // log2 of the size
    ldr x8, [_cpu, #CPU_excl_addr]
    ldr x14, [_cpu, #CPU_excl_val]
    ubfx x13, x22, #32, #8
    ldr x13, [_cpu, x13, lsl #3]
    save_c
    sub x0, _tlb, #TLB_entries
    mov x1, _addr
    cmp x8, _addr
    b.ne 1f
    // c_stxr_cas(tlb, addr, expected, new, size): 0 done, 1 not, -1 a fault
    mov x2, x14
    mov x3, x13
    mov w4, w23
    bl NAME(c_stxr_cas)
    b 2f
1:  mov w8, #1
    lsl w2, w8, w23
    bl NAME(c_exclusive_probe)
    // 0 unless it faults, and then the store has failed.
    cbnz w0, 2f
    mov w0, #1
2:  mov w19, w0
    restore_c
    movn x8, #0
    str x8, [_cpu, #CPU_excl_addr]
    tbnz w19, #31, store_fault
    mov w11, w19
    put x
    jump x24

/*
 * CLREX -- clear the exclusive monitor.
 *
 * It was decoded as a no-op until 2026-09-02, on the grounds that STXR
 * invalidates the monitor anyway. That is true and it is not the same thing:
 * the whole point of CLREX is to make a *later* STXR fail, and with the
 * monitor left armed one succeeded and committed a store the architecture says
 * must not happen. Measured against the CPU by
 * tests/guest/src/bin/atomics_probe.rs -- status 0 and the word written, where
 * the hardware answers 1 and leaves it.
 *
 * All-ones is the invalid marker, the same one STXR stores.
 */
.gadget clrex
    movn x8, #0
    str x8, [_cpu, #CPU_excl_addr]
    gret

/*
 * What a lookup that missed calls, from \id's own `miss_`: x7 the address, and
 * back with _host. An access that straddles two pages has missed too (`tlb_lookup`),
 * and is made into or out of `fiber_frame.value`.
 *
 * Everything a gadget may have in x0-x18 is kept.
 */
.macro make_miss bits
load_miss_\bits:
    .if \bits > 8
        and w8, w7, #0xfff
        cmp w8, #(0x1000 - \bits/8)
        mov w8, #(\bits/8)
        b.hi load_straddling
    .endif
    b load_miss
store_miss_\bits:
    .if \bits > 8
        and w8, w7, #0xfff
        cmp w8, #(0x1000 - \bits/8)
        b.hi store_straddling
    .endif
    b store_miss
store_rest_\bits:
    mov w8, #(\bits/8)
    b store_straddled
.endm
.irp bits, 8, 16, 32, 64, 128, 256
    make_miss \bits
.endr

/* Where save_c has a register it will put back. */
#define SAVED_x10 0x50
#define SAVED_x16 0x80

/*
 * What C takes for an address: the TLB, the address, and in x2 the buffer of a
 * straddling access if it is one. _tlb is x2 and _cpu is x1, so in this order, and
 * neither is there afterwards.
 */
.macro address_arguments buffer=0
    sub x0, _tlb, #TLB_entries
    .if \buffer
        add x2, _cpu, #LOCAL_value
    .endif
    and x1, _addr, #0x00ffffffffffffff
.endm

load_miss:
    save_c
    address_arguments
    mov w2, #0                      // MEM_READ
    bl NAME(tlb_handle_miss)
    str x0, [sp, #SAVED_x10]
    restore_c
    cbz _host, load_fault
    ret

store_miss:
    save_c
    address_arguments
    mov w2, #1                      // MEM_WRITE
    bl NAME(tlb_handle_miss)
    str x0, [sp, #SAVED_x10]
    mov x8, #1                      // not straddling: see store_done
    str x8, [sp, #SAVED_x16]
    restore_c
    cbz _host, store_fault
    ret

load_straddling:                    // w8 bytes
    save_c
    mov w3, w8
    address_arguments 1
    bl NAME(__tlb_read_cross_page)
    and x0, x0, #0xff
    str x0, [sp, #SAVED_x10]
    restore_c
    cbz _host, load_fault
    add _host, _cpu, #LOCAL_value
    ret

store_straddling:                   // the store goes to the buffer, and from there
    add _host, _cpu, #LOCAL_value
    mov x16, #0                     // see store_done
    ret

store_straddled:                    // w8 bytes
    save_c
    mov w3, w8
    address_arguments 1
    bl NAME(__tlb_write_cross_page)
    and x0, x0, #0xff
    str x0, [sp, #SAVED_x10]
    restore_c
    cbz _host, store_fault
    ret

/*
 * The one way out of a gadget whose access faulted.
 *
 * Three things are recorded, and each was missing somewhere before this was one
 * place:
 *
 *   - the address, from `tlb->segfault_addr`, which the miss handler and the
 *     Rust helpers leave for exactly this -- *where* in the access it faulted, so
 *     the second page of a straddling one, not the base the gadget had. An
 *     alignment fault records its address there too.
 *   - whether it was a write.
 *   - the threaded-code cursor, which is the only record of *where in the
 *     block* the fault happened. `name_the_faulting_instruction` turns it back
 *     into the faulting instruction's pc. Ten exits did not store it, so the pc
 *     was the block's start and a handler that repaired the page and returned
 *     re-ran every instruction before the fault -- stores included.
 *     `tests/guest/src/bin/fault_pc.rs` is the check.
 *
 * _pc may be past the next gadget's word, which most of these load with their
 * operands, so the cursor is the word before it: that is after this gadget's own
 * first word either way, and before the next instruction's second.
 */
load_fault:
    mov w9, #0
    b fault
store_fault:
    mov w9, #1
fault:
    ldr x8, [_tlb, #(-TLB_entries+TLB_segfault_addr)]
    str x8, [_cpu, #CPU_segfault_addr]
    strb w9, [_cpu, #CPU_segfault_was_write]
    sub x8, _pc, #8
    str x8, [_cpu, #CPU_fault_code_pc]
    mov w0, #INT_GPF
    b fiber_exit

#if defined(ENABLE_WRITE_WATCHPOINT) && ENABLE_WRITE_WATCHPOINT
/* A store to a page that is watched: x7 the address, _pc where the block is. */
watched_store:
    save_c
    mov x0, _cpu
    and x1, _addr, #0x00ffffffffffffff
    sub x2, _pc, #8
    bl NAME(jit_watch_write_hit)
    restore_c
    ret
#endif
