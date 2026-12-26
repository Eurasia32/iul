/*
 * ARM64 guest loads and stores
 *
 * One gadget for an instruction. The operand word is the one at the top of
 * control.S -- where the first source is, two more places, and an immediate -- and
 * what the places are is a table's business:
 *
 *              bits 0-31  bits 32-39             bits 40-47        bits 48-63
 *   immediate  the base   -                      what is moved     the offset
 *   register   the base   the index              what is moved     -
 *   pair       the base   the second of the two  the first         the offset
 *   lane       the base   the offset, itself     -                 where the lane is
 *
 * and in a store of a general register the base and what is moved the other way
 * round, because what is stored is oftener what the instruction before has made: see
 * _value.
 *
 * A place is in eights; a vector register's is in sixteens, and an index that is
 * extended from a word is in fours, because that is what the load of it scales by.
 * The offset is signed and in bytes. One that does not fit, and an address that is
 * known when the block is compiled, go through `fiber_frame.temp`.
 *
 * x7 is the guest address, tag and all, and stays that. _ops and _value outlive a
 * miss.
 */

#include "gadgets.h"

.text

/*
 * The first source, and the base in \base: _value, or x12 in a store of _value, whose
 * place is then in x13.
 */
.macro sources base
    first
    .ifc \base,x12
        ubfx x13, _ops, #40, #8
        ldr x12, [_cpu, x13, lsl #3]
    .endif
.endm

/* The address, for a base with an offset. `pre` and `post` write the sum back. */
.macro address mode, base
    .ifc \mode,post
        mov _addr, \base
    .else
        add _addr, \base, _ops, asr #48
    .endif
.endm

/* After the access, so that one that faults has changed nothing. */
.macro writeback mode, base
    .ifnc \mode,imm
        .ifc \mode,post
            add _addr, _addr, _ops, asr #48
        .endif
        .ifc \base,x12
            str _addr, [_cpu, x13, lsl #3]
        .else
            str _addr, [_cpu, w22, uxtw]
        .endif
    .endif
.endm

.macro address_index base, extend, shift
    ubfx x14, _ops, #32, #8
    .ifc \extend,lsl
        ldr x14, [_cpu, x14, lsl #3]
    .endif
    .ifc \extend,uxtw
        ldr w14, [_cpu, x14, lsl #2]
    .endif
    .ifc \extend,sxtw
        ldrsw x14, [_cpu, x14, lsl #2]
    .endif
    add _addr, \base, x14, lsl #\shift
.endm

/* What is moved, between its place and _value, where a store has it already, or q0. */
.macro take_vector
    ubfx x12, _ops, #40, #8
    ldr q0, [_cpu, x12, lsl #4]
.endm
.macro put_value
    ubfx x12, _ops, #40, #8
    str _value, [_cpu, x12, lsl #3]
.endm
.macro put_vector
    ubfx x12, _ops, #40, #8
    str q0, [_cpu, x12, lsl #4]
.endm

.macro load_value id, bits, insn, reg
    load_prep \bits, \id
    \insn \reg, [_host, _offset]
    put_value
.endm
.macro store_value id, bits, insn, reg
    store_prep \bits, \id
    \insn \reg, [_host, _offset]
    store_done \bits, \id
.endm
.macro load_vector id, bits, insn, reg
    load_prep \bits, \id
    \insn \reg, [_host, _offset]
    put_vector
.endm
.macro store_vector id, bits, insn, reg
    store_prep \bits, \id
    take_vector
    \insn \reg, [_host, _offset]
    store_done \bits, \id
.endm

/*
 * Every addressing mode of one load or store. \what and \kind are one of the four
 * above; \shift is that of an index that is scaled.
 */
.macro make_access what, kind, base, name, bits, insn, reg, shift
.irp mode, imm, pre, post
.gadget \name\()_\mode
    sources \base
    address \mode, \base
    \what\()_\kind \name\()_\mode, \bits, \insn, \reg
    writeback \mode, \base
    gret
    \what\()_slow \bits, \name\()_\mode
.endr
.irp extend, lsl, uxtw, sxtw
    make_index \what, \kind, \base, \name, \bits, \insn, \reg, \shift, \extend
.endr
.endm

.macro make_index what, kind, base, name, bits, insn, reg, shift, extend
    make_indexed \what, \kind, \base, \name\()_\extend, \bits, \insn, \reg, \extend, 0
    .if \shift
        make_indexed \what, \kind, \base, \name\()_\extend\()_scaled, \bits, \insn, \reg, \extend, \shift
    .endif
.endm

.macro make_indexed what, kind, base, id, bits, insn, reg, extend, shift
.gadget \id
    sources \base
    address_index \base, \extend, \shift
    \what\()_\kind \id, \bits, \insn, \reg
    gret
    \what\()_slow \bits, \id
.endm

make_access load,  value, x10, ldr64,      64, ldr,   x10, 3
make_access load,  value, x10, ldr32,      32, ldr,   w10, 2
make_access load,  value, x10, ldr16,      16, ldrh,  w10, 1
make_access load,  value, x10, ldr8,        8, ldrb,  w10, 0
make_access load,  value, x10, ldrs32to64, 32, ldrsw, x10, 2
make_access load,  value, x10, ldrs16to64, 16, ldrsh, x10, 1
make_access load,  value, x10, ldrs16to32, 16, ldrsh, w10, 1
make_access load,  value, x10, ldrs8to64,   8, ldrsb, x10, 0
make_access load,  value, x10, ldrs8to32,   8, ldrsb, w10, 0
make_access store, value, x12, str64,      64, str,   x10, 3
make_access store, value, x12, str32,      32, str,   w10, 2
make_access store, value, x12, str16,      16, strh,  w10, 1
make_access store, value, x12, str8,        8, strb,  w10, 0

/* A load of part of a vector register clears the rest, here as there. */
make_access load,  vector, x10, ldr_q,     128, ldr,   q0, 4
make_access load,  vector, x10, ldr_d,      64, ldr,   d0, 3
make_access load,  vector, x10, ldr_s,      32, ldr,   s0, 2
make_access load,  vector, x10, ldr_h,      16, ldr,   h0, 1
make_access load,  vector, x10, ldr_b,       8, ldr,   b0, 0
make_access store, vector, x10, str_q,     128, str,   q0, 4
make_access store, vector, x10, str_d,      64, str,   d0, 3
make_access store, vector, x10, str_s,      32, str,   s0, 2
make_access store, vector, x10, str_h,      16, str,   h0, 1
make_access store, vector, x10, str_b,       8, str,   b0, 0

/*
 * Pairs. One lookup is for both, so \bits is of the two together. The second of two
 * general registers that are loaded goes through _value: it is x30, and what comes
 * after that is a RET.
 */
.macro take_pair kind
    ubfx x12, _ops, #40, #8
    ubfx x13, _ops, #32, #8
    .ifc \kind,x
        ldr x14, [_cpu, x12, lsl #3]
        ldr x15, [_cpu, x13, lsl #3]
    .else
        ldr q0, [_cpu, x12, lsl #4]
        ldr q1, [_cpu, x13, lsl #4]
    .endif
.endm
.macro put_pair kind
    ubfx x12, _ops, #40, #8
    ubfx x13, _ops, #32, #8
    .ifc \kind,x
        str x14, [_cpu, x12, lsl #3]
        str _value, [_cpu, x13, lsl #3]
    .else
        str q0, [_cpu, x12, lsl #4]
        str q1, [_cpu, x13, lsl #4]
    .endif
.endm

.macro make_load_pair name, bits, insn, a, b, kind
.irp mode, imm, pre, post
.gadget \name\()_\mode
    sources x10
    address \mode, x10
    load_prep \bits, \name\()_\mode
    whole_host
    \insn \a, \b, [_host]
    put_pair \kind
    writeback \mode, x10
    gret
    load_slow \bits, \name\()_\mode
.endr
.endm
.macro make_store_pair name, bits, a, b, kind
.irp mode, imm, pre, post
.gadget \name\()_\mode
    sources x10
    address \mode, x10
    store_prep \bits, \name\()_\mode
    take_pair \kind
    whole_host
    stp \a, \b, [_host]
    store_done \bits, \name\()_\mode
    writeback \mode, x10
    gret
    store_slow \bits, \name\()_\mode
.endr
.endm
make_load_pair ldp64, 128, ldp,   x14, x10, x
make_load_pair ldp32,  64, ldp,   w14, w10, x
make_load_pair ldpsw,  64, ldpsw, x14, x10, x
make_load_pair ldp_q, 256, ldp,   q0, q1, v
make_load_pair ldp_d, 128, ldp,   d0, d1, v
make_load_pair ldp_s,  64, ldp,   s0, s1, v
make_store_pair stp64, 128, x14, x15, x
make_store_pair stp32,  64, w14, w15, x
make_store_pair stp_q, 256, q0, q1, v
make_store_pair stp_d, 128, d0, d1, v
make_store_pair stp_s,  64, s0, s1, v

/*
 * One element of a vector register, which is a place of its own in the frame, and
 * one that is loaded into all of them.
 */
.macro address_element
    first
    ubfx x13, _ops, #32, #8
    add _addr, _value, x13
.endm
.macro make_lane bits, load, store, w, arrangement
.gadget ld1_lane_\bits
    address_element
    load_prep \bits, ld1_lane_\bits
    \load \w\()14, [_host, _offset]
    lsr x12, _ops, #48
    \store \w\()14, [_cpu, x12]
    gret
    load_slow \bits, ld1_lane_\bits
.gadget st1_lane_\bits
    address_element
    store_prep \bits, st1_lane_\bits
    lsr x12, _ops, #48
    \load \w\()14, [_cpu, x12]
    \store \w\()14, [_host, _offset]
    store_done \bits, st1_lane_\bits
    gret
    store_slow \bits, st1_lane_\bits
.gadget ld1r_\bits
    address_element
    load_prep \bits, ld1r_\bits
    whole_host
    ld1r {v0.\arrangement}, [_host]
    lsr x12, _ops, #48
    add x12, _cpu, x12
    str q0, [x12]
    gret
    load_slow \bits, ld1r_\bits
.endm
make_lane  8, ldrb, strb, w, 16b
make_lane 16, ldrh, strh, w, 8h
make_lane 32, ldr,  str,  w, 4s
make_lane 64, ldr,  str,  x, 2d

/* The upper half of a vector register, for the forms that are of 64 bits. */
.gadget clear_upper
    add x8, _cpu, _ops
    str xzr, [x8, #8]
    gret

/*
 * ADRP Xd and LDR Xt, [Xd, #imm] after it: a global. Both addresses are known when
 * the block is compiled.
 * Code stream: [gadget][ops: where Xd is, and Xt as what is moved][Xd][the address]
 */
.gadget fused_adrp_ldr64
    ldp x12, _addr, [_pc], #16
    str x12, [_cpu, w22, uxtw]
    load_value fused_adrp_ldr64, 64, ldr, x10
    gret
    load_slow 64, fused_adrp_ldr64

/*
 * The address of an access that is made elsewhere, in x7 without its tag.
 * Code stream: [gadget][ops: the base, and the offset]
 */
.gadget address
    first
    address imm, x10
    and _addr, _addr, #0x00ffffffffffffff
    gret

/*
 * slow_call code stream: [gadget][fn][arg]
 *
 * The one gadget a slow path is reached through: `fn(cpu, tlb, addr, arg)`,
 * an `emu_tlb::access::SlowFn`, which reads and writes the guest registers it
 * needs itself and answers 0 to carry on, 1 for a read fault and 2 for a write
 * fault with `tlb->segfault_addr` set. So this is the one exit those paths
 * share, and a family moved here keeps no assembly of its own: the LSE atomics,
 * CASP, LDXP and STXP, LD2-4 and ST2-4, IC IVAU.
 */
.gadget slow_call
    leave_gadgets
    ldr x3, [_pc], #8
    mov x0, _cpu
    sub x1, _tlb, #TLB_entries
    mov x2, _addr
    blr _ops
    enter_gadgets
    cbnz w0, 1f
    gret
1:  cmp w0, #1
    b.eq load_fault
    b store_fault

/*
 * DMB, DSB and ISB. Guest threads are host threads and their memory is the host's, so
 * it takes a barrier of the host's. A guest that asks for less gets less: loads before
 * against what comes after, which is what an acquire fence is, or stores against stores.
 */
.gadget dmb
    dmb ish
    gret
.gadget dmb_ld
    dmb ishld
    gret
.gadget dmb_st
    dmb ishst
    gret

/*
 * LDAR and STLR, and LDAPR, LDAPUR and STLUR: the same instruction of the host's, or for
 * the RCpc ones, which not every host has, the stronger LDAR. It orders itself against
 * the plain accesses around it, which are plain accesses here, and a later LDAR against
 * an earlier STLR. They were a plain access with `dmb ish` on one side of a load and on
 * both of a store until 2026-12-26.
 *
 * An address that is not a multiple of the size is slower. A host that has no
 * FEAT_LSE2 refuses these there, and so did the guest's CPU, but the guest is told that
 * it has it: then it is the plain access between two barriers, if it is in one granule
 * of sixteen bytes, and otherwise an alignment fault, for the guest as here.
 *
 * None of them can straddle two pages, so there is no `store_done`.
 */
.macro in_a_granule bits, fault=ldxr_misaligned
    and _addr, _addr, #0x00ffffffffffffff
    and x8, _addr, #15
    cmp x8, #(16 - \bits / 8)
    b.hi \fault
.endm
.macro make_ordered bits, load, store, load_acquire, store_release, reg
.gadget ldar\bits
    sources x10
    address imm, x10
    .if \bits > 8
        tst _addr, #(\bits / 8 - 1)
        b.ne unaligned_ldar\bits
    .endif
    load_prep \bits, ldar\bits
    whole_host
    \load_acquire \reg, [_host]
    put_value
    gret
    load_slow \bits, ldar\bits

.gadget stlr\bits
    sources x12
    address imm, x12
    .if \bits > 8
        tst _addr, #(\bits / 8 - 1)
        b.ne unaligned_stlr\bits
    .endif
    store_prep \bits, stlr\bits
    whole_host
    \store_release \reg, [_host]
    gret
miss_stlr\bits:
    bl store_miss_\bits
    b found_stlr\bits

    .if \bits > 8
unaligned_ldar\bits:
    in_a_granule \bits
    dmb ish
    load_prep \bits, unaligned_ldar\bits
    \load \reg, [_host, _offset]
    dmb ish
    put_value
    gret
    load_slow \bits, unaligned_ldar\bits
unaligned_stlr\bits:
    in_a_granule \bits, stlr_misaligned
    dmb ish
    store_prep \bits, unaligned_stlr\bits
    \store \reg, [_host, _offset]
    dmb ish
    gret
miss_unaligned_stlr\bits:
    bl store_miss_\bits
    b found_unaligned_stlr\bits
    .endif
.endm
make_ordered  8, ldrb, strb, ldarb, stlrb, w10
make_ordered 16, ldrh, strh, ldarh, stlrh, w10
make_ordered 32, ldr,  str,  ldar,  stlr,  w10
make_ordered 64, ldr,  str,  ldar,  stlr,  x10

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
 * in `emu_tlb::access`'s `atomic_aligned`, which has the measurement. That also
 * covers a page crossing, so the miss's cross-page arm is never taken here.
 *
 * LDAXR loads as LDAR does: see `make_ordered`.
 */
.macro make_ldxr name, bits, load, reg, acquire
.gadget \name\bits
    first
    address imm, x10
    and _addr, _addr, #0x00ffffffffffffff
.if \bits > 8
    and x8, _addr, #15
    cmp x8, #(16 - \bits / 8)
    b.hi ldxr_misaligned
.endif
    load_prep \bits, \name\bits
.ifnb \acquire
    whole_host
    .if \bits > 8
        tst _host, #(\bits / 8 - 1)
        b.ne 1f
    .endif
    \acquire \reg, [_host]
2:
.else
    \load \reg, [_host, _offset]
.endif
    str _addr, [_cpu, #CPU_excl_addr]
    str _value, [_cpu, #CPU_excl_val]
    result
.ifnb \acquire
    .if \bits > 8
1:  dmb ish
    \load \reg, [_host]
    dmb ish
    b 2b
    .endif
.endif
    load_slow \bits, \name\bits
.endm
make_ldxr ldxr,  8, ldrb, w10
make_ldxr ldxr, 16, ldrh, w10
make_ldxr ldxr, 32, ldr,  w10
make_ldxr ldxr, 64, ldr,  x10
make_ldxr ldaxr,  8, ldrb, w10, ldarb
make_ldxr ldaxr, 16, ldrh, w10, ldarh
make_ldxr ldaxr, 32, ldr,  w10, ldar
make_ldxr ldaxr, 64, ldr,  x10, ldar

// SIGBUS at the address the instruction named, which the miss handler has not
// been asked about: `segfault_was_align` is what says so to the fault handler.
ldxr_misaligned:
    str _addr, [_tlb, #(-TLB_entries+TLB_segfault_addr)]
    mov w8, #1
    strb w8, [_cpu, #CPU_segfault_was_align]
    b load_fault

stlr_misaligned:
    str _addr, [_tlb, #(-TLB_entries+TLB_segfault_addr)]
    mov w8, #1
    strb w8, [_cpu, #CPU_segfault_was_align]
    b store_fault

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
    first
    and _addr, _value, #0x00ffffffffffffff
    lsr x23, _ops, #48          // log2 of the size
    ldr x8, [_cpu, #CPU_excl_addr]
    ldr x14, [_cpu, #CPU_excl_val]
    second x3
    leave_gadgets
    sub x0, _tlb, #TLB_entries
    cmp x8, _addr
    mov x1, _addr
    b.ne 1f
    // c_stxr_cas(tlb, addr, expected, new, size): 0 done, 1 not, -1 a fault
    mov x2, x14
    mov w4, w23
    bl NAME(c_stxr_cas)
    b 2f
1:  mov w8, #1
    lsl w2, w8, w23
    bl NAME(c_exclusive_probe)
    // 0 unless it faults, and then the store has failed.
    cbnz w0, 2f
    mov w0, #1
2:  enter_gadgets
    movn x8, #0
    str x8, [_cpu, #CPU_excl_addr]
    tbnz w0, #31, store_fault
    mov w10, w0
    result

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
 * back with _host, and _offset 0. An access that straddles two pages has missed too
 * (`tlb_lookup`), and is made into or out of `fiber_frame.value`.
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
#define SAVED_host 0x58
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
    str x0, [sp, #SAVED_host]
    restore_c
    mov _offset, #0
    cbz _host, load_fault
    ret

store_miss:
    save_c
    address_arguments
    mov w2, #1                      // MEM_WRITE
    bl NAME(tlb_handle_miss)
    str x0, [sp, #SAVED_host]
    mov x8, #1                      // not straddling: see store_done
    str x8, [sp, #SAVED_x16]
    restore_c
    mov _offset, #0
    cbz _host, store_fault
    ret

load_straddling:                    // w8 bytes
    save_c
    mov w3, w8
    address_arguments 1
    bl NAME(__tlb_read_cross_page)
    and x0, x0, #0xff
    str x0, [sp, #SAVED_host]
    restore_c
    mov _offset, #0
    cbz _host, load_fault
    add _host, _cpu, #LOCAL_value
    ret

store_straddling:                   // the store goes to the buffer, and from there
    add _host, _cpu, #LOCAL_value
    mov _offset, #0
    mov x16, #0                     // see store_done
    ret

store_straddled:                    // w8 bytes
    save_c
    mov w3, w8
    address_arguments 1
    bl NAME(__tlb_write_cross_page)
    and x0, x0, #0xff
    str x0, [sp, #SAVED_host]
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
 * _pc is past this gadget's operands, and may be past the next one's if that is
 * loaded already, so the cursor is the word before it: that is after this gadget's
 * own first word either way, and before the next instruction's second.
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
