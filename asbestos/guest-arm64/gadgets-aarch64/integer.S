/*
 * ARM64 guest integer arithmetic, logic, shifts and multiplies
 *
 * The operand word is the one at the top of control.S: where the first source
 * is, then the second source and the destination in eights, then an immediate.
 * No gadget here knows a register number, so none of them asks whether it is 31.
 *
 * What a gadget is, then, is an operation and a width:
 *
 *     the operands and the next gadget, in one load
 *     the sources
 *     the instruction itself
 *     the result, and on
 *
 * A form that is rare is not made. The decoder puts together what it is out of two
 * that are (`Gen::shifted_operand`): an ORN of a rotated register is a rotation
 * into `fiber_frame.temp` and then an ORN.
 */

#include "gadgets.h"

.text

.macro first r
    ldr \r, [_cpu, w8, uxtw]
.endm
.macro second r
    ubfx x11, x8, #32, #8
    ldr \r, [_cpu, x11, lsl #3]
.endm
.macro result
    ubfx x12, x8, #40, #8
    str x10, [_cpu, x12, lsl #3]
.endm

/* The operand word is a gadget's last, so the word after it is the next gadget. */
.macro begin
    ldp x8, x9, [_pc], #16
.endm
.macro end
    result
    jump x9
.endm
/* A gadget with a word after the operands: it goes to x13. */
.macro begin_with_word
    ldp x8, x13, [_pc], #16
.endm
.macro end_with_word
    result
    gret
.endm

/*
 * Moves. The extensions are loads of a part of the register, and so are the
 * bitfields that start at a byte.
 */
.macro make_move name, load, r
.gadget move_\name
    begin
    \load \r, [_cpu, w8, uxtw]
    end
.endm
make_move 64,       ldr,   x10
make_move 32,       ldr,   w10
make_move uxth,     ldrh,  w10
make_move uxtb,     ldrb,  w10
make_move sxtw,     ldrsw, x10
make_move sxth_64,  ldrsh, x10
make_move sxtb_64,  ldrsb, x10
make_move sxth_32,  ldrsh, w10
make_move sxtb_32,  ldrsb, w10

/*
 * A constant.
 * Code stream: [gadget][where][value]
 */
.gadget mov_const
    ldp x8, x10, [_pc], #16
    str x10, [_cpu, x8]
    gret

/* MOVK, where it is not part of a constant. Code stream: [gadget][ops][mask][bits] */
.gadget movk
    begin_with_word
    ldr x11, [_pc], #8
    first x10
    and x10, x10, x13
    orr x10, x10, x11
    end_with_word

/*
 * ADD and SUB of an immediate, which is signed, so there is one. A SUBS that keeps
 * its flags is a subtraction of its own; an ADDS is the SUBS of the negative.
 */
.gadget add_imm_64
    begin
    first x10
    add x10, x10, x8, asr #48
    end
.gadget add_imm_32
    begin
    first x10
    asr x11, x8, #48
    add w10, w10, w11
    end

.macro make_subs_imm name, w
.gadget subs_imm_\name
    begin
    first x10
    asr x11, x8, #48
    subs \w\()10, \w\()10, \w\()11
    store_flags
    end
.endm
make_subs_imm 64, x
make_subs_imm 32, w

/*
 * An operation on a register and a word of the code stream: the logical
 * immediates, and an ADD or SUB whose immediate is shifted.
 * Code stream: [gadget][ops][word]
 */
.macro make_word_op name, op, w, flags=0
.gadget \name
    begin_with_word
    first x10
    \op \w\()10, \w\()10, \w\()13
    .if \flags
        store_flags
    .endif
    end_with_word
.endm
make_word_op add_word_64,  add,  x
make_word_op add_word_32,  add,  w
make_word_op adds_word_64, adds, x, 1
make_word_op adds_word_32, adds, w, 1
make_word_op subs_word_64, subs, x, 1
make_word_op subs_word_32, subs, w, 1
make_word_op and_word,     and,  x      // the mask of a 32-bit one has no upper half
make_word_op orr_word_64,  orr,  x
make_word_op orr_word_32,  orr,  w
make_word_op eor_word_64,  eor,  x
make_word_op eor_word_32,  eor,  w
make_word_op ands_word_64, ands, x, 1
make_word_op ands_word_32, ands, w, 1

/* An operation on two registers. */
.macro make_op name, op, w, flags=0
.gadget \name
    begin
    first x10
    second x11
    \op \w\()10, \w\()10, \w\()11
    .if \flags
        store_flags
    .endif
    end
.endm
.macro make_op_widths name, op, flags=0
    make_op \name\()_64, \op, x, \flags
    make_op \name\()_32, \op, w, \flags
.endm
.irp op, add, sub, and, orr, eor, bic, orn, eon, lslv, lsrv, asrv, rorv, mul, udiv, sdiv
    make_op_widths \op, \op
.endr
.irp op, adds, subs, ands, bics
    make_op_widths \op, \op, 1
.endr
make_op umulh, umulh, x
make_op smulh, smulh, x

/*
 * The second register shifted by an immediate, for the operations that are common
 * so: an index, a field put in its place, a hash.
 */
.macro make_shifted_op op, shift, name, w
.gadget \op\()_\shift\()_\name
    begin
    first x10
    second x11
    lsr x13, x8, #48
    \shift \w\()11, \w\()11, \w\()13
    \op \w\()10, \w\()10, \w\()11
    end
.endm
.irp op, add, sub, orr, eor
    .irp shift, lsl, lsr
        make_shifted_op \op, \shift, 64, x
        make_shifted_op \op, \shift, 32, w
    .endr
.endr

/* The second register extended from 32 bits, and shifted: an array index. */
.macro make_extended_op op, name, load, r
.gadget \op\()_\name
    begin
    first x10
    ubfx x11, x8, #32, #8
    add x11, _cpu, x11, lsl #3
    \load \r, [x11]
    lsr x13, x8, #48
    lsl x11, x11, x13
    \op x10, x10, x11
    end
.endm
make_extended_op add, uxtw, ldr, w11
make_extended_op add, sxtw, ldrsw, x11
make_extended_op sub, uxtw, ldr, w11
make_extended_op sub, sxtw, ldrsw, x11

/* A shift by an immediate. */
.macro make_shift name, op, w
.gadget \name
    begin
    first x10
    lsr x11, x8, #48
    \op \w\()10, \w\()10, \w\()11
    end
.endm
.irp op, lsl, lsr, asr, ror
    make_shift \op\()_imm_64, \op, x
    make_shift \op\()_imm_32, \op, w
.endr

/*
 * A field of a register, put somewhere else with zeros or its sign around it:
 * UBFM and SBFM. The immediate is two shifts, up to the top of the register and
 * then down to where it goes. UBFM is that for both widths, because a field of a
 * 32-bit register is one of a 64-bit one.
 */
.macro make_field name, down, w
.gadget \name
    begin
    first x10
    ubfx x11, x8, #48, #8
    lsl \w\()10, \w\()10, \w\()11
    lsr x11, x8, #56
    \down \w\()10, \w\()10, \w\()11
    end
.endm
make_field ubfm,    lsr, x
make_field sbfm_64, asr, x
make_field sbfm_32, asr, w

/*
 * BFM: the bits of the mask from the first register, turned right by the
 * immediate, and the others from the second, which is the destination as it was.
 * Code stream: [gadget][ops][mask]
 */
.macro make_insert name, w
.gadget bfm_\name
    begin_with_word
    first x10
    second x11
    lsr x12, x8, #48
    ror x10, x10, x12
    and x10, x10, x13
    bic \w\()11, \w\()11, \w\()13
    orr x10, x10, x11
    end_with_word
.endm
make_insert 64, x
make_insert 32, w

/* EXTR. The immediate is the shift. */
.macro make_extract name, w, bits
.gadget extr_\name
    begin
    first x10
    second x11
    lsr x13, x8, #48
    lsr \w\()11, \w\()11, \w\()13
    mov x12, #\bits
    sub x12, x12, x13
    // By all of the register is by nothing, so it is done in two.
    sub x12, x12, #1
    lsl \w\()10, \w\()10, \w\()12
    lsl \w\()10, \w\()10, #1
    orr x10, x10, x11
    end
.endm
make_extract 64, x, 64
make_extract 32, w, 32

/* One register. */
.macro make_unary name, op, w
.gadget \name
    begin
    first x10
    \op \w\()10, \w\()10
    end
.endm
.irp op, rbit, rev16, rev, clz, cls
    make_unary \op\()_64, \op, x
    make_unary \op\()_32, \op, w
.endr
make_unary rev32, rev32, x

/* With the carry. */
.macro make_carry_op name, op, w, flags=0
.gadget \name
    begin
    first x10
    second x11
    load_flags
    \op \w\()10, \w\()10, \w\()11
    .if \flags
        store_flags
    .endif
    end
.endm
.irp op, adc, sbc
    make_carry_op \op\()_64, \op, x
    make_carry_op \op\()_32, \op, w
    make_carry_op \op\()s_64, \op\()s, x, 1
    make_carry_op \op\()s_32, \op\()s, w, 1
.endr

/*
 * CCMP and CCMN: compare if the condition holds, or else the flags are given.
 * Code stream: [gadget][ops][flags]
 *
 * A CCMN with an immediate is the CCMP with the negative, but for zero, which is
 * then a register like any other.
 */
.macro make_conditional_compare name, op, w, kind
.irp cond, eq, ne, cs, cc, mi, pl, vs, vc, hi, ls, ge, lt, gt, le
.gadget \name\()_\cond
    begin_with_word
    first x10
    .ifc \kind,imm
        asr x11, x8, #48
    .else
        second x11
    .endif
    load_flags
    b.\cond 1f
    str w13, [_cpu, #CPU_nzcv]
    gret
1:  \op \w\()10, \w\()11
    store_flags
    gret
.endr
.endm
make_conditional_compare ccmp_imm_64, cmp, x, imm
make_conditional_compare ccmp_imm_32, cmp, w, imm
make_conditional_compare ccmp_reg_64, cmp, x, reg
make_conditional_compare ccmp_reg_32, cmp, w, reg
make_conditional_compare ccmn_reg_64, cmn, x, reg
make_conditional_compare ccmn_reg_32, cmn, w, reg

/* MADD and its kind. The immediate is where the addend is, in eights. */
.macro make_multiply_add name, op, w, a
.gadget \name
    begin
    first x10
    second x11
    lsr x13, x8, #48
    ldr x13, [_cpu, x13, lsl #3]
    \op \a\()10, \w\()10, \w\()11, \a\()13
    end
.endm
.irp op, madd, msub
    make_multiply_add \op\()_64, \op, x, x
    make_multiply_add \op\()_32, \op, w, w
.endr
.irp op, smaddl, smsubl, umaddl, umsubl
    make_multiply_add \op, \op, w, x
.endr
