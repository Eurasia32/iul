/*
 * The gadgets around the vector instructions, which crates/asbestos/vector lists and
 * the build script writes vector.S from: a macro for each `Shape`, which is what the
 * instruction reads and writes. The instruction is on v0 to v3, and x10.
 *
 * The operand word is the one at the top of control.S. A vector register's place is
 * in sixteens in it, and the third source is where an immediate is.
 */

#include "gadgets.h"

/*
 * Around the gadgets of a shape. They are found by counting, so they are all of a
 * size, and `gen` divides to know it.
 */
.macro gadgets_from name
    .global NAME(\name)
    .p2align 4
    NAME(\name) :
.endm
.macro gadgets_to name
    .global NAME(\name\()_end)
    NAME(\name\()_end) :
.endm

.macro vector_begin
    ldp x8, x9, [_pc], #16
    ldr q1, [_cpu, w8, uxtw]
.endm
.macro vector_second
    ubfx x11, x8, #32, #8
    ldr q2, [_cpu, x11, lsl #4]
.endm
.macro vector_third
    lsr x13, x8, #48
    ldr q3, [_cpu, x13, lsl #4]
.endm
/* Where v0 goes, and what is there if it is an operand too. */
.macro vector_kept
    ubfx x12, x8, #40, #8
    ldr q0, [_cpu, x12, lsl #4]
.endm
.macro vector_end_kept
    str q0, [_cpu, x12, lsl #4]
    jump x9
    .p2align 4
.endm
.macro vector_end
    ubfx x12, x8, #40, #8
    vector_end_kept
.endm

.macro one op:vararg
    vector_begin
    \op
    vector_end
.endm
.macro one_kept op:vararg
    vector_begin
    vector_kept
    \op
    vector_end_kept
.endm
.macro two op:vararg
    vector_begin
    vector_second
    \op
    vector_end
.endm
.macro two_kept op:vararg
    vector_begin
    vector_second
    vector_kept
    \op
    vector_end_kept
.endm
.macro three op:vararg
    vector_begin
    vector_second
    vector_third
    \op
    vector_end
.endm
.macro to_general op:vararg
    vector_begin
    \op
    ubfx x12, x8, #40, #8
    str x10, [_cpu, x12, lsl #3]
    jump x9
    .p2align 4
.endm
.macro from_general op:vararg
    ldp x8, x9, [_pc], #16
    ldr x10, [_cpu, w8, uxtw]
    \op
    vector_end
.endm
.macro compare op:vararg
    vector_begin
    vector_second
    \op
    store_flags
    jump x9
    .p2align 4
.endm
.macro compare_zero op:vararg
    vector_begin
    \op
    store_flags
    jump x9
    .p2align 4
.endm
.macro by_amount op:vararg
    vector_begin
    lsr x11, x8, #48
    dup v2.16b, w11
    \op
    vector_end
.endm

/*
 * And what is not one instruction.
 */
.text

/*
 * Part of a vector register, or of a general one, into a whole one: the scalar moves,
 * MOV of a vector, and DUP of an element into a scalar. The rest of it is cleared.
 */
.macro make_vector_move bits, r
.gadget vector_move_\bits
    ldp x8, x9, [_pc], #16
    ldr \r\()0, [_cpu, w8, uxtw]
    vector_end
.endm
make_vector_move 8, b
make_vector_move 16, h
make_vector_move 32, s
make_vector_move 64, d
make_vector_move 128, q

/*
 * An element, to where the immediate says, and nothing else: INS. From an element or
 * a general register, which are both a place that starts with it.
 */
.macro make_insert bits, load, store, r
.gadget vector_insert_\bits
    ldp x8, x9, [_pc], #16
    \load \r, [_cpu, w8, uxtw]
    lsr x12, x8, #48
    \store \r, [_cpu, x12]
    jump x9
.endm
make_insert 8, ldrb, strb, w10
make_insert 16, ldrh, strh, w10
make_insert 32, ldr, str, w10
make_insert 64, ldr, str, x10

/* An element into all of them: DUP, and the second operand of an instruction by element. */
.macro make_replicate arrangement
.gadget vector_replicate_\arrangement
    ldp x8, x9, [_pc], #16
    add x11, _cpu, w8, uxtw
    ld1r {v0.\arrangement}, [x11]
    vector_end
.endm
.irp arrangement, 8b, 16b, 4h, 8h, 2s, 4s, 2d
    make_replicate \arrangement
.endr

/* MOVI, FMOV. Code stream: [gadget][where][the lower half][the upper half] */
.gadget vector_constant
    ldp x8, x10, [_pc], #16
    ldr x11, [_pc], #8
    add x12, _cpu, x8
    stp x10, x11, [x12]
    gret

/*
 * SLI and SRI: shifted, and put in without the bits that were shifted in.
 * Code stream: [gadget][ops, with the amount][the bits of a lane that are taken]
 */
.macro make_shift_insert arrangement, bytes
.gadget vector_shift_insert_\arrangement
    ldp x8, x13, [_pc], #16
    ldr q1, [_cpu, w8, uxtw]
    lsr x11, x8, #48
    dup v2.16b, w11
    ushl v1.\arrangement, v1.\arrangement, v2.\arrangement
    dup v2.2d, x13
    vector_kept
    bit v0.\bytes, v1.\bytes, v2.\bytes
    str q0, [_cpu, x12, lsl #4]
    gret
.endm
make_shift_insert 8b, 8b
make_shift_insert 16b, 16b
make_shift_insert 4h, 8b
make_shift_insert 8h, 16b
make_shift_insert 2s, 8b
make_shift_insert 4s, 16b
make_shift_insert 2d, 16b
.gadget vector_shift_insert_1d
    ldp x8, x13, [_pc], #16
    ldr q1, [_cpu, w8, uxtw]
    lsr x11, x8, #48
    dup v2.16b, w11
    ushl d1, d1, d2
    fmov d2, x13
    vector_kept
    bit v0.8b, v1.8b, v2.8b
    str q0, [_cpu, x12, lsl #4]
    gret

/*
 * TBL and TBX with a table of two to four registers that are next to each other in
 * the frame. One that goes on at v0 is a `slow_call`.
 */
.macro make_table registers, list:vararg
.irp op, tbl, tbx
.irp arrangement, 8b, 16b
    make_table_op \op, \registers, \arrangement, \list
.endr
.endr
.endm
.macro make_table_op op, registers, arrangement, list:vararg
.gadget vector_\op\()_\registers\()_\arrangement
    ldp x8, x9, [_pc], #16
    add x10, _cpu, w8, uxtw
    ld1 {\list}, [x10]
    vector_second
    vector_kept
    \op v0.\arrangement, {\list}, v2.\arrangement
    vector_end_kept
.endm
make_table 2, v4.16b, v5.16b
make_table 3, v4.16b, v5.16b, v6.16b
make_table 4, v4.16b, v5.16b, v6.16b, v7.16b

/* FCSEL: a gadget a condition, as for CSEL. */
.irp cond, eq, ne, cs, cc, mi, pl, vs, vc, hi, ls, ge, lt, gt, le
.gadget fcsel_s_\cond
    vector_begin
    vector_second
    load_flags
    fcsel s0, s1, s2, \cond
    vector_end
.gadget fcsel_d_\cond
    vector_begin
    vector_second
    load_flags
    fcsel d0, d1, d2, \cond
    vector_end
.endr

/*
 * FCCMP is the comparison if the condition holds, and otherwise the flags it is given
 * and past the comparison, which is the next gadget and one operand word.
 * Code stream: [gadget][flags]
 */
.irp cond, eq, ne, cs, cc, mi, pl, vs, vc, hi, ls, ge, lt, gt, le
.gadget unless_\cond
    ldp x8, x9, [_pc], #16
    load_flags
    b.\cond 1f
    str w8, [_cpu, #CPU_nzcv]
    ldr x9, [_pc, #8]
    add _pc, _pc, #16
1:  jump x9
.endr
