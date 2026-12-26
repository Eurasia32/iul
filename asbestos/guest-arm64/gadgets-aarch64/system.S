/*
 * ARM64 guest system registers
 *
 * TPIDR_EL0 is a field of cpu_state and is read and written by a move, and so are the
 * reads of NZCV and FPCR; a register whose value is fixed is a constant. Here is what
 * the host's register or a mask comes into. The operands are places, as in integer.S.
 */

#include "gadgets.h"

.text

/* Code stream: [gadget][where Xt is] */
.macro written_register
    ldr x8, [_pc], #8
    ldr x10, [_cpu, x8]
.endm
.macro read_register
    ldr x8, [_pc], #8
    str x10, [_cpu, x8]
    gret
.endm

/*
 * The four flags and nothing else: bits 27:0 are RES0, and what is stored here is
 * what `mrs` and a signal frame's pstate read back.
 */
.gadget msr_nzcv
    written_register
    and w10, w10, #0xf0000000
    str w10, [_cpu, #CPU_nzcv]
    gret

.gadget msr_fpcr
    written_register
    // The fields of the CPU the guest is told about, and no others: the host may
    // have more, and a bit that is RES0 to the guest would switch one on. See
    // `emu_abi::FPCR_GUEST_BITS`. There was no constant here until 2026-12-25, on
    // the argument that the host drops what it does not have, which is about
    // the host's features and not the guest's.
    mov w11, #(FPCR_GUEST_BITS & 0xffff)
    movk w11, #(FPCR_GUEST_BITS >> 16), lsl #16
    and w10, w10, w11
    // The host's register, which is what the FP gadgets actually round by.
    // Storing the value and stopping meant a guest's fesetround was recorded,
    // read back correctly by fegetround, and ignored by every arithmetic
    // instruction after it.
    msr fpcr, x10
    // Then read it **back** and keep that: of what the guest may set, the host
    // drops what it does not have, and the arithmetic is the host's. Keeping
    // the value written told a guest that a field was in effect when it was not.
    mrs x11, fpcr
    // Except FZ16. Half-precision arithmetic is done in software
    // (`asbestos_features::fp16`), so that bit is the guest's whether or not the
    // host has it: an A9 reads it back clear.
    and w10, w10, #0x80000
    orr w10, w10, w11
    str w10, [_cpu, #CPU_fpcr]
    gret

/*
 * FPSR holds the cumulative exception flags, which accumulate in the host's register
 * as the FP gadgets run. So it is that one which is cleared, and which is read: a guest
 * reading cpu_state saw only what it had written there itself, and fetestexcept never
 * reported an inexact or overflow that had actually happened.
 */
.gadget msr_fpsr
    written_register
    str w10, [_cpu, #CPU_fpsr]
    msr fpsr, x10
    gret
.gadget mrs_fpsr
    mrs x10, fpsr
    str w10, [_cpu, #CPU_fpsr]
    read_register

/* The host's virtual counter, which is the same hardware. */
.gadget mrs_cntvct
    mrs x10, cntvct_el0
    read_register
.gadget mrs_cntfrq
    mrs x10, cntfrq_el0
    read_register
