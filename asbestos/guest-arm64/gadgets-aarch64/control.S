/*
 * ARM64 guest control flow
 *
 * Every branch ends its block, and its last words are the *slots*: one for each
 * place it can go. A slot holds the guest address with bit 63 set until the
 * block cache chains it, and the target block's code from then on.
 *
 * How the operands are packed in _ops, here and in the other files
 * (crates/asbestos/gen's `slot::ops`):
 *
 *   bits  0-31  where the first source is, a byte offset from _cpu, so that
 *               `ldr x, [_cpu, w22, uxtw]` reads it
 *   bits 32-39  the second source, in eights: `ldr x, [_cpu, x, lsl #3]`
 *   bits 40-47  the destination, in eights
 *   bits 48-63  an immediate, signed or not
 *
 * XZR and SP are places like any other: fiber_frame.zero and .sink, and
 * cpu_state.sp. The decoder knows which one register 31 is.
 */

#include "gadgets.h"

.text

/*
 * Go where a slot says: _pc is the slot's word.
 *
 * This runs once a block, which is every four or five guest instructions, so
 * nothing is here that something else can do:
 *
 * - `last_code` is the only record of which block is running. Whoever needs the
 *   block's address -- a fault, a crash -- reads it out of the block's header.
 *   The address was stored too, on every block, until 2026-12-26.
 * - _left counts the blocks down to the next look at what other threads want.
 *   The poke flag was loaded and tested here as well; a poke is now noticed
 *   within BLOCKS_PER_ENTRY blocks, which is some tens of microseconds, by the
 *   dispatch loop, which has to look at it anyway.
 */
.macro chain
    tbnz _pc, #63, unchained
    subs _left, _left, #1
    b.eq out_of_blocks
    str _pc, [_cpu, #LOCAL_last_code]
    gret
.endm

/*
 * The slot is not chained. The dispatch loop finds or compiles the block, and
 * chains it to the one in `last_code`.
 */
unchained:
    and x8, _pc, #0x0000ffffffffffff
    str x8, [_cpu, #CPU_pc]
    b fiber_ret

/* Out of blocks, with the next one known: its address is in its header. */
out_of_blocks:
    ldur x8, [_pc, #(-FIBER_BLOCK_code + FIBER_BLOCK_addr)]
    str x8, [_cpu, #CPU_pc]
    b fiber_ret

/*
 * The two ways a condition goes. \branch is what branches if it holds, up to where to.
 * _pc points at the two slots, the one to take if it does first.
 */
.macro chain_if branch:vararg
    \branch 1f
    ldr _pc, [_pc, #8]
    chain
1:  ldr _pc, [_pc]
    chain
.endm

/*
 * The conditions come in pairs that are each other's opposite, so there is a
 * gadget for the even one of each and the decoder swaps the slots for the odd
 * one (`Gen::on_condition`).
 */
.macro for_each_condition what:req, args:vararg
.irp cond, eq, cs, mi, vs, hi, ge, gt
    \what \cond, \args
.endr
.endm

/*
 * B
 * Code stream: [gadget][slot]
 */
.gadget branch
    mov _pc, _ops
    chain

/*
 * B.cond
 * Code stream: [gadget][slot if it holds][slot if not]
 */
.macro make_bcond cond, args:vararg
.gadget bcond_\cond
    load_flags
    b.\cond 1f
    ldr _pc, [_pc]
    chain
1:  mov _pc, _ops
    chain
.endm
for_each_condition make_bcond

/*
 * SUBS, or CMP, and the B.cond after it: the commonest pair there is.
 * Code stream: [gadget][ops][slot if it holds][slot if not]
 *
 * For an immediate or a register, 64 bits or 32, with the result kept or not. And
 * for the two registers the other way round, `ger`, so that the one that the
 * instruction before has made is the one that _value is: a comparison of something
 * with what was just loaded is as common as of that with something.
 */
.macro make_compare cond, name, kind, w, keep
.gadget \name\()_bcond_\cond
    first
    .ifc \kind,imm
        asr x11, _ops, #48
    .else
        second x11
    .endif
    .ifc \kind,ger
        subs \w\()10, \w\()11, \w\()10
    .else
        subs \w\()10, \w\()10, \w\()11
    .endif
    .if \keep
        ubfx x12, _ops, #40, #8
        str _value, [_cpu, x12, lsl #3]
    .endif
    store_flags
    chain_if b.\cond
.endm
for_each_condition make_compare, fused_cmp,        imm, x, 0
for_each_condition make_compare, fused_cmp32,      imm, w, 0
for_each_condition make_compare, fused_subs,       imm, x, 1
for_each_condition make_compare, fused_subs32,     imm, w, 1
for_each_condition make_compare, fused_cmp_reg,    reg, x, 0
for_each_condition make_compare, fused_cmp32_reg,  reg, w, 0
for_each_condition make_compare, fused_cmp_ger,    ger, x, 0
for_each_condition make_compare, fused_cmp32_ger,  ger, w, 0
for_each_condition make_compare, fused_subs_reg,   reg, x, 1
for_each_condition make_compare, fused_subs32_reg, reg, w, 1

/*
 * AND Wd, Wn, #mask; CMP Wd, #imm; B.cond: the test of a type flag, which is the
 * commonest three in CPython.
 * Code stream: [gadget][ops][mask][slot if it holds][slot if not]
 *
 * mi and vs are not made: they read N and V, which nothing after a mask does.
 */
.macro make_and_compare cond, args:vararg
.gadget fused_and_cmp32_bcond_\cond
    first
    ldr x12, [_pc], #8
    and x10, x10, x12
    ubfx x12, _ops, #40, #8
    str _value, [_cpu, x12, lsl #3]
    lsr x11, _ops, #48
    cmp w10, w11
    store_flags
    chain_if b.\cond
.endm
.irp cond, eq, cs, hi, ge, gt
    make_and_compare \cond
.endr

/*
 * CBZ, and CBNZ with the slots swapped.
 * Code stream: [gadget][where Rt is][slot if zero][slot if not]
 */
.macro make_cbz name, w
.gadget \name
    first
    chain_if cbz \w\()10,
.endm
make_cbz cbz_64, x
make_cbz cbz_32, w

/*
 * TBZ, and TBNZ with the slots swapped.
 * Code stream: [gadget][ops, with the bit as the immediate][slot if clear][slot if set]
 */
.gadget tbz
    first
    lsr x11, _ops, #48
    lsr x10, x10, x11
    chain_if tbz w10, #0,

/*
 * Calls. What a RET needs to go straight on is in the call's own code stream,
 * and `ret_cache` remembers where that is, by the return address:
 *
 *   [this block's code][return address][slot of the return site]
 *
 * It points at the second of them, as _pc does then. \ret holds the return address
 * already, for x30.
 */
.macro remember_call ret
    str \ret, [_cpu, #(CPU_x0 + 30*8)]
    ubfx x12, \ret, #4, #12
    add x13, _cpu, x12, lsl #3
    str _pc, [x13, #LOCAL_ret_cache]
.endm

/*
 * BL
 * Code stream: [gadget][this block's code][return address][slot of the return site][slot]
 */
.gadget branch_link
    ldr x8, [_pc]
    remember_call x8
    ldr _pc, [_pc, #16]
    chain

/*
 * Macro: chain_to_address
 * Go to the guest address in x10, which came out of a register.
 *
 * What the dispatch loop does for one, nearly every time, is find the block in
 * the per-thread cache. This is that lookup and the two questions the loop asks
 * before trusting it, in the same terms:
 *
 *   - the block in the slot is the one for this pc (`cache_slot`, `block_for`);
 *   - nothing has been invalidated since the cache was filled
 *     (`block_cache_stale`). So a block the loop would not run is not run here,
 *     and a guest that rewrote its code sees the new code at the next branch.
 *
 * Why the pointer may be followed at all, retired or not: it was put in the
 * cache by this thread, and a block is freed only by whoever holds the write
 * side of `jetsam_lock`, which this thread holds for reading for its whole
 * quantum. What was retired and freed between two quanta moved
 * `invalidate_gen` first, and the loop empties the cache on that before the
 * first gadget of the next. See `Run::new`.
 *
 * The top byte is ignored, as the CPU ignores it on an instruction fetch (TBI):
 * a call through a tagged pointer runs its target on a real arm64 kernel. Bits
 * 55:48 are *not* ignored -- a branch with any of them set faults there, at that
 * address -- so they are kept for the dispatch loop to refuse. They were masked
 * with the top byte until 2026-10-18, which ran `blr 0x0001000000004000` at
 * 0x4000 instead of faulting (tests/guest bad_pc_addr).
 */
.macro chain_to_address
    and x10, x10, #0x00ffffffffffffff
    eor x11, x10, x10, lsr #12
    and x11, x11, #(FIBER_CACHE_SIZE - 1)
    add x12, _tlb, #(TLB_block_cache - TLB_entries)
    ldr x9, [x12, x11, lsl #3]
    cbz x9, to_address
    ldr x11, [x9, #FIBER_BLOCK_addr]
    cmp x11, x10
    b.ne to_address
    add x12, x12, #(TLB_block_cache_gen - TLB_block_cache)
    ldr w11, [x12]
    ldr x12, [_cpu, #LOCAL_invalidate_gen]
    cbz x12, to_address
    ldr w12, [x12]
    cmp w11, w12
    b.ne to_address
    add _pc, x9, #FIBER_BLOCK_code
    chain
.endm

/* The dispatch loop has to find the block at x10. */
to_address:
    str x10, [_cpu, #CPU_pc]
    b fiber_ret

/*
 * BR, and a RET through another register than x30
 * Code stream: [gadget][where Rn is]
 */
.gadget branch_reg
    first
    chain_to_address

/*
 * BLR
 * Code stream: [gadget][this block's code][return address][slot of the return site][where Rn is]
 *
 * Rn is read first, because it may be x30.
 */
.gadget branch_link_reg
    ldr x9, [_pc, #16]
    ldr x10, [_cpu, x9]
    ldr x8, [_pc]
    remember_call x8
    chain_to_address

/*
 * RET
 * Code stream: [gadget][where x30 is]
 *
 * To the call this thread made from there, if it remembers one. Counted, as every
 * way into a block is: a return to itself was not until 2026-12-26, for want of
 * a branch, and `bl f; L: ret; f: ret` went round at L for ever. Nothing stops a
 * thread that does not come out, SIGKILL neither, and it holds the lock that the
 * next `mmap` of its process waits for.
 *
 * x30 is loaded from where it always is, and not from where the operand says, which is
 * the same place. What is loaded here is where _pc goes, so with `first` each return
 * would wait for the operand, which waits for _pc: a load more in the one chain that
 * nothing can be done ahead of. It was 2.5 ns a call on a Neoverse-N2.
 */
.gadget ret
    ldr _value, [_cpu, #(CPU_x0 + 30*8)]
    ubfx x12, x10, #4, #12
    add x13, _cpu, x12, lsl #3
    ldr x14, [x13, #LOCAL_ret_cache]
    cbz x14, ret_elsewhere
    ldp x9, x11, [x14]              // the return address, and its slot
    cmp x9, x10
    b.ne ret_elsewhere
    mov _pc, x11
    tbnz _pc, #63, ret_unchained
    subs _left, _left, #1
    b.eq out_of_blocks
    str _pc, [_cpu, #LOCAL_last_code]
    gret
ret_unchained:
    // The slot is the calling block's, so that is the one to chain it from.
    ldr x8, [x14, #-8]
    str x8, [_cpu, #LOCAL_last_code]
    b unchained
ret_elsewhere:
    chain_to_address

/*
 * System call (SVC)
 * Code stream: [gadget][next pc]
 */
.gadget svc
    str _ops, [_cpu, #CPU_pc]
    mov w0, #INT_SYSCALL
    b fiber_exit

/*
 * CSEL, CSINC, CSINV and CSNEG: one gadget per operation and condition, as the
 * branches have and for the same reason -- the decoder knows the condition, so a
 * jump table on it is an indirect branch for nothing. AL and NV are the decoder's.
 * Code stream: [gadget][ops][the mask of the result, all ones or the low half]
 *
 * The operation is done at 64 bits either way, since none of the four carries
 * downwards.
 *
 * These were four gadgets of thirty instructions each until 2026-12-25.
 */
.macro make_select op
.irp cond, eq, ne, cs, cc, mi, pl, vs, vc, hi, ls, ge, lt, gt, le
.gadget \op\()_\cond
    first
    second x11
    ldr x13, [_pc], #8
    load_flags
    \op x10, x10, x11, \cond
    and x10, x10, x13
    result
.endr
.endm

make_select csel
make_select csinc
make_select csinv
make_select csneg

/*
 * gadget_prebuilt_entry — entry point for a "prebuilt gadget" (specialized block).
 *
 * A registered guest function's whole block is replaced by ONE giant gadget:
 * this trampoline, which calls a native C spec_fn(cpu, tlb) that reproduces
 * the guest function's logic (reading/writing cpu_state regs + guest memory
 * via the TLB — all state stays in guest semantics), then resumes the guest
 * at the return address.
 *
 * Code stream layout:  [&gadget_prebuilt_entry][spec_fn ptr]
 * On entry _ops is spec_fn, and callee-saved.
 *
 * The prebuilt gadget covers a whole leaf function (entry .. ret), so it resumes
 * the guest at the return address = guest LR (x30), i.e. it emulates the ret.
 * spec_fn must not clobber guest x30 (leaf functions don't).
 *
 * Register convention on entry: _cpu=x1, _tlb=x2(+TLB_entries), _pc=x28.
 * spec_fn is called with C ABI args (cpu, tlb-original-ptr).
 */
.gadget prebuilt_entry
    leave_gadgets
    mov x0, _cpu                // arg0 = cpu_state*
    sub x1, _tlb, #TLB_entries  // arg1 = original tlb* (undo the +TLB_entries)
    blr _ops                    // spec_fn(cpu, tlb)
    enter_gadgets
    ldr x8, [_cpu, #(CPU_x0 + 30*8)]  // guest x30 (LR) = return address
    str x8, [_cpu, #CPU_pc]     // guest PC = LR (emulate ret)
    mvn w0, wzr                 // INT_NONE
    b fiber_exit                // back to dispatch loop (handles chain/timer)
