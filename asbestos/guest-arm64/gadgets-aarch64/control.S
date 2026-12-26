/*
 * ARM64 Guest Control Flow Gadgets
 *
 * These gadgets handle branches, calls, and returns for ARM64 guest code.
 *
 * Block chaining works by storing a fake_ip (guest PC with bit 63 set) in the
 * code stream. When a block is chained, this value is replaced with a pointer
 * to the target block's code. The fiber_ret_chain routine checks bit 63 to
 * determine whether to continue executing gadgets or return to the main loop.
 */

#include "gadgets.h"

// External symbols from entry.S
.extern fiber_ret_chain
.extern fiber_ret
.extern fiber_exit

.text

/*
 * Macro: inline_chain reg
 * Inlines the fiber_ret_chain fast path for a chained block pointer in \reg.
 * Avoids the overhead of branching to fiber_ret_chain and its redundant tbnz check.
 *
 * \reg must contain either:
 *   - A chained block->code pointer (bit 63 clear)
 *   - A fake_ip (bit 63 set) — handled by branching to unchained label
 *
 * Uses labels: \@ generates unique labels via local label suffix.
 * CPU_pc is set from block->addr (not truncated pointer).
 */
.macro inline_chain reg, unchained_label
#ifdef DISABLE_BLOCK_CHAINING
    // Block chaining disabled — always go through main loop
    b \unchained_label
#else
    tbnz \reg, #63, \unchained_label
    // Chained fast path — poke check + periodic timer
    ldr x11, [\reg, #(-FIBER_BLOCK_code + FIBER_BLOCK_addr)]
    str x11, [_cpu, #CPU_pc]
    // Increment cycle counter; exit to main loop every 1024 cycles for timer check
    ldr w8, [_cpu, #CPU_cycle]
    add w8, w8, #1
    str w8, [_cpu, #CPU_cycle]
    tst w8, #0x3ff
    b.eq 7778f
    // Check poke flag
    ldr x8, [_cpu, #CPU_poked_ptr]
    ldrb w8, [x8]
    cbnz w8, 7778f
    sub x8, \reg, #FIBER_BLOCK_code
    str x8, [_cpu, #LOCAL_last_block]
    mov _pc, \reg
    gret
7778:   // poke or timer — exit to main loop
    mov _pc, \reg
    b fiber_ret
#endif
.endm

/*
 * Macro: indirect_branch miss
 * Runs the block for the guest pc in x10, which is already in CPU_pc, or goes
 * to \miss, which returns to the dispatch loop.
 *
 * BR, BLR and a RET whose call was not a BL used to go back to the loop always,
 * and what the loop does for them, nearly every time, is find the block in the
 * per-thread cache. This is that lookup and the two questions the loop asks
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
 * The poke, the 1024-block exit and `last_block` are inline_chain's, as for a
 * chained branch: a thread that only ever branches indirectly still leaves.
 */
.macro indirect_branch miss
    eor x11, x10, x10, lsr #12
    and x11, x11, #(FIBER_CACHE_SIZE - 1)
    add x12, _tlb, #(TLB_block_cache - TLB_entries)
    ldr x9, [x12, x11, lsl #3]
    cbz x9, \miss
    ldr x11, [x9, #FIBER_BLOCK_addr]
    cmp x11, x10
    b.ne \miss
    add x12, x12, #(TLB_block_cache_gen - TLB_block_cache)
    ldr w11, [x12]
    ldr x12, [_cpu, #LOCAL_invalidate_gen]
    cbz x12, \miss
    ldr w12, [x12]
    cmp w11, w12
    b.ne \miss
    add x9, x9, #FIBER_BLOCK_code
    inline_chain x9, \miss
.endm

/*
 * Unconditional branch (B)
 * Code stream: [gadget addr][fake_target (64-bit)]
 *
 * The target is stored as (guest_pc | (1<<63)) initially.
 * When chained, it becomes a pointer to the target block's code.
 */
.gadget branch
    // Load the target (either fake_ip or block->code pointer)
    ldr x9, [_pc]
    inline_chain x9, 1f
1:  // Unchained: guest PC is the low 48 bits of fake_ip
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

/*
 * Branch with link (BL)
 * Code stream: [gadget addr][block_self_ptr][return_addr][fake_return_cont][fake_target]
 *
 * _pc layout after gret:
 *   _pc[0] = block self-pointer (for RET to set last_block)
 *   _pc[1] = return address (next instruction after BL)
 *   _pc[2] = return continuation (fake_ip or chained return-site block->code)
 *   _pc[3] = call target (fake_ip or chained callee block->code)
 *
 * ret_cache stores _pc so RET can find all fields.
 */
.gadget branch_link
    // Load return address from _pc[1]
    ldr x8, [_pc, #8]
    // Save return address to X30
    str x8, [_cpu, #(CPU_x0 + 30*8)]
#ifndef DISABLE_RET_CACHE
    // Store _pc in ret_cache keyed by return address
    ubfx w12, w8, #4, #12
    add x13, _cpu, #LOCAL_ret_cache
    str _pc, [x13, x12, lsl #3]
#endif
    // Load call target from _pc[3]
    ldr x9, [_pc, #24]
    inline_chain x9, 1f
1:  // Unchained: guest PC is the low 48 bits of fake_ip
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

/*
 * Branch to register (BR)
 * Code stream: [gadget addr][rn (64-bit)]
 *
 * The target is not known until it runs, so there is no slot to chain: the
 * block comes from the per-thread cache. See indirect_branch.
 */
.gadget branch_reg
    ldr x8, [_pc]           // rn
    and x8, x8, #0x1f
    add x9, _cpu, #CPU_x0
    ldr x10, [x9, x8, lsl #3]

    // The top byte is ignored, as the CPU ignores it on an instruction
    // fetch (TBI): a call through a tagged pointer runs its target on a real
    // arm64 kernel. Bits 55:48 are *not* ignored -- a branch with any of them
    // set faults there, at that address -- so they are kept for the dispatch
    // loop to refuse. They were masked with the top byte until 2026-10-18,
    // which ran `blr 0x0001000000004000` at 0x4000 instead of faulting
    // (tests/guest bad_pc_addr).
    and x10, x10, #0x00ffffffffffffff
    str x10, [_cpu, #CPU_pc]
    indirect_branch branch_reg_miss
branch_reg_miss:
    b fiber_ret

/*
 * Branch to register with link (BLR)
 * Code stream: [gadget addr][rn (64-bit)][return addr (64-bit)]
 */
.gadget branch_link_reg
    ldr x8, [_pc]           // rn
    add _pc, _pc, #8
    ldr x11, [_pc]          // return address

    and x8, x8, #0x1f
    add x9, _cpu, #CPU_x0
    ldr x10, [x9, x8, lsl #3]

    // Save return address to X30
    str x11, [_cpu, #(CPU_x0 + 30*8)]

    // The top byte only; see branch_reg.
    and x10, x10, #0x00ffffffffffffff
    str x10, [_cpu, #CPU_pc]
    indirect_branch branch_link_reg_miss
branch_link_reg_miss:
    b fiber_ret

/*
 * Return (RET)
 * Code stream: [gadget addr][rn (64-bit, usually 30)]
 *
 * Uses return address cache to stay in JIT when possible.
 * BL stores _pc in ret_cache, where:
 *   _pc[0] = block_self_ptr  (BL's block, for last_block when unchained)
 *   _pc[1] = return_addr     (for validation)
 *   _pc[2] = return_cont     (return-site block->code or fake_ip)
 */
.gadget ret
    ldr x8, [_pc]           // rn
    and x8, x8, #0x1f
    add x9, _cpu, #CPU_x0
    ldr x10, [x9, x8, lsl #3]   // x10 = return address (guest PC)
    // The top byte only; see branch_reg.
    and x10, x10, #0x00ffffffffffffff
    str x10, [_cpu, #CPU_pc]
#ifndef DISABLE_RET_CACHE
    // Look up return address in ret_cache
    ubfx w12, w10, #4, #12
    add x13, _cpu, #LOCAL_ret_cache
    ldr x14, [x13, x12, lsl #3]  // x14 = saved _pc from BL
    // Cache miss?
    cbz x14, ret_no_cache
    // Validate: saved return_addr must match actual return address
    ldr x9, [x14, #8]            // x14[1] = return_addr
    cmp x10, x9
    b.ne ret_no_cache
    // Cache hit — load return continuation
    ldr _pc, [x14, #16]          // x14[2] = return_cont (block->code or fake_ip)
    // Check if return_cont is chained (bit 63 clear = valid block->code)
    tbnz _pc, #63, ret_unchained
    // Chained cache hit — continue immediately (no poke check, matches x86)
    // Poke will be caught at the next branch via inline_chain
    sub x8, _pc, #FIBER_BLOCK_code
    str x8, [_cpu, #LOCAL_last_block]
    gret
ret_unchained:
    // Return continuation not yet chained — set last_block to BL's block
    // so main loop can patch the return_cont on next dispatch
    ldr x8, [x14]                // x14[0] = block_self_ptr
    str x8, [_cpu, #LOCAL_last_block]
    b fiber_ret
ret_no_cache:
#endif
    // Not a call this thread made with a BL it remembers: a BLR's, or a return
    // address the slot has been reused over. x10 is still the target.
    indirect_branch ret_miss
ret_miss:
    b fiber_ret

/*
 * Compare and branch if zero (CBZ)
 * Code stream: [gadget addr][rt | sf<<8 (64-bit)][fake_target (64-bit)][fake_fallthrough (64-bit)]
 */
.gadget cbz
    ldr x8, [_pc]           // rt | sf<<8
    add _pc, _pc, #8
    ldr x9, [_pc]           // target (fake_ip or chained)
    add _pc, _pc, #8
    ldr x10, [_pc]          // fallthrough (fake_ip or chained)

    and x11, x8, #0x1f      // rt
    ubfx x12, x8, #8, #1    // sf

    // Load register value
    add x13, _cpu, #CPU_x0
    cmp x11, #31
    b.eq 1f
    ldr x14, [x13, x11, lsl #3]
    b 2f
1:  mov x14, #0
2:
    // For 32-bit, only check low 32 bits
    cbz x12, 3f
    b 4f
3:  and x14, x14, #0xffffffff
4:
    // Check if zero and select target
    cbz x14, cbz_taken
    // Not zero - use fallthrough (x10)
    inline_chain x10, cbz_nt_unchained
cbz_nt_unchained:
    and x11, x10, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x10
    b fiber_ret_chain
cbz_taken:
    // Zero - use target (x9)
    inline_chain x9, cbz_t_unchained
cbz_t_unchained:
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

/*
 * Compare and branch if not zero (CBNZ)
 * Code stream: [gadget addr][rt | sf<<8 (64-bit)][fake_target (64-bit)][fake_fallthrough (64-bit)]
 */
.gadget cbnz
    ldr x8, [_pc]
    add _pc, _pc, #8
    ldr x9, [_pc]           // target
    add _pc, _pc, #8
    ldr x10, [_pc]          // fallthrough

    and x11, x8, #0x1f
    ubfx x12, x8, #8, #1

    add x13, _cpu, #CPU_x0
    cmp x11, #31
    b.eq 1f
    ldr x14, [x13, x11, lsl #3]
    b 2f
1:  mov x14, #0
2:
    cbz x12, 3f
    b 4f
3:  and x14, x14, #0xffffffff
4:
    cbnz x14, cbnz_taken
    // Zero - use fallthrough (x10)
    inline_chain x10, cbnz_nt_unchained
cbnz_nt_unchained:
    and x11, x10, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x10
    b fiber_ret_chain
cbnz_taken:
    // Not zero - use target (x9)
    inline_chain x9, cbnz_t_unchained
cbnz_t_unchained:
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

/*
 * Specialized CBZ/CBNZ gadgets (rt!=31, sf known at compile time)
 *
 * Saves ~8 instructions vs generic by eliminating XZR check and sf check.
 * Code stream: [gadget addr][rt (64-bit)][fake_target (64-bit)][fake_fallthrough (64-bit)]
 * gen.c emits these when rt!=31, falls back to generic gadget_cbz/gadget_cbnz for rt==31.
 */

// CBZ Xt, target (64-bit, rt!=31)
.gadget cbz_64
    ldr x8, [_pc]              // rt
    add _pc, _pc, #8
    ldr x9, [_pc]              // target
    add _pc, _pc, #8
    ldr x10, [_pc]             // fallthrough
    add x13, _cpu, #CPU_x0
    ldr x14, [x13, x8, lsl #3] // load 64-bit register value
    cbz x14, cbz_64_taken
    inline_chain x10, cbz_64_nt_unchained
cbz_64_nt_unchained:
    and x11, x10, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x10
    b fiber_ret_chain
cbz_64_taken:
    inline_chain x9, cbz_64_t_unchained
cbz_64_t_unchained:
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

// CBZ Wt, target (32-bit, rt!=31)
.gadget cbz_32
    ldr x8, [_pc]
    add _pc, _pc, #8
    ldr x9, [_pc]
    add _pc, _pc, #8
    ldr x10, [_pc]
    add x13, _cpu, #CPU_x0
    ldr x14, [x13, x8, lsl #3] // load 64-bit, check only low 32
    cbz w14, cbz_32_taken       // w14 tests only lower 32 bits
    inline_chain x10, cbz_32_nt_unchained
cbz_32_nt_unchained:
    and x11, x10, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x10
    b fiber_ret_chain
cbz_32_taken:
    inline_chain x9, cbz_32_t_unchained
cbz_32_t_unchained:
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

// CBNZ Xt, target (64-bit, rt!=31)
.gadget cbnz_64
    ldr x8, [_pc]
    add _pc, _pc, #8
    ldr x9, [_pc]
    add _pc, _pc, #8
    ldr x10, [_pc]
    add x13, _cpu, #CPU_x0
    ldr x14, [x13, x8, lsl #3]
    cbnz x14, cbnz_64_taken
    inline_chain x10, cbnz_64_nt_unchained
cbnz_64_nt_unchained:
    and x11, x10, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x10
    b fiber_ret_chain
cbnz_64_taken:
    inline_chain x9, cbnz_64_t_unchained
cbnz_64_t_unchained:
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

// CBNZ Wt, target (32-bit, rt!=31)
.gadget cbnz_32
    ldr x8, [_pc]
    add _pc, _pc, #8
    ldr x9, [_pc]
    add _pc, _pc, #8
    ldr x10, [_pc]
    add x13, _cpu, #CPU_x0
    ldr x14, [x13, x8, lsl #3]
    cbnz w14, cbnz_32_taken
    inline_chain x10, cbnz_32_nt_unchained
cbnz_32_nt_unchained:
    and x11, x10, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x10
    b fiber_ret_chain
cbnz_32_taken:
    inline_chain x9, cbnz_32_t_unchained
cbnz_32_t_unchained:
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

/*
 * Conditional branch (B.cond)
 * Code stream: [gadget addr][cond (64-bit)][fake_target (64-bit)][fake_fallthrough (64-bit)]
 *
 * Condition codes (cond field):
 *   0000 (0)  EQ - Equal (Z==1)
 *   0001 (1)  NE - Not equal (Z==0)
 *   0010 (2)  CS/HS - Carry set / Unsigned higher or same (C==1)
 *   0011 (3)  CC/LO - Carry clear / Unsigned lower (C==0)
 *   0100 (4)  MI - Minus / Negative (N==1)
 *   0101 (5)  PL - Plus / Positive or zero (N==0)
 *   0110 (6)  VS - Overflow set (V==1)
 *   0111 (7)  VC - Overflow clear (V==0)
 *   1000 (8)  HI - Unsigned higher (C==1 && Z==0)
 *   1001 (9)  LS - Unsigned lower or same (C==0 || Z==1)
 *   1010 (10) GE - Signed greater or equal (N==V)
 *   1011 (11) LT - Signed less than (N!=V)
 *   1100 (12) GT - Signed greater than (Z==0 && N==V)
 *   1101 (13) LE - Signed less than or equal (Z==1 || N!=V)
 *   1110 (14) AL - Always (unconditional)
 *   1111 (15) NV - (reserved, treated as AL)
 */
// **Nothing emits this.** `crates/asbestos/gen/src/branch.rs` names
// `gadget_bcond_eq`, `gadget_bcond_ne` and the rest of the per-condition
// family directly, so the jump table below is unreachable and so is the
// `br x11` that reads it. Found on 2026-09-06 by listing the `.gadget` labels
// no decoder names.
//
// Kept rather than removed because it is not three lines: the table branches
// to local `bcond_eq:`-style labels, which share their spelling with the
// *gadget* symbols the macro at the bottom of this file defines and are a
// different thing, and `bcond_taken`/`bcond_not_taken` go with them. Removing
// it correctly means reading that whole block, for one gadget.
.gadget bcond
    ldr x8, [_pc]           // cond
    add _pc, _pc, #8
    ldr x9, [_pc]           // target (fake_ip or chained)
    add _pc, _pc, #8
    ldr x10, [_pc]          // fallthrough (fake_ip or chained)

    // Extract condition code BEFORE loading flags
    and x8, x8, #0xf
    adr x11, bcond_table
    add x11, x11, x8, lsl #2    // Each branch is 4 bytes

    // Load NZCV flags from cpu state into host NZCV register
    // This must be the LAST thing before the conditional branch
    load_flags

    br x11

    .align 2
bcond_table:
    b bcond_eq      // 0: EQ
    b bcond_ne      // 1: NE
    b bcond_cs      // 2: CS/HS
    b bcond_cc      // 3: CC/LO
    b bcond_mi      // 4: MI
    b bcond_pl      // 5: PL
    b bcond_vs      // 6: VS
    b bcond_vc      // 7: VC
    b bcond_hi      // 8: HI
    b bcond_ls      // 9: LS
    b bcond_ge      // 10: GE
    b bcond_lt      // 11: LT
    b bcond_gt      // 12: GT
    b bcond_le      // 13: LE
    b bcond_al      // 14: AL
    b bcond_al      // 15: NV (treat as AL)

bcond_eq:
    b.eq bcond_taken
    b bcond_not_taken
bcond_ne:
    b.ne bcond_taken
    b bcond_not_taken
bcond_cs:
    b.cs bcond_taken
    b bcond_not_taken
bcond_cc:
    b.cc bcond_taken
    b bcond_not_taken
bcond_mi:
    b.mi bcond_taken
    b bcond_not_taken
bcond_pl:
    b.pl bcond_taken
    b bcond_not_taken
bcond_vs:
    b.vs bcond_taken
    b bcond_not_taken
bcond_vc:
    b.vc bcond_taken
    b bcond_not_taken
bcond_hi:
    b.hi bcond_taken
    b bcond_not_taken
bcond_ls:
    b.ls bcond_taken
    b bcond_not_taken
bcond_ge:
    b.ge bcond_taken
    b bcond_not_taken
bcond_lt:
    b.lt bcond_taken
    b bcond_not_taken
bcond_gt:
    b.gt bcond_taken
    b bcond_not_taken
bcond_le:
    b.le bcond_taken
    b bcond_not_taken
bcond_al:
    b bcond_taken

bcond_taken:
    // x9 = target (fake_ip or chained block->code)
    inline_chain x9, bcond_taken_unchained
bcond_taken_unchained:
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

bcond_not_taken:
    // x10 = fallthrough (fake_ip or chained block->code)
    inline_chain x10, bcond_not_taken_unchained
bcond_not_taken_unchained:
    and x11, x10, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x10
    b fiber_ret_chain

/*
 * System call (SVC)
 * Code stream: [gadget addr][next_pc (64-bit)]
 *
 * Sets guest PC to next instruction before exiting.
 */
.gadget svc
    ldr x8, [_pc]           // Load next instruction address
    str x8, [_cpu, #CPU_pc] // Store as guest PC
    mov w0, #INT_SYSCALL
    b fiber_exit

/*
 * CSEL, CSINC, CSINV and CSNEG: one gadget per operation and condition, as the
 * branches have below and for the same reason -- the decoder knows the
 * condition, so a jump table on it is an indirect branch for nothing.
 * Code stream: [gadget addr][rd | rn<<16 | rm<<32][width]
 *
 * The three operands are offsets from _cpu rather than register numbers, so
 * XZR needs no test: a source of 31 names `fiber_frame.zero`, which is what half
 * the uses of this family are (CSET is CSINC Xd, XZR, XZR). A destination of 31,
 * and AL and NV, are the decoder's. `width` is the mask of the result, all ones
 * or the low half; the operation is done at 64 bits either way, since none of the
 * four carries downwards.
 *
 * These were four gadgets of thirty instructions each until 2026-12-25.
 */
.macro make_select op
.irp cond, eq, ne, cs, cc, mi, pl, vs, vc, hi, ls, ge, lt, gt, le
.gadget \op\()_\cond
    ldp x8, x9, [_pc], #16
    and x10, x8, #0xffff
    ubfx x11, x8, #16, #16
    ubfx x12, x8, #32, #16
    ldr x14, [_cpu, x11]
    ldr x15, [_cpu, x12]
    load_flags
    \op x14, x14, x15, \cond
    and x14, x14, x9
    str x14, [_cpu, x10]
    gret
.endr
.endm

make_select csel
make_select csinc
make_select csinv
make_select csneg

/*
 * Test bit and branch if zero (TBZ)
 * Code stream: [gadget addr][rt | bit<<8 (64-bit)][fake_target (64-bit)][fake_fallthrough (64-bit)]
 *
 * TBZ Rt, #imm, label
 * If bit[imm] of Rt is 0: branch to label
 * Otherwise: continue to next instruction
 */
.gadget tbz
    ldr x8, [_pc]           // rt | bit<<8
    add _pc, _pc, #8
    ldr x9, [_pc]           // target (fake_ip or chained)
    add _pc, _pc, #8
    ldr x10, [_pc]          // fallthrough (fake_ip or chained)

    and x11, x8, #0x1f      // rt
    ubfx x12, x8, #8, #6    // bit position (0-63)

    // Load register value
    add x13, _cpu, #CPU_x0
    cmp x11, #31
    b.eq 1f
    ldr x14, [x13, x11, lsl #3]
    b 2f
1:  mov x14, #0
2:
    // Create mask for the bit position
    mov x15, #1
    lsl x15, x15, x12       // x15 = 1 << bit_position

    // Test the bit
    tst x14, x15
    b.ne tbz_not_taken      // bit is set (1) - not zero, fall through
    // Bit is zero - take branch (x9)
    inline_chain x9, tbz_t_unchained
tbz_t_unchained:
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

tbz_not_taken:
    // bit is set - fall through (x10)
    inline_chain x10, tbz_nt_unchained
tbz_nt_unchained:
    and x11, x10, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x10
    b fiber_ret_chain

/*
 * Test bit and branch if not zero (TBNZ)
 * Code stream: [gadget addr][rt | bit<<8 (64-bit)][fake_target (64-bit)][fake_fallthrough (64-bit)]
 *
 * TBNZ Rt, #imm, label
 * If bit[imm] of Rt is 1: branch to label
 * Otherwise: continue to next instruction
 */
.gadget tbnz
    ldr x8, [_pc]           // rt | bit<<8
    add _pc, _pc, #8
    ldr x9, [_pc]           // target
    add _pc, _pc, #8
    ldr x10, [_pc]          // fallthrough

    and x11, x8, #0x1f      // rt
    ubfx x12, x8, #8, #6    // bit position

    add x13, _cpu, #CPU_x0
    cmp x11, #31
    b.eq 1f
    ldr x14, [x13, x11, lsl #3]
    b 2f
1:  mov x14, #0
2:
    mov x15, #1
    lsl x15, x15, x12

    tst x14, x15
    b.eq tbnz_not_taken     // bit is zero - fall through
    // Bit is set - take branch (x9)
    inline_chain x9, tbnz_t_unchained
tbnz_t_unchained:
    and x11, x9, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x9
    b fiber_ret_chain

tbnz_not_taken:
    // bit is zero - fall through (x10)
    inline_chain x10, tbnz_nt_unchained
tbnz_nt_unchained:
    and x11, x10, #0xffffffffffff
    str x11, [_cpu, #CPU_pc]
    mov _pc, x10
    b fiber_ret_chain

/*
 * ============================================================
 * Per-condition bcond gadgets
 *
 * Each gadget handles one specific condition code, eliminating the
 * indirect branch (br x11) through the jump table in the generic bcond.
 * Code stream: [gadget addr][target][fallthrough] — no condition word.
 * Reuses existing bcond_taken / bcond_not_taken shared tails.
 * ============================================================
 */

.macro make_bcond name, cond
.gadget bcond_\name
    ldr x9, [_pc]               // target (fake_ip or chained)
    add _pc, _pc, #8
    ldr x10, [_pc]              // fallthrough (fake_ip or chained)
    load_flags
    b.\cond bcond_taken
    b bcond_not_taken
.endm

make_bcond eq, eq
make_bcond ne, ne
make_bcond cs, cs
make_bcond cc, cc
make_bcond mi, mi
make_bcond pl, pl
make_bcond vs, vs
make_bcond vc, vc
make_bcond hi, hi
make_bcond ls, ls
make_bcond ge, ge
make_bcond lt, lt
make_bcond gt, gt
make_bcond le, le

/*
 * ============================================================
 * Fused CMP-imm + B.cond gadgets (OP-4)
 *
 * Combines SUBS(64-bit, rd=31, no-shift) + B.cond into a single
 * gadget dispatch, eliminating 1 gret (2 host insns) per iteration
 * of compare-and-branch loops.
 *
 * Code stream: [gadget addr][rn | imm12<<8][fake_target][fake_fallthrough]
 *   rn: bits 0-4 (base register, must not be 31)
 *   imm12: bits 8-19 (12-bit unsigned immediate)
 *
 * Also handles SUBS with result register (rd != 31):
 *   Code stream: [gadget addr][rd | rn<<8 | imm12<<16][fake_target][fake_fallthrough]
 * ============================================================
 */

/*
 * Fused CMP Xn, #imm + B.cond (rd=31, result discarded)
 * Only sets flags, no result stored.
 */
.macro make_fused_cmp_bcond name, cond
.gadget fused_cmp_bcond_\name
    ldr x8, [_pc]               // rn | imm12<<8
    add _pc, _pc, #8
    ldr x9, [_pc]               // target (fake_ip or chained)
    add _pc, _pc, #8
    ldr x10, [_pc]              // fallthrough (fake_ip or chained)
    and x11, x8, #0x1f          // rn
    ubfx x12, x8, #8, #12       // imm12
    // Load rn value
    add x13, _cpu, #CPU_x0
    ldr x14, [x13, x11, lsl #3]
    // Compare: SUBS with result discarded (CMP)
    subs x15, x14, x12
    // Store flags (N, Z, C, V from host NZCV)
    mrs x16, nzcv
    str w16, [_cpu, #CPU_nzcv]
    // Now do conditional branch using host flags (still live)
    b.\cond bcond_taken
    b bcond_not_taken
.endm

make_fused_cmp_bcond eq, eq
make_fused_cmp_bcond ne, ne
make_fused_cmp_bcond cs, cs
make_fused_cmp_bcond cc, cc
make_fused_cmp_bcond mi, mi
make_fused_cmp_bcond pl, pl
make_fused_cmp_bcond vs, vs
make_fused_cmp_bcond vc, vc
make_fused_cmp_bcond hi, hi
make_fused_cmp_bcond ls, ls
make_fused_cmp_bcond ge, ge
make_fused_cmp_bcond lt, lt
make_fused_cmp_bcond gt, gt
make_fused_cmp_bcond le, le

/*
 * Fused SUBS Xd, Xn, #imm + B.cond (rd != 31, result stored)
 * Stores result AND sets flags, then conditional branch.
 * Code stream: [gadget addr][rd | rn<<8 | imm12<<16][fake_target][fake_fallthrough]
 */
.macro make_fused_subs_bcond name, cond
.gadget fused_subs_bcond_\name
    ldr x8, [_pc]               // rd | rn<<8 | imm12<<16
    add _pc, _pc, #8
    ldr x9, [_pc]               // target
    add _pc, _pc, #8
    ldr x10, [_pc]              // fallthrough
    and x11, x8, #0x1f          // rd
    ubfx x12, x8, #8, #5        // rn
    lsr x13, x8, #16            // imm12
    // Load rn value
    add x14, _cpu, #CPU_x0
    ldr x15, [x14, x12, lsl #3]
    // SUBS: subtract and set flags
    subs x15, x15, x13
    // Store result to rd (before mrs clobbers flags info is preserved)
    str x15, [x14, x11, lsl #3]
    // Store flags (subs flags still live, mrs/str don't affect NZCV)
    mrs x15, nzcv
    str w15, [_cpu, #CPU_nzcv]
    // Conditional branch using host flags (still live from subs)
    b.\cond bcond_taken
    b bcond_not_taken
.endm

make_fused_subs_bcond eq, eq
make_fused_subs_bcond ne, ne
make_fused_subs_bcond cs, cs
make_fused_subs_bcond cc, cc
make_fused_subs_bcond mi, mi
make_fused_subs_bcond pl, pl
make_fused_subs_bcond vs, vs
make_fused_subs_bcond vc, vc
make_fused_subs_bcond hi, hi
make_fused_subs_bcond ls, ls
make_fused_subs_bcond ge, ge
make_fused_subs_bcond lt, lt
make_fused_subs_bcond gt, gt
make_fused_subs_bcond le, le

/*
 * ============================================================
 * 32-bit Fused CMP/SUBS + B.cond gadgets (OP-9)
 *
 * Same as 64-bit versions but uses w-register (32-bit) SUBS.
 * Code stream layout is identical to 64-bit variants.
 * ============================================================
 */

/*
 * Fused CMP Wn, #imm + B.cond (32-bit, rd=31, result discarded)
 * Code stream: [gadget addr][rn | imm12<<8][fake_target][fake_fallthrough]
 */
.macro make_fused_cmp32_bcond name, cond
.gadget fused_cmp32_bcond_\name
    ldr x8, [_pc]               // rn | imm12<<8
    add _pc, _pc, #8
    ldr x9, [_pc]               // target
    add _pc, _pc, #8
    ldr x10, [_pc]              // fallthrough
    and x11, x8, #0x1f          // rn
    ubfx x12, x8, #8, #12       // imm12
    add x13, _cpu, #CPU_x0
    ldr x14, [x13, x11, lsl #3]
    // 32-bit CMP
    subs w15, w14, w12
    mrs x16, nzcv
    str w16, [_cpu, #CPU_nzcv]
    b.\cond bcond_taken
    b bcond_not_taken
.endm

make_fused_cmp32_bcond eq, eq
make_fused_cmp32_bcond ne, ne
make_fused_cmp32_bcond cs, cs
make_fused_cmp32_bcond cc, cc
make_fused_cmp32_bcond mi, mi
make_fused_cmp32_bcond pl, pl
make_fused_cmp32_bcond vs, vs
make_fused_cmp32_bcond vc, vc
make_fused_cmp32_bcond hi, hi
make_fused_cmp32_bcond ls, ls
make_fused_cmp32_bcond ge, ge
make_fused_cmp32_bcond lt, lt
make_fused_cmp32_bcond gt, gt
make_fused_cmp32_bcond le, le

/*
 * Fused SUBS Wd, Wn, #imm + B.cond (32-bit, rd!=31, result stored)
 * Code stream: [gadget addr][rd | rn<<8 | imm12<<16][fake_target][fake_fallthrough]
 */
.macro make_fused_subs32_bcond name, cond
.gadget fused_subs32_bcond_\name
    ldr x8, [_pc]               // rd | rn<<8 | imm12<<16
    add _pc, _pc, #8
    ldr x9, [_pc]               // target
    add _pc, _pc, #8
    ldr x10, [_pc]              // fallthrough
    and x11, x8, #0x1f          // rd
    ubfx x12, x8, #8, #5        // rn
    lsr x13, x8, #16            // imm12
    add x14, _cpu, #CPU_x0
    ldr x15, [x14, x12, lsl #3]
    // 32-bit SUBS
    subs w15, w15, w13
    // Store zero-extended 32-bit result
    // (w-register SUBS already zero-extends to x15)
    str x15, [x14, x11, lsl #3]
    mrs x15, nzcv
    str w15, [_cpu, #CPU_nzcv]
    b.\cond bcond_taken
    b bcond_not_taken
.endm

make_fused_subs32_bcond eq, eq
make_fused_subs32_bcond ne, ne
make_fused_subs32_bcond cs, cs
make_fused_subs32_bcond cc, cc
make_fused_subs32_bcond mi, mi
make_fused_subs32_bcond pl, pl
make_fused_subs32_bcond vs, vs
make_fused_subs32_bcond vc, vc
make_fused_subs32_bcond hi, hi
make_fused_subs32_bcond ls, ls
make_fused_subs32_bcond ge, ge
make_fused_subs32_bcond lt, lt
make_fused_subs32_bcond gt, gt
make_fused_subs32_bcond le, le

/*
 * Fused AND Wd, Wn, #mask + CMP Wd, #imm12 + B.cond (32-bit).
 * Eliminates the and_imm_32_simple → fused_cmp32_bcond_<eq/ne> pair which
 * is the largest hot pair (~4.5%) across CPython workloads (PyObject tag /
 * type-flag tests).
 *
 * Code stream:
 *   [gadget addr]
 *   [rd | rn<<5 | imm12<<10]   (rd=5 bits, rn=5 bits, cmp_imm12=12 bits)
 *   [and_mask 32-bit]
 *   [fake_target]
 *   [fake_fallthrough]
 *
 * Conditions: rd != 31, rn != 31. AND result is written to rd (preserving
 * its visibility to subsequent instructions in the original guest stream).
 */
.macro make_fused_and_cmp32_bcond name, cond
.gadget fused_and_cmp32_bcond_\name
    ldr x8, [_pc]                   // rd | rn<<5 | imm12<<10
    ldr x12, [_pc, #8]              // and_mask (low 32 bits)
    ldr x9,  [_pc, #16]             // target  (must end up in x9 for bcond_taken)
    ldr x10, [_pc, #24]             // fallthrough (must end up in x10 for bcond_not_taken)
    add _pc, _pc, #32
    and x13, x8, #0x1f              // rd
    ubfx x14, x8, #5, #5            // rn
    ubfx x15, x8, #10, #12          // cmp_imm12
    add x16, _cpu, #CPU_x0
    ldr x17, [x16, x14, lsl #3]
    and w17, w17, w12               // AND
    str x17, [x16, x13, lsl #3]     // write back to rd
    subs w11, w17, w15              // CMP (set flags) — w0 reserved as _tmp
    mrs x17, nzcv
    str w17, [_cpu, #CPU_nzcv]
    b.\cond bcond_taken
    b bcond_not_taken
.endm

make_fused_and_cmp32_bcond eq, eq
make_fused_and_cmp32_bcond ne, ne
make_fused_and_cmp32_bcond cs, cs
make_fused_and_cmp32_bcond cc, cc
make_fused_and_cmp32_bcond hi, hi
make_fused_and_cmp32_bcond ls, ls
make_fused_and_cmp32_bcond ge, ge
make_fused_and_cmp32_bcond lt, lt
make_fused_and_cmp32_bcond gt, gt
make_fused_and_cmp32_bcond le, le

/*
 * ============================================================
 * Fused CMP_reg + B.cond gadgets (64-bit, rd=31)
 *
 * Combines SUBS X31, Xn, Xm (CMP) + B.cond into a single dispatch.
 * Code stream: [gadget addr][rn | rm<<8][fake_target][fake_fallthrough]
 * ============================================================
 */
.macro make_fused_cmp_reg_bcond name, cond
.gadget fused_cmp_reg_bcond_\name
    ldr x8, [_pc]               // rn | rm<<8
    add _pc, _pc, #8
    ldr x9, [_pc]               // target
    add _pc, _pc, #8
    ldr x10, [_pc]              // fallthrough
    and x11, x8, #0x1f          // rn
    ubfx x12, x8, #8, #5        // rm
    add x13, _cpu, #CPU_x0
    ldr x14, [x13, x11, lsl #3]
    ldr x15, [x13, x12, lsl #3]
    subs xzr, x14, x15
    mrs x16, nzcv
    str w16, [_cpu, #CPU_nzcv]
    b.\cond bcond_taken
    b bcond_not_taken
.endm

make_fused_cmp_reg_bcond eq, eq
make_fused_cmp_reg_bcond ne, ne
make_fused_cmp_reg_bcond cs, cs
make_fused_cmp_reg_bcond cc, cc
make_fused_cmp_reg_bcond mi, mi
make_fused_cmp_reg_bcond pl, pl
make_fused_cmp_reg_bcond vs, vs
make_fused_cmp_reg_bcond vc, vc
make_fused_cmp_reg_bcond hi, hi
make_fused_cmp_reg_bcond ls, ls
make_fused_cmp_reg_bcond ge, ge
make_fused_cmp_reg_bcond lt, lt
make_fused_cmp_reg_bcond gt, gt
make_fused_cmp_reg_bcond le, le

/*
 * Fused SUBS Xd, Xn, Xm + B.cond (64-bit, rd!=31, result stored)
 * Code stream: [gadget addr][rd | rn<<8 | rm<<16][fake_target][fake_fallthrough]
 */
.macro make_fused_subs_reg_bcond name, cond
.gadget fused_subs_reg_bcond_\name
    ldr x8, [_pc]               // rd | rn<<8 | rm<<16
    add _pc, _pc, #8
    ldr x9, [_pc]               // target
    add _pc, _pc, #8
    ldr x10, [_pc]              // fallthrough
    and x11, x8, #0x1f          // rd
    ubfx x12, x8, #8, #5        // rn
    ubfx x13, x8, #16, #5       // rm
    add x14, _cpu, #CPU_x0
    ldr x15, [x14, x12, lsl #3]
    ldr x16, [x14, x13, lsl #3]
    subs x15, x15, x16
    str x15, [x14, x11, lsl #3]
    mrs x15, nzcv
    str w15, [_cpu, #CPU_nzcv]
    b.\cond bcond_taken
    b bcond_not_taken
.endm

make_fused_subs_reg_bcond eq, eq
make_fused_subs_reg_bcond ne, ne
make_fused_subs_reg_bcond cs, cs
make_fused_subs_reg_bcond cc, cc
make_fused_subs_reg_bcond mi, mi
make_fused_subs_reg_bcond pl, pl
make_fused_subs_reg_bcond vs, vs
make_fused_subs_reg_bcond vc, vc
make_fused_subs_reg_bcond hi, hi
make_fused_subs_reg_bcond ls, ls
make_fused_subs_reg_bcond ge, ge
make_fused_subs_reg_bcond lt, lt
make_fused_subs_reg_bcond gt, gt
make_fused_subs_reg_bcond le, le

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
 * On entry _pc points at the spec_fn ptr slot (gret post-incremented past us).
 *
 * The prebuilt gadget covers a whole leaf function (entry .. ret), so it resumes
 * the guest at the return address = guest LR (x30), i.e. it emulates the ret.
 * spec_fn must not clobber guest x30 (leaf functions don't).
 *
 * Register convention on entry: _cpu=x1, _tlb=x2(+TLB_entries), _pc=x28.
 * spec_fn is called with C ABI args (cpu, tlb-original-ptr).
 */
.gadget prebuilt_entry
    ldr x19, [_pc]              // x19 = spec_fn ptr
    save_c                      // preserve host caller-saved regs (x0-x18,lr)
    mov x0, _cpu                // arg0 = cpu_state*
    sub x1, _tlb, #TLB_entries  // arg1 = original tlb* (undo the +TLB_entries)
    blr x19                     // spec_fn(cpu, tlb)
    restore_c
    ldr x8, [_cpu, #(CPU_x0 + 30*8)]  // guest x30 (LR) = return address
    str x8, [_cpu, #CPU_pc]     // guest PC = LR (emulate ret)
    mvn w0, wzr                 // INT_NONE
    b fiber_exit                // back to dispatch loop (handles chain/timer)
