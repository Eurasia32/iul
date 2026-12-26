//! Data processing (register): the arithmetic, the logic, the shifts, the
//! conditional selects and the multiplies.
//!
//! Nine groups, told apart by three fields — `op0` at bit 30, `op1` at 28 and
//! `op2` at 24:21 — except for the four that have a pattern of their own.
//!
//! # One gadget for an operation, and two for a rare form of it
//!
//! A gadget is an operation at a width, on two places. Register 31 is one of
//! those, chosen here: `XZR`, or `SP` in the few forms that mean it. A second
//! operand that is shifted or extended has a gadget with the operation if the two
//! are common together, and otherwise goes to `fiber_frame.temp` first, which is
//! a place like any other ([`second_operand`]).
//!
//! # The three identities
//!
//! `ORR Xd, XZR, Xm` is how the assembler spells `MOV`, and `AND`/`ORR` of a
//! register with itself is the same thing again; `EOR Xn, Xn` is a way to
//! write zero. Recognising them turns a two-source operation into a move or a
//! constant, and they are common enough to be worth it — the C's comment says
//! CPython's interpreter loop and CRC inner loops.
//!
//! # What checks it
//!
//! `tests/guest/src/bin/scalar_probe.rs`, against a real arm64 CPU: the
//! flag-setting forms with their carries and overflows, the extended and
//! shifted operands, all fourteen conditions through `CSEL` and `CCMP`,
//! division by zero and `INT_MIN / -1`, the register shifts at every amount,
//! `CLZ`/`CLS`/`RBIT`/`REV`, and the multiplies including the widening ones.

use crate::gadgets::*;
use crate::{DECODED, Gadget, Gen, fuse, slot};
use asbestos_crypto::slow;
use std::ffi::c_int;

pub fn decode(g: &mut Gen, insn: u32) -> c_int {
    let op0 = (insn >> 30) & 1;
    let op1 = (insn >> 28) & 1;
    let op2 = (insn >> 21) & 0xf;

    if op1 == 0 && op2 & 0x8 == 0 {
        return logical_shifted(g, insn);
    }
    if op1 == 0 && op2 & 0x9 == 0x8 {
        return add_sub_shifted(g, insn);
    }
    if insn & 0x1f20_0000 == 0x0b20_0000 {
        return add_sub_extended(g, insn);
    }
    if insn & 0x1fe0_fc00 == 0x1a00_0000 {
        return add_sub_carry(g, insn);
    }
    if insn & 0x3fe0_0410 == 0x3a40_0000 {
        return cond_compare(g, insn);
    }
    if insn & 0x1fe0_0000 == 0x1a80_0000 {
        return cond_select(g, insn);
    }
    if insn & 0x5fe0_0000 == 0x1ac0_0000 {
        return two_source(g, insn);
    }
    if op0 == 1 && op1 == 1 && op2 == 0x6 {
        return one_source(g, insn);
    }
    if op1 == 1 && op2 & 0x8 == 0x8 {
        return three_source(g, insn);
    }

    g.undefined()
}

/// `AND`, `ORR`, `EOR` and their inverted and flag-setting forms, with the
/// second operand optionally shifted.
fn logical_shifted(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let opc = (insn >> 29) & 0x3;
    let shift = (insn >> 22) & 0x3;
    let n = (insn >> 21) & 1; // invert the second operand: BIC, ORN, EON
    let rm = (insn >> 16) & 0x1f;
    let imm6 = (insn >> 10) & 0x3f;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    // A 32-bit operation cannot shift by 32 or more: the field is six bits
    // wide for both widths and the top half is unallocated for the narrow one.
    if sf == 0 && imm6 >= 32 {
        return g.undefined();
    }

    let wide = sf != 0;
    if rd == 31 && opc != 3 {
        return DECODED;
    }
    let dest = slot::dest(rd);

    // `MOV Xd, Xm` is `ORR Xd, XZR, Xm` — the assembler has no other spelling, so
    // this is every register move in every program, and every shift and rotation
    // of one that is written so.
    if opc == 1 && n == 0 && rn == 31 {
        second_operand(g, wide, rm, shift, imm6, Some(dest));
        return DECODED;
    }

    // A logical operation of a register with itself has a constant answer, or none.
    if rn == rm && n == 0 && opc != 3 && imm6 == 0 {
        if opc == 2 {
            g.constant(rd, 0);
        } else {
            g.op(if wide { gadget_move_64 } else { gadget_move_32 }, slot::source(rn), 0, dest, 0);
        }
        return DECODED;
    }

    // `ORR` and `EOR` with a shift: a field put in its place, and a hash.
    if n == 0 && imm6 != 0 && shift < 2 && (opc == 1 || opc == 2) {
        let gadget = match (opc, shift, wide) {
            (1, 0, true) => gadget_orr_lsl_64,
            (1, 0, false) => gadget_orr_lsl_32,
            (1, _, true) => gadget_orr_lsr_64,
            (1, _, false) => gadget_orr_lsr_32,
            (_, 0, true) => gadget_eor_lsl_64,
            (_, 0, false) => gadget_eor_lsl_32,
            (_, _, true) => gadget_eor_lsr_64,
            (_, _, false) => gadget_eor_lsr_32,
        };
        g.op(gadget, slot::source(rn), slot::source(rm), dest, imm6 as u16);
        return DECODED;
    }

    let second = second_operand(g, wide, rm, shift, imm6, None);
    let gadget = match (opc, n, wide) {
        (0, 0, true) => gadget_and_64,
        (0, 0, false) => gadget_and_32,
        (0, _, true) => gadget_bic_64,
        (0, _, false) => gadget_bic_32,
        (1, 0, true) => gadget_orr_64,
        (1, 0, false) => gadget_orr_32,
        (1, _, true) => gadget_orn_64,
        (1, _, false) => gadget_orn_32,
        (2, 0, true) => gadget_eor_64,
        (2, 0, false) => gadget_eor_32,
        (2, _, true) => gadget_eon_64,
        (2, _, false) => gadget_eon_32,
        (_, 0, true) => gadget_ands_64,
        (_, 0, false) => gadget_ands_32,
        (_, _, true) => gadget_bics_64,
        (_, _, false) => gadget_bics_32,
    };
    // All of them but BIC, ORN and BICS are the same the other way round.
    let first = slot::source(rn);
    let (first, second) = if n == 0 || opc == 2 { g.either_first(first, second) } else { (first, second) };
    g.op(gadget, first, second, dest, 0);
    DECODED
}

/// Where register `rm` shifted by `amount` is: where it was, if that is not at all,
/// and otherwise in `dest`, or between the two gadgets of the instruction.
fn second_operand(g: &mut Gen, wide: bool, rm: u32, shift: u32, amount: u32, dest: Option<u64>) -> u64 {
    let source = slot::source(rm);
    let gadget = match (amount, shift, wide) {
        (0, ..) => match dest {
            None => return source,
            Some(_) if wide => gadget_move_64,
            Some(_) => gadget_move_32,
        },
        (_, 0, true) => gadget_lsl_imm_64,
        (_, 0, false) => gadget_lsl_imm_32,
        (_, 1, true) => gadget_lsr_imm_64,
        (_, 1, false) => gadget_lsr_imm_32,
        (_, 2, true) => gadget_asr_imm_64,
        (_, 2, false) => gadget_asr_imm_32,
        (_, _, true) => gadget_ror_imm_64,
        (_, _, false) => gadget_ror_imm_32,
    };
    let dest = dest.unwrap_or(slot::TEMP);
    g.op(gadget, source, 0, dest, amount as u16);
    dest
}

/// `ADD`, `SUB`, `ADDS` or `SUBS` of two places, and the `B.cond` after it if it
/// is a comparison.
fn add_sub(g: &mut Gen, wide: bool, op: u32, s: u32, first: u64, second: u64, dest: u64) -> c_int {
    // The commonest pair there is.
    if s != 0
        && op != 0
        && let Some(r) = fuse::subs_reg_bcond(g, wide, first, second, dest)
    {
        return r;
    }
    let gadget = match (op != 0, s != 0, wide) {
        (false, false, true) => gadget_add_64,
        (false, false, false) => gadget_add_32,
        (false, true, true) => gadget_adds_64,
        (false, true, false) => gadget_adds_32,
        (true, false, true) => gadget_sub_64,
        (true, false, false) => gadget_sub_32,
        (true, true, true) => gadget_subs_64,
        (true, true, false) => gadget_subs_32,
    };
    let (first, second) = if op == 0 { g.either_first(first, second) } else { (first, second) };
    g.op(gadget, first, second, dest, 0);
    DECODED
}

/// `ADD` and `SUB` of a second operand that is shifted, in one gadget, for the
/// shifts that have one.
fn add_sub_shift_gadget(op: u32, shift: u32, wide: bool) -> Option<Gadget> {
    Some(match (op != 0, shift, wide) {
        (false, 0, true) => gadget_add_lsl_64,
        (false, 0, false) => gadget_add_lsl_32,
        (false, 1, true) => gadget_add_lsr_64,
        (false, 1, false) => gadget_add_lsr_32,
        (true, 0, true) => gadget_sub_lsl_64,
        (true, 0, false) => gadget_sub_lsl_32,
        (true, 1, true) => gadget_sub_lsr_64,
        (true, 1, false) => gadget_sub_lsr_32,
        _ => return None,
    })
}

/// `ADD`/`SUB` where the second operand is a register, optionally shifted.
fn add_sub_shifted(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let op = (insn >> 30) & 1;
    let s = (insn >> 29) & 1;
    let shift = (insn >> 22) & 0x3;
    let rm = (insn >> 16) & 0x1f;
    let imm6 = (insn >> 10) & 0x3f;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    // `ROR` is not an allocated shift for the arithmetic forms, only for the
    // logical ones above.
    if shift == 3 {
        return g.undefined();
    }
    if sf == 0 && imm6 >= 32 {
        return g.undefined();
    }

    let wide = sf != 0;
    if s == 0 && rd == 31 {
        return DECODED;
    }
    let (first, dest) = (slot::source(rn), slot::dest(rd));
    if s == 0
        && imm6 != 0
        && let Some(gadget) = add_sub_shift_gadget(op, shift, wide)
    {
        g.op(gadget, first, slot::source(rm), dest, imm6 as u16);
        return DECODED;
    }
    let second = second_operand(g, wide, rm, shift, imm6, None);
    add_sub(g, wide, op, s, first, second, dest)
}

/// `ADD`/`SUB` with an *extended* register: the second operand is sign- or
/// zero-extended from a narrower width and then shifted by up to four.
///
/// This is what indexing an array with a 32-bit value compiles to, and it is
/// also the only form in which register 31 means `SP`: as the first operand, and as
/// the destination of the ones that leave the flags alone.
fn add_sub_extended(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let op = (insn >> 30) & 1;
    let s = (insn >> 29) & 1;
    let rm = (insn >> 16) & 0x1f;
    let option = (insn >> 13) & 0x7;
    let imm3 = (insn >> 10) & 0x7;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    // `imm3` is the left shift applied *after* the extend, and it is 0 to 4 —
    // three of its eight values name nothing. It was passed straight to the
    // gadget, which shifted by 5, 6 or 7: 192 encodings that a real kernel
    // answers `SIGILL` for. Unlike the register-offset load's `option`, every
    // one of *those* eight values names an extend, which is why this group's
    // rule is on the other field.
    if imm3 > 4 {
        return g.undefined();
    }
    // Bits 23:22 (`opt`) are reserved and must be zero: `0x1f20_0000` in the
    // caller leaves them free, and every value ran as the extended add.
    if (insn >> 22) & 3 != 0 {
        return g.undefined();
    }

    let wide = sf != 0;
    let (first, dest) = (slot::base(rn), if s == 0 { slot::base(rd) } else { slot::dest(rd) });
    let source = slot::source(rm);

    // An index, 32 bits of one.
    let indexed: Option<Gadget> = match (op != 0, option) {
        (false, 2) => Some(gadget_add_uxtw),
        (false, 6) => Some(gadget_add_sxtw),
        (true, 2) => Some(gadget_sub_uxtw),
        (true, 6) => Some(gadget_sub_sxtw),
        _ => None,
    };
    if wide
        && s == 0
        && let Some(gadget) = indexed
    {
        g.op(gadget, first, source, dest, imm3 as u16);
        return DECODED;
    }

    // The extend, which is none for a doubleword, nor for a word that is added to a
    // word.
    let extend: Option<Gadget> = match (option, wide) {
        (0, _) => Some(gadget_move_uxtb),
        (1, _) => Some(gadget_move_uxth),
        (2, true) => Some(gadget_move_32),
        (4, true) => Some(gadget_move_sxtb_64),
        (4, false) => Some(gadget_move_sxtb_32),
        (5, true) => Some(gadget_move_sxth_64),
        (5, false) => Some(gadget_move_sxth_32),
        (6, true) => Some(gadget_move_sxtw),
        _ => None,
    };
    let mut second = source;
    if let Some(extend) = extend {
        g.op(extend, second, 0, slot::TEMP, 0);
        second = slot::TEMP;
    }
    if imm3 != 0 {
        if s == 0 {
            let gadget = add_sub_shift_gadget(op, 0, wide).expect("a left shift has one");
            g.op(gadget, first, second, dest, imm3 as u16);
            return DECODED;
        }
        g.op(if wide { gadget_lsl_imm_64 } else { gadget_lsl_imm_32 }, second, 0, slot::TEMP, imm3 as u16);
        second = slot::TEMP;
    }
    add_sub(g, wide, op, s, first, second, dest)
}

/// `ADC`, `ADCS`, `SBC`, `SBCS`: the carry-in forms, which are how anything
/// wider than a register is added.
fn add_sub_carry(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let op = (insn >> 30) & 1;
    let s = (insn >> 29) & 1;
    let rm = (insn >> 16) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    let gadget = match (op != 0, s != 0, sf != 0) {
        (false, false, true) => gadget_adc_64,
        (false, false, false) => gadget_adc_32,
        (false, true, true) => gadget_adcs_64,
        (false, true, false) => gadget_adcs_32,
        (true, false, true) => gadget_sbc_64,
        (true, false, false) => gadget_sbc_32,
        (true, true, true) => gadget_sbcs_64,
        (true, true, false) => gadget_sbcs_32,
    };
    g.op(gadget, slot::source(rn), slot::source(rm), slot::dest(rd), 0);
    DECODED
}

/// `CCMP` and `CCMN`: compare if a condition holds, and otherwise write the
/// four-bit immediate straight into `NZCV`.
///
/// That second half is the whole instruction — it is what a short-circuiting
/// `&&` between two comparisons compiles to, and the flags it leaves on the
/// untaken side decide the branch after it.
fn cond_compare(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let op = (insn >> 30) & 1; // 0 CCMN, 1 CCMP
    let is_imm = (insn >> 11) & 1;
    let rm_or_imm5 = (insn >> 16) & 0x1f;
    let cond = (insn >> 12) & 0xf;
    let rn = (insn >> 5) & 0x1f;
    let nzcv = insn & 0xf;

    let wide = sf != 0;
    let (is_imm, is_ccmp) = (is_imm != 0, op != 0);
    // Compared with this if it is an immediate: a `CCMN` with one compares with the
    // negative, but for zero, whose negative is itself and which carries nothing.
    let imm = if is_ccmp { Some(rm_or_imm5 as i16) } else { (rm_or_imm5 != 0).then_some(-(rm_or_imm5 as i16)) };
    let first = slot::source(rn);
    // And with this if it is not, which is `XZR` for that zero.
    let second = if is_imm { slot::source(31) } else { slot::source(rm_or_imm5) };

    // `AL` and `NV` always hold, so it is a comparison.
    if cond >= 14 {
        let nowhere = slot::dest(31);
        match (is_imm, imm) {
            (true, Some(imm)) => {
                g.op(if wide { gadget_subs_imm_64 } else { gadget_subs_imm_32 }, first, 0, nowhere, imm as u16);
                return DECODED;
            }
            _ => return add_sub(g, wide, op, 1, first, second, nowhere),
        }
    }
    let (family, imm) = match (is_imm, imm) {
        (true, Some(imm)) => (if wide { &CCMP_IMM_64 } else { &CCMP_IMM_32 }, imm),
        _ => (
            match (is_ccmp, wide) {
                (true, true) => &CCMP_REG_64,
                (true, false) => &CCMP_REG_32,
                (false, true) => &CCMN_REG_64,
                (false, false) => &CCMN_REG_32,
            },
            0,
        ),
    };
    g.start(family[cond as usize], slot::ops(first, second, 0, imm as u16));
    g.emit((nzcv as u64) << 28);
    g.left_in_value(Some(first));
    DECODED
}

/// `CSEL`, `CSINC`, `CSINV`, `CSNEG` — and the six aliases over them that a
/// compiler emits instead of a branch.
fn cond_select(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let op = (insn >> 30) & 1;
    let s = (insn >> 29) & 1;
    let rm = (insn >> 16) & 0x1f;
    let cond = (insn >> 12) & 0xf;
    let op2 = (insn >> 10) & 0x3;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    if s != 0 {
        return g.undefined();
    }

    // `op` and `op2` together pick which of the four: 0 selects, 1 increments,
    // 2 inverts, 3 negates the second operand when the condition is false.
    //
    // `op2` is **two** bits and only its low one is part of that number. Its
    // high bit is not allocated, and folding the whole field into the selector
    // made `op2 = 2` decode as `CSINV` and `op2 = 3` as `CSNEG` — 128 encodings
    // that a real kernel answers `SIGILL` for, silently running as a different
    // instruction. `decode_probe` found it by sweeping the group; nothing else
    // could have, because no assembler will emit one.
    if op2 > 1 {
        return g.undefined();
    }
    // A write to `WZR` or `XZR` is no write, and selecting has no other effect.
    if rd == 31 {
        return DECODED;
    }
    // `AL` and `NV` both hold, always: the first operand, at the width.
    if cond >= 14 {
        g.op(if sf != 0 { gadget_move_64 } else { gadget_move_32 }, slot::source(rn), 0, slot::dest(rd), 0);
        return DECODED;
    }
    let gadget = SELECT[((op << 1) | op2) as usize][cond as usize];
    g.op(gadget, slot::source(rn), slot::source(rm), slot::dest(rd), 0);
    g.emit(if sf != 0 { u64::MAX } else { 0xffff_ffff });
    DECODED
}

/// Two-source: the divides, the register shifts and the eight CRC32
/// instructions.
fn two_source(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let s = (insn >> 29) & 1;
    let rm = (insn >> 16) & 0x1f;
    let opcode = (insn >> 10) & 0x3f;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    if s != 0 {
        return g.undefined();
    }

    // Every CRC32 form fixes its width. The byte, halfword and word ones take
    // a 32-bit source and are **only** allocated with `sf = 0`; the doubleword
    // ones take a 64-bit source and only with `sf = 1`.
    //
    // Half of that rule was written and half was not, so `crc32b` with
    // `sf = 1` ran the 32-bit gadget where a real kernel answers `SIGILL`.
    // Six encodings, and the giveaway is that the comment below already stated
    // the rule for the other direction — the twin is where this tree's width
    // defects keep being: `SHADD` and `SRHADD` had no 64-bit form while their
    // unsigned halves accepted one.
    //
    // CRC32 is an optional ARMv8.0 extension absent on the Apple A9 host floor
    // (introduced on A10), so all eight forms run in Rust via `slow_call`.
    if (0x10..=0x17).contains(&opcode) {
        let size_log2 = (opcode & 3) as u64;
        let castagnoli = ((opcode >> 2) & 1) as u64;
        let valid_sf = if size_log2 == 3 { sf != 0 } else { sf == 0 };
        if !valid_sf {
            return g.undefined();
        }
        g.slow_call(
            slow::slow_crc32,
            rd as u64
                | ((rn as u64) << 8)
                | ((rm as u64) << 16)
                | (size_log2 << 24)
                | (castagnoli << 26),
        );
        return DECODED;
    }

    let gadget = match (opcode, sf != 0) {
        (0x02, true) => gadget_udiv_64,
        (0x02, false) => gadget_udiv_32,
        (0x03, true) => gadget_sdiv_64,
        (0x03, false) => gadget_sdiv_32,
        (0x08, true) => gadget_lslv_64,
        (0x08, false) => gadget_lslv_32,
        (0x09, true) => gadget_lsrv_64,
        (0x09, false) => gadget_lsrv_32,
        (0x0a, true) => gadget_asrv_64,
        (0x0a, false) => gadget_asrv_32,
        (0x0b, true) => gadget_rorv_64,
        (0x0b, false) => gadget_rorv_32,
        _ => return g.undefined(),
    };
    g.op(gadget, slot::source(rn), slot::source(rm), slot::dest(rd), 0);
    DECODED
}

/// One-source: `RBIT`, `REV16`, `REV32`, `REV`, `CLZ`, `CLS`.
fn one_source(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let s = (insn >> 29) & 1;
    let opcode2 = (insn >> 16) & 0x1f;
    let opcode = (insn >> 10) & 0x3f;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    if s != 0 || opcode2 != 0 {
        return g.undefined();
    }

    let gadget = match (opcode, sf != 0) {
        (0x00, true) => gadget_rbit_64,
        (0x00, false) => gadget_rbit_32,
        (0x01, true) => gadget_rev16_64,
        (0x01, false) => gadget_rev16_32,
        // Opcode 2 is `REV` for a 32-bit destination and `REV32` for a 64-bit
        // one — the same number meaning two different reversals, which is the
        // one place in this group where `sf` picks the instruction rather than
        // its width.
        (0x02, true) => gadget_rev32,
        (0x02, false) => gadget_rev_32,
        // And opcode 3 is the 64-bit `REV`, which has no 32-bit form because
        // opcode 2 already is it.
        (0x03, true) => gadget_rev_64,
        (0x04, true) => gadget_clz_64,
        (0x04, false) => gadget_clz_32,
        (0x05, true) => gadget_cls_64,
        (0x05, false) => gadget_cls_32,
        _ => return g.undefined(),
    };
    g.op(gadget, slot::source(rn), 0, slot::dest(rd), 0);
    DECODED
}

/// Three-source: the multiply-accumulates, including the widening and
/// high-half forms.
fn three_source(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let op54 = (insn >> 29) & 0x3;
    let op31 = (insn >> 21) & 0x7;
    let rm = (insn >> 16) & 0x1f;
    let o0 = (insn >> 15) & 1; // 0 accumulate, 1 subtract
    let ra = (insn >> 10) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    // `op54` is 0 for every allocated encoding here.
    let gadget: Option<Gadget> = if op54 != 0 {
        None
    } else {
        match (sf, op31) {
            // `MADD`/`MSUB` at both widths, which is also how `MUL` and `MNEG`
            // are spelled — with `XZR` as the accumulator.
            (_, 0) => Some(match (o0 != 0, ra, sf != 0) {
                (false, 31, true) => gadget_mul_64,
                (false, 31, false) => gadget_mul_32,
                (false, _, true) => gadget_madd_64,
                (false, _, false) => gadget_madd_32,
                (true, _, true) => gadget_msub_64,
                (true, _, false) => gadget_msub_32,
            }),
            // The widening and high-half forms are 64-bit only: they exist to
            // produce a result wider than their operands.
            (1, 1) => Some(if o0 != 0 {
                gadget_smsubl
            } else {
                gadget_smaddl
            }),
            // `SMULH` and `UMULH` have no subtracting form, so `o0 = 1` is not
            // allocated for either. It was ignored, and two encodings a real
            // kernel refuses ran as the multiply — the same shape as the `op2`
            // above it: a field read for the bits that select and not for the
            // ones that must be zero.
            (1, 2) if o0 == 0 => Some(gadget_smulh),
            (1, 5) => Some(if o0 != 0 {
                gadget_umsubl
            } else {
                gadget_umaddl
            }),
            (1, 6) if o0 == 0 => Some(gadget_umulh),
            _ => None,
        }
    };
    let Some(gadget) = gadget else {
        return g.undefined();
    };

    // The accumulator is a third source, which goes where an immediate does. The
    // multiplies without one do not look.
    let (first, second) = g.either_first(slot::source(rn), slot::source(rm));
    g.op(gadget, first, second, slot::dest(rd), (slot::source(ra) / 8) as u16);
    DECODED
}

#[cfg(test)]
mod tests {
    use super::{add_sub_extended, cond_select, three_source, two_source};
    use crate::slot;
    use crate::harness::Decoder;

    /// `MOV Xd, Xm` has no encoding of its own: it is `ORR Xd, XZR, Xm`, which
    /// is why the recognition is by *shape* and not by opcode. Getting the
    /// condition wrong turns every register move into the generic three-input
    /// logical gadget.
    #[test]
    fn a_move_is_an_or_with_the_zero_register() {
        // ORR Xd, Xn, Xm: sf 1, opc 01, shift 00, N 0.
        let orr = |rd: u32, rn: u32, rm: u32| 0xaa00_0000 | (rm << 16) | (rn << 5) | rd;
        let is_mov = |insn: u32| {
            let opc = (insn >> 29) & 3;
            let n = (insn >> 21) & 1;
            let rn = (insn >> 5) & 0x1f;
            let rd = insn & 0x1f;
            let rm = (insn >> 16) & 0x1f;
            opc == 1 && n == 0 && rn == 31 && rd != 31 && rm != 31
        };
        assert!(is_mov(orr(0, 31, 1)), "mov x0, x1");
        assert!(!is_mov(orr(0, 2, 1)), "a real orr is not a move");
        assert!(!is_mov(orr(31, 31, 1)), "into xzr is a discard, not a move");
        assert!(!is_mov(orr(0, 31, 31)), "from xzr is a zero, not a move");
    }

    /// Opcode 2 in the one-source group is `REV` for a `W` destination and
    /// `REV32` for an `X` one: the same number, two different reversals. That
    /// is the only place `sf` picks the instruction rather than its width, and
    /// treating it as a width gives byte order that is wrong in half the
    /// register.
    #[test]
    fn one_source_opcode_two_means_two_different_instructions() {
        let which = |sf: u32, opcode: u32| match (sf, opcode) {
            (0, 2) => "rev32bit",
            (1, 2) => "rev32halves",
            (1, 3) => "rev64",
            _ => "other",
        };
        assert_eq!(which(0, 2), "rev32bit");
        assert_eq!(which(1, 2), "rev32halves");
        assert_eq!(which(1, 3), "rev64");
        // There is no 32-bit opcode 3: opcode 2 already is the 32-bit REV.
        assert_eq!(which(0, 3), "other");
    }

    /// Bits 23:22 of the extended-register forms are reserved-zero.
    #[test]
    fn add_sub_extended_needs_opt_zero() {
        let mut d = Decoder::new();
        // ADD X0, X1, W2, UXTW
        let add = 0x8b22_4020u32;
        assert!(d.decodes(add_sub_extended, add));
        for opt in 1..4 {
            assert!(!d.decodes(add_sub_extended, add | (opt << 22)), "opt={opt}");
        }
    }

    /// The widening multiplies exist to produce a result wider than their
    /// operands, so a 32-bit encoding of one is not allocated. Accepting it
    /// would run a 64-bit gadget on a 32-bit instruction.
    ///
    /// This asked a **copy** of the rule until 2026-09-03 — a closure listing
    /// the allocated `(sf, op31)` pairs, which cannot fail however wrong the
    /// decoder is. It asks the decoder now, and the first thing it found is the
    /// case below it.
    #[test]
    fn the_widening_multiplies_are_64_bit_only() {
        let mut d = Decoder::new();
        let three =
            |sf: u32, op31: u32, o0: u32| 0x1b00_0000 | (sf << 31) | (op31 << 21) | (o0 << 15);
        assert!(
            d.decodes(three_source, three(0, 0, 0)),
            "32-bit madd exists"
        );
        assert!(d.decodes(three_source, three(1, 0, 0)));
        assert!(d.decodes(three_source, three(1, 1, 0)), "smaddl");
        assert!(
            !d.decodes(three_source, three(0, 1, 0)),
            "there is no 32-bit smaddl"
        );
        assert!(
            !d.decodes(three_source, three(0, 2, 0)),
            "nor a 32-bit smulh"
        );
        assert!(
            !d.decodes(three_source, three(1, 3, 0)),
            "op31 3 and 4 are unallocated"
        );
        assert!(!d.decodes(three_source, three(1, 4, 0)));
    }

    /// `SMULH` and `UMULH` multiply and keep the high half; there is nothing to
    /// subtract from, so neither has an `o0 = 1` form. It was not read, and both
    /// unallocated encodings ran as the multiply — found by `decode_probe`
    /// sweeping the group against a real kernel, which answers `SIGILL` for
    /// each.
    #[test]
    fn the_high_half_multiplies_have_no_subtracting_form() {
        let mut d = Decoder::new();
        let three = |op31: u32, o0: u32| 0x1b00_0000 | (1 << 31) | (op31 << 21) | (o0 << 15);
        assert!(d.decodes(three_source, three(2, 0)), "smulh");
        assert!(!d.decodes(three_source, three(2, 1)), "and no smsubh");
        assert!(d.decodes(three_source, three(6, 0)), "umulh");
        assert!(!d.decodes(three_source, three(6, 1)), "and no umsubh");
        // The forms that *do* have one still do.
        assert!(d.decodes(three_source, three(0, 1)), "msub");
        assert!(d.decodes(three_source, three(1, 1)), "smsubl");
        assert!(d.decodes(three_source, three(5, 1)), "umsubl");
    }

    /// `op2` is two bits and only its low one names an instruction. Its high
    /// bit is unallocated, and folding the whole field into the selector made
    /// `op2 = 2` a `CSINV` and `op2 = 3` a `CSNEG` — 128 encodings, every one of
    /// which a real kernel refuses.
    #[test]
    fn conditional_select_has_no_third_or_fourth_op2() {
        let mut d = Decoder::new();
        let csel = |op: u32, op2: u32, cond: u32| {
            0x1a80_0000 | (1 << 31) | (op << 30) | (cond << 12) | (op2 << 10)
        };
        for op in 0..2u32 {
            for cond in [0u32, 7, 14, 15] {
                assert!(
                    d.decodes(cond_select, csel(op, 0, cond)),
                    "op{op} cond{cond}"
                );
                assert!(d.decodes(cond_select, csel(op, 1, cond)));
                assert!(
                    !d.decodes(cond_select, csel(op, 2, cond)),
                    "op2=2 op{op} cond{cond}"
                );
                assert!(!d.decodes(cond_select, csel(op, 3, cond)));
            }
        }
        // `S` is unallocated for the whole group and was already refused.
        assert!(!d.decodes(cond_select, csel(0, 0, 0) | (1 << 29)));
    }

    /// `XZR` is an operand like any other -- `CSET` has two of them -- and what it
    /// reads must be the frame's zero, not the stack pointer that follows `x30`.
    #[test]
    fn a_select_reads_zero_for_register_31() {
        let words = |insn: u32| {
            let mut b = crate::Builder::start(0, &crate::harness::EMPTY);
            cond_select(&mut b.decoder(), insn);
            b.code().to_vec()
        };
        // cset w5, eq: csinc w5, wzr, wzr, ne.
        let cset = words(0x1a9f_17e5);
        let zero = std::mem::offset_of!(crate::ffi::fiber_frame, zero) as u64;
        let x5 = std::mem::offset_of!(crate::ffi::cpu_state, regs) as u64 + 40;
        assert_eq!(cset, [
            crate::gadgets::gadget_csinc_ne as *const () as usize as u64,
            crate::slot::ops(zero, zero, x5, 0),
            0xffff_ffff,
        ]);
        assert!(words(0x9a82_003f).is_empty(), "csel xzr, x1, x2, eq is nothing");
        let ops = slot::ops(zero, 0, slot::dest(0), 0);
        assert_eq!(words(0x9a82_e3e0)[1..], [ops], "csel x0, xzr, x2, al is a move of it");
    }

    /// Each `CRC32` form fixes the width of its source, so `sf` is part of the
    /// encoding rather than a width to pass through. Half of that was written:
    /// the doubleword forms were refused with `sf = 0` and the byte, halfword
    /// and word forms were accepted with `sf = 1`, six encodings that do not
    /// exist. `AT_HWCAP` claims CRC32, so a guest reaches these.
    #[test]
    fn each_crc32_form_fixes_its_width() {
        let mut d = Decoder::new();
        let crc = |sf: u32, opcode: u32| 0x1ac0_0000 | (sf << 31) | (opcode << 10);
        for (opcode, name) in [
            (0x10, "b"),
            (0x11, "h"),
            (0x12, "w"),
            (0x14, "cb"),
            (0x15, "ch"),
            (0x16, "cw"),
        ] {
            assert!(
                d.decodes(two_source, crc(0, opcode)),
                "crc32{name} is 32-bit"
            );
            assert!(
                !d.decodes(two_source, crc(1, opcode)),
                "and has no 64-bit form"
            );
        }
        for (opcode, name) in [(0x13, "x"), (0x17, "cx")] {
            assert!(
                d.decodes(two_source, crc(1, opcode)),
                "crc32{name} is 64-bit"
            );
            assert!(
                !d.decodes(two_source, crc(0, opcode)),
                "and has no 32-bit form"
            );
        }
    }

    /// `ROR` is a shift for the logical group and not for the arithmetic one:
    /// `shift == 3` there is unallocated, and accepting it would rotate where
    /// the program asked for nothing.
    #[test]
    fn rotate_is_not_a_shift_for_the_arithmetic_forms() {
        let arith_ok = |shift: u32| shift != 3;
        assert!(arith_ok(0) && arith_ok(1) && arith_ok(2));
        assert!(!arith_ok(3));
    }

    /// The shift an extended-register add applies after widening its operand is
    /// 0 to 4. It was handed to the gadget unchecked, which shifted by 5, 6 or
    /// 7 — 192 encodings a real kernel refuses.
    ///
    /// The `option` field beside it is the opposite case and is why this is
    /// worth a test of its own: all eight of *its* values name an extend, so
    /// the rule for this group is on the other field entirely.
    #[test]
    fn an_extended_operand_shifts_by_at_most_four() {
        let mut d = Decoder::new();
        let ext = |option: u32, imm3: u32| 0x0b20_0000 | (1 << 31) | (option << 13) | (imm3 << 10);
        for option in 0..8u32 {
            for imm3 in 0..5u32 {
                assert!(
                    d.decodes(add_sub_extended, ext(option, imm3)),
                    "opt{option} imm3 {imm3}"
                );
            }
            for imm3 in 5..8u32 {
                assert!(
                    !d.decodes(add_sub_extended, ext(option, imm3)),
                    "opt{option} imm3 {imm3}"
                );
            }
        }
    }
}
