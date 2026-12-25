//! Data processing (immediate): everything whose second operand is encoded in
//! the instruction rather than named by a register.
//!
//! Six groups, told apart by `op0` at bits 25:23 except for `ADR`, which has
//! its own top-level pattern:
//!
//! | | |
//! | --- | --- |
//! | `ADR`, `ADRP` | an address relative to the pc |
//! | `ADD`/`SUB` immediate | with and without flags, with and without `LSL #12` |
//! | `EXTR` | the one three-register instruction in this class |
//! | logical immediate | `AND`, `ORR`, `EOR`, `ANDS`, over the bitmask encoding |
//! | move wide | `MOVN`, `MOVZ`, `MOVK` |
//! | bitfield | `SBFM`, `BFM`, `UBFM`, and the seven aliases over them |
//!
//! # Why there are so many gadgets per operation
//!
//! Most of these have a *specialised* gadget for the common shape and a
//! generic one for the rest, and the condition is always the same two things:
//! neither register is 31, and there is no shift. Register 31 is `XZR` in most
//! encodings and `SP` in a few, and the generic gadget is the one that knows
//! which — so the specialisation is "this cannot be the stack pointer and
//! cannot be the zero register", which is nearly every instruction a compiler
//! emits and none of the awkward ones.
//!
//! # What checks it
//!
//! `tests/guest/src/bin/scalar_probe.rs`, against a real arm64 CPU: every
//! flag-setting form, all fourteen conditions, the seven bitfield aliases, the
//! bitmask immediates, `EXTR`, the moves and `ADR`/`ADRP`. It was written
//! first, which is the order that makes a rewrite of a decoder safe.

use crate::gadgets::*;
use crate::{DECODED, Gadget, Gen, decode, fuse, slot};
use std::ffi::c_int;

pub fn decode(g: &mut Gen, insn: u32) -> c_int {
    let op0 = (insn >> 23) & 0x7;

    if insn & 0x1f00_0000 == 0x1000_0000 {
        return adr(g, insn);
    }
    // op0 = 3 is add/subtract-with-tags (`ADDG`/`SUBG`, MTE), which is not
    // advertised, so it is undefined. Matching
    // `op0 & 6 == 2` ran `ADDG` as a plain `ADD`.
    if op0 == 0x2 {
        return add_sub_imm(g, insn);
    }
    // `EXTR`: 64-bit is 0x93c00000 and 32-bit is 0x13800000, and the two are
    // not one pattern with a size bit — `N` has to agree with `sf`, which is
    // why there are two constants rather than a mask over one.
    if insn & 0xffe0_0000 == 0x93c0_0000 || insn & 0xffe0_0000 == 0x1380_0000 {
        let sf = (insn >> 31) & 1;
        let rm = (insn >> 16) & 0x1f;
        let imm = (insn >> 10) & 0x3f;
        // A 32-bit `EXTR` rotates by less than 32. The field is six bits wide
        // for both widths and the top half is unallocated for the narrow one --
        // the same rule the shifted-register forms above already apply, and the
        // one place here it was missing.
        if sf == 0 && imm >= 32 {
            return g.undefined();
        }
        let rn = (insn >> 5) & 0x1f;
        let rd = insn & 0x1f;
        g.op(
            if sf != 0 { gadget_extr_64 } else { gadget_extr_32 },
            slot::source(rn),
            slot::source(rm),
            slot::dest(rd),
            imm as u16,
        );
        return DECODED;
    }
    if op0 == 0x4 {
        return logical_imm(g, insn);
    }
    if insn & 0x1f80_0000 == 0x1280_0000 {
        return move_wide(g, insn);
    }
    if insn & 0x1f80_0000 == 0x1300_0000 {
        return bitfield(g, insn);
    }

    g.undefined()
}

/// `ADR` and `ADRP`, plus the two pairs they are almost always half of.
///
/// The address is computed *here*, at compile time, because the pc of the
/// instruction is known then — so the gadget stores a constant rather than
/// doing arithmetic. That is also what makes the two fusions below possible.
fn adr(g: &mut Gen, insn: u32) -> c_int {
    let rd = insn & 0x1f;
    let is_adrp = (insn >> 31) & 1 != 0;
    let imm = decode::adr_imm(insn);

    let target = if is_adrp {
        // The page, not the address: the low twelve bits of the pc are dropped
        // and the immediate is a count of pages.
        (g.orig_ip() & !0xfff).wrapping_add((imm as u64) << 12)
    } else {
        g.orig_ip().wrapping_add(imm as u64)
    };

    // `ADRP` is almost never alone: it is the first half of a two-instruction
    // sequence that forms an address and then uses it, and every compiler
    // emits it that way for anything outside ±1 MB.
    if is_adrp
        && rd != 31
        && let Some(next) = g.peek()
    {
        // `ADRP Xd, #page` then `LDR Xt, [Xd, #imm12]`, which is how a
        // global is read.
        if next & 0xffc0_0000 == 0xf940_0000 {
            let ldr_rt = next & 0x1f;
            let ldr_rn = (next >> 5) & 0x1f;
            let offset = ((next >> 10) & 0xfff) << 3; // scaled by 8
            if ldr_rn == rd {
                g.consume(1);
                g.faults_as_the_last();
                g.op(gadget_fused_adrp_ldr64, slot::dest(rd), 0, slot::dest(ldr_rt), 0);
                g.emit(target);
                // The top byte of an address is ignored.
                g.emit(target.wrapping_add(offset as u64) & 0x00ff_ffff_ffff_ffff);
                return DECODED;
            }
        }
        // `ADRP Xd, #page` then `ADD Xd, Xd, #imm12`, which is how its
        // address is taken: a constant. Same destination both times, no shift.
        if next & 0xffc0_0000 == 0x9100_0000 && next & 0x1f == rd && (next >> 5) & 0x1f == rd {
            g.consume(1);
            g.constant(rd, target.wrapping_add((next >> 10) as u64 & 0xfff));
            return DECODED;
        }
    }

    // All 64 bits: `ADRP` at a low pc with a negative offset is a register
    // value above 2^48, and masking it (as this once did, to pack it next to
    // `rd`) is a different answer from a real CPU.
    g.constant(rd, target);
    DECODED
}

/// `ADD`/`SUB` with a 12-bit immediate, optionally shifted left by 12.
fn add_sub_imm(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let op = (insn >> 30) & 1; // 0 add, 1 sub
    let s = (insn >> 29) & 1; // set flags
    let sh = (insn >> 22) & 1; // LSL #12
    let imm12 = (insn >> 10) & 0xfff;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    // `SUBS`/`CMP` followed by `B.cond` is the commonest pair in any program,
    // and fusing it removes a whole trip through the dispatch loop.
    //
    // `ADDS` is the `SUBS` of the negative, flags and all, but for a zero.
    let imm = (imm12 as i64) << (12 * sh);
    if s != 0
        && (op == 1 || imm != 0)
        && let Some(r) = fuse::subs_imm_bcond(g, sf, rd, rn, if op == 1 { imm } else { -imm })
    {
        return r;
    }

    // What is added, or for `SUBS` subtracted. The flags of an addition are those
    // of subtracting the negative, but for a zero, and then the gadget with the
    // immediate in its operand word does for both.
    let wide = sf != 0;
    if s == 0 {
        // Register 31 is `SP` on both sides.
        let (rn, rd) = (slot::base(rn), slot::base(rd));
        let imm = if op != 0 { -imm } else { imm };
        if imm == 0 {
            g.op(if wide { gadget_move_64 } else { gadget_move_32 }, rn, 0, rd, 0);
        } else if let Ok(imm) = i16::try_from(imm) {
            g.op(if wide { gadget_add_imm_64 } else { gadget_add_imm_32 }, rn, 0, rd, imm as u16);
        } else {
            g.op(if wide { gadget_add_word_64 } else { gadget_add_word_32 }, rn, 0, rd, 0);
            g.emit(imm as u64);
        }
        return DECODED;
    }
    let (rn, rd) = (slot::base(rn), slot::dest(rd));
    let subtracted = if op != 0 { Some(imm) } else { (imm != 0).then_some(-imm) };
    if let Some(Ok(imm)) = subtracted.map(i16::try_from) {
        g.op(if wide { gadget_subs_imm_64 } else { gadget_subs_imm_32 }, rn, 0, rd, imm as u16);
        return DECODED;
    }
    let gadget = match (op != 0, wide) {
        (true, true) => gadget_subs_word_64,
        (true, false) => gadget_subs_word_32,
        (false, true) => gadget_adds_word_64,
        (false, false) => gadget_adds_word_32,
    };
    g.op(gadget, rn, 0, rd, 0);
    g.emit(imm as u64);
    DECODED
}

/// `AND`, `ORR`, `EOR` and `ANDS` with a bitmask immediate.
fn logical_imm(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let opc = (insn >> 29) & 0x3;
    let n = (insn >> 22) & 1;
    let immr = (insn >> 16) & 0x3f;
    let imms = (insn >> 10) & 0x3f;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    let Some(imm) = decode::bitmask_imm(n, imms, immr, sf != 0) else {
        // Two of the thirteen-bit encodings are unallocated, and a guest can
        // write either.
        return g.undefined();
    };

    // `AND Wd, Wn, #mask` then `CMP Wd, #imm` then `B.cond`: three
    // instructions in one gadget, and the commonest triple there is.
    if opc == 0
        && sf == 0
        && rd != 31
        && let Some(r) = fuse::and_cmp32_bcond(g, rd, rn, imm)
    {
        return r;
    }

    // Register 31 is `SP` as the destination, but for `ANDS`.
    let dest = if opc == 3 { slot::dest(rd) } else { slot::base(rd) };
    // `ORR Xd, XZR, #imm` is how a constant that is a bitmask is spelled.
    if rn == 31 && opc != 3 {
        g.constant_at(dest, if opc == 0 { 0 } else { imm });
        return DECODED;
    }
    let gadget = match (opc, sf != 0) {
        (0, _) => gadget_and_word,
        (1, true) => gadget_orr_word_64,
        (1, false) => gadget_orr_word_32,
        (2, true) => gadget_eor_word_64,
        (2, false) => gadget_eor_word_32,
        (_, true) => gadget_ands_word_64,
        (_, false) => gadget_ands_word_32,
    };
    g.op(gadget, slot::source(rn), 0, dest, 0);
    g.emit(imm);
    DECODED
}

/// `MOVN`, `MOVZ` and `MOVK`: sixteen bits into one of four halfword slots.
fn move_wide(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let opc = (insn >> 29) & 0x3;
    let hw = (insn >> 21) & 0x3;
    let rd = insn & 0x1f;

    // A 32-bit destination has only two halfwords, so `hw` above 1 is not an
    // encoding — it is unallocated rather than a shift off the end.
    if sf == 0 && hw >= 2 {
        return g.undefined();
    }

    // A write to a `W` register clears the top half of the `X` one.
    let width = if sf != 0 { u64::MAX } else { 0xffff_ffff };
    let set = |insn: u32| (((insn >> 5) & 0xffff) as u64) << (16 * ((insn >> 21) & 0x3));
    let keep = |insn: u32| !(0xffff << (16 * ((insn >> 21) & 0x3))) & width;
    let mut value = match opc {
        0 => !set(insn) & width,
        2 => set(insn),
        3 if rd == 31 => return DECODED,
        3 => {
            g.op(gadget_movk, slot::source(rd), 0, slot::dest(rd), 0);
            g.emit(keep(insn));
            g.emit(set(insn));
            return DECODED;
        }
        _ => return g.undefined(), // opc 1 is unallocated
    };
    // The rest of a constant that needs more than sixteen bits: each `MOVK` of the
    // same register at the same width. Three of them, for there are four halfwords. A
    // guest may write any number, and the length of a block is looked at between one
    // instruction and the next.
    let movk = 0x7280_0000 | (sf << 31) | rd;
    for _ in 0..3 {
        let Some(next) = g.peek() else { break };
        if next & 0xff80_001f != movk || (sf == 0 && next & (1 << 22) != 0) {
            break;
        }
        g.consume(1);
        value = value & keep(next) | set(next);
    }
    g.constant(rd, value);
    DECODED
}

/// `SBFM`, `BFM` and `UBFM`, and the seven aliases the assembler spells over
/// them.
///
/// One encoding, seven mnemonics: `LSL`, `LSR`, `ASR`, `UBFX`, `SBFX`, `BFI`
/// and the sign/zero extends are all `immr`/`imms` pairs. Recognising an alias
/// is worth it: a shift is less work than a field, and a byte, a halfword or a word
/// of a register is less than either.
fn bitfield(g: &mut Gen, insn: u32) -> c_int {
    let sf = (insn >> 31) & 1;
    let opc = (insn >> 29) & 0x3;
    let n = (insn >> 22) & 1;
    let immr = (insn >> 16) & 0x3f;
    let imms = (insn >> 10) & 0x3f;
    let rn = (insn >> 5) & 0x1f;
    let rd = insn & 0x1f;

    // `N` selects the register width and must agree with `sf`, and a 32-bit
    // operation cannot name a bit at 32 or above -- both fields are six bits
    // wide for both widths. None of the three was read: `N` was not extracted
    // at all, so a 32-bit `SBFM` with `N = 1` ran, and so did one asking for
    // bit 40 of a `W` register. 480 encodings, every one `SIGILL` on a real
    // kernel.
    if n != sf || (sf == 0 && (imms >= 32 || immr >= 32)) {
        return g.undefined();
    }

    if opc == 3 {
        return g.undefined();
    }
    if rd == 31 {
        return DECODED;
    }

    // `width` bits from `from` up go to `to` and up. One of the two is zero.
    let size = if sf != 0 { 64 } else { 32 };
    let (width, from, to) = if imms >= immr { (imms - immr + 1, immr, 0) } else { (imms + 1, 0, size - immr) };
    let (source, dest) = (slot::source(rn), slot::dest(rd));

    if opc == 1 {
        // `BFM` keeps the rest of the destination. Turning a 64-bit register right
        // by this brings the field to where it goes, at either width.
        let turn = if to == 0 { from } else { 64 - to };
        let mask = u64::MAX >> (64 - width) << to;
        g.op(if sf != 0 { gadget_bfm_64 } else { gadget_bfm_32 }, source, dest, dest, turn as u16);
        g.emit(mask);
        return DECODED;
    }
    let signed = opc == 0;

    // A field that is a byte, a halfword or a word of the register, put at the
    // bottom: a load of that part of it.
    if to == 0 && from % 8 == 0 {
        let part: Option<Gadget> = match (width, signed, sf != 0) {
            (8, false, _) => Some(gadget_move_uxtb),
            (16, false, _) => Some(gadget_move_uxth),
            (32, false, _) | (32, true, false) => Some(gadget_move_32),
            (64, ..) => Some(gadget_move_64),
            (8, true, true) => Some(gadget_move_sxtb_64),
            (8, true, false) => Some(gadget_move_sxtb_32),
            (16, true, true) => Some(gadget_move_sxth_64),
            (16, true, false) => Some(gadget_move_sxth_32),
            (32, true, true) => Some(gadget_move_sxtw),
            _ => None,
        };
        if let Some(part) = part {
            g.op(part, source + from as u64 / 8, 0, dest, 0);
            return DECODED;
        }
    }

    // A field that reaches the top on one side is a shift.
    if from + width == size {
        let gadget = match (signed, sf != 0) {
            (true, true) => gadget_asr_imm_64,
            (true, false) => gadget_asr_imm_32,
            (false, true) => gadget_lsr_imm_64,
            (false, false) => gadget_lsr_imm_32,
        };
        g.op(gadget, source, 0, dest, from as u16);
        return DECODED;
    }
    if to + width == size {
        g.op(if sf != 0 { gadget_lsl_imm_64 } else { gadget_lsl_imm_32 }, source, 0, dest, to as u16);
        return DECODED;
    }

    // Up to the top, and down to where it goes. Without a sign to copy, a field of a
    // 32-bit register is one of the 64-bit register it is the bottom of.
    let (gadget, top): (Gadget, u32) = match (signed, sf != 0) {
        (false, _) => (gadget_ubfm, 64),
        (true, true) => (gadget_sbfm_64, 64),
        (true, false) => (gadget_sbfm_32, 32),
    };
    let (up, down) = (top - from - width, top - width - to);
    g.op(gadget, source, 0, dest, (up | down << 8) as u16);
    DECODED
}

#[cfg(test)]
mod tests {
    use super::{bitfield, decode};
    use crate::slot;
    use crate::harness::Decoder;

    /// The bitfield aliases, which are one encoding wearing seven names. What
    /// is checked is the *recognition*, because emitting the general one for a
    /// shift is correct and slower, and emitting a shift for something that is
    /// not one is wrong.
    #[test]
    fn a_bitfield_is_the_least_that_it_can_be() {
        use crate::gadgets::*;
        let (x0, x1) = (slot::dest(0), slot::source(1));
        // `x0` out of `x1`: the gadget, where it reads and its immediate.
        let of = |sf: u32, opc: u32, immr: u32, imms: u32| {
            let mut b = crate::Builder::start(0);
            bitfield(&mut b.decoder(), 0x1300_0020 | sf << 31 | opc << 29 | sf << 22 | immr << 16 | imms << 10);
            let &[gadget, ops] = b.code() else { panic!("{:x?}", b.code()) };
            assert_eq!(ops >> 40 & 0xff, x0 / 8);
            (gadget, ops as u32 as u64 - x1, ops >> 48)
        };
        let is = |g: crate::Gadget, at: u64, imm: u64| (g as usize as u64, at, imm);
        const S: u32 = 0;
        const U: u32 = 2;
        assert_eq!(of(1, U, 7, 63), is(gadget_lsr_imm_64, 0, 7), "lsr x0, x1, #7");
        assert_eq!(of(0, U, 7, 31), is(gadget_lsr_imm_32, 0, 7));
        assert_eq!(of(1, U, 57, 56), is(gadget_lsl_imm_64, 0, 7), "lsl x0, x1, #7");
        assert_eq!(of(0, U, 25, 24), is(gadget_lsl_imm_32, 0, 7));
        assert_eq!(of(1, U, 63, 62), is(gadget_lsl_imm_64, 0, 1));
        assert_eq!(of(1, S, 7, 63), is(gadget_asr_imm_64, 0, 7));
        assert_eq!(of(0, S, 7, 31), is(gadget_asr_imm_32, 0, 7));
        // Whole bytes of the register, wherever they are.
        assert_eq!(of(1, U, 0, 7), is(gadget_move_uxtb, 0, 0));
        assert_eq!(of(1, U, 8, 15), is(gadget_move_uxtb, 1, 0), "ubfx x0, x1, #8, #8");
        assert_eq!(of(1, U, 32, 63), is(gadget_move_32, 4, 0), "lsr x0, x1, #32");
        assert_eq!(of(1, S, 0, 31), is(gadget_move_sxtw, 0, 0));
        assert_eq!(of(0, S, 16, 31), is(gadget_move_sxth_32, 2, 0), "asr w0, w1, #16");
        assert_eq!(of(0, S, 0, 31), is(gadget_move_32, 0, 0), "asr w0, w1, #0");
        // And what is none of them: up, and down.
        assert_eq!(of(1, U, 7, 62), is(gadget_ubfm, 0, 1 | 8 << 8), "ubfx x0, x1, #7, #56");
        assert_eq!(of(0, U, 28, 7), is(gadget_ubfm, 0, 56 | 52 << 8), "ubfiz w0, w1, #4, #8");
        assert_eq!(of(0, S, 1, 4), is(gadget_sbfm_32, 0, 27 | 28 << 8), "sbfx w0, w1, #1, #4");
        assert_eq!(of(1, S, 60, 7), is(gadget_sbfm_64, 0, 56 | 52 << 8), "sbfiz x0, x1, #4, #8");
    }

    /// The result of `ADRP` is a register value: a negative page offset from a
    /// low pc wraps below zero and keeps all 64 bits. The operand carried it in
    /// 48 bits, so `adrp x0, #-1 page` at pc 0 gave `0x0000_ffff_ffff_f000`.
    #[test]
    fn adrp_keeps_all_sixty_four_bits() {
        let mut d = Decoder::new();
        // ADRP X0, #-1 (immhi = all ones, immlo = 0b11).
        let adrp_back = 0x9000_0000u32 | (0x7ffff << 5) | (3 << 29);
        assert!(d.decodes(decode, adrp_back));
        let (rd, target) = d.last_pair();
        assert_eq!(rd, slot::dest(0));
        assert_eq!(target, 0u64.wrapping_sub(0x1000));
    }

    /// `ADDG`/`SUBG` (op0 = 3, MTE) are not advertised and are unallocated
    /// here; they were matched with the add/subtract immediate and ran as it.
    #[test]
    fn add_subtract_with_tags_is_undefined() {
        let mut d = Decoder::new();
        // ADD X0, X1, #1 is 0x91000420; setting bit 23 makes it ADDG.
        assert!(d.decodes(decode, 0x9100_0420), "add x0, x1, #1");
        assert!(!d.decodes(decode, 0x9100_0420 | (1 << 23)), "addg");
        assert!(!d.decodes(decode, 0xd100_0420 | (1 << 23)), "subg");
        assert!(!d.decodes(decode, 0x1100_0420 | (1 << 23)), "sf=0 form");
    }

    /// `ADRP` drops the low twelve bits of the pc and scales the immediate by
    /// a page; `ADR` does neither. Getting them the same way round is an
    /// address that is right for one and four kilobytes out for the other.
    #[test]
    fn adrp_is_relative_to_the_page_and_adr_to_the_instruction() {
        let pc = 0x1234_5678u64;
        let imm = 3i64;
        let adr_target = pc.wrapping_add(imm as u64);
        let adrp_target = (pc & !0xfff).wrapping_add((imm as u64) << 12);
        assert_eq!(adr_target, 0x1234_567b);
        assert_eq!(adrp_target, 0x1234_8000);
        assert_eq!(adrp_target & 0xfff, 0, "an adrp result is page aligned");
        // Negative, which is what a backward reference produces.
        let back = (pc & !0xfff).wrapping_add(((-2i64) as u64) << 12);
        assert_eq!(back, 0x1234_3000);
    }

    /// A 32-bit `MOVZ`/`MOVK` has two halfword slots, not four. `hw` of 2 or 3
    /// is unallocated, and treating it as a shift writes past the register.
    #[test]
    fn a_32_bit_move_wide_has_only_two_slots() {
        let mut d = Decoder::new();
        for opc in [0u32, 2, 3] {
            for hw in 0..4u32 {
                let mov = |sf: u32| 0x1280_0000 | (sf << 31) | (opc << 29) | (hw << 21);
                assert!(d.decodes(decode, mov(1)), "a 64-bit destination has four");
                assert_eq!(d.decodes(decode, mov(0)), hw < 2, "opc {opc} hw {hw}");
            }
        }
    }

    /// What a move leaves is worked out here, so this is the whole of `MOVZ` and
    /// `MOVN` and both operands of `MOVK`.
    #[test]
    fn a_move_wide_is_a_constant_at_its_own_width() {
        let words = |insns: &[u32]| {
            crate::harness::with_guest_memory(0, insns, || {
                let mut b = crate::Builder::start(0);
                // SAFETY: the harness's memory, which needs no TLB.
                unsafe { crate::step::gen_step(&mut b, std::ptr::null_mut()) };
                (b.code().get(1..).map(<[u64]>::to_vec).unwrap_or_default(), b.ip() / 4)
            })
        };
        let mov = |sf: u32, opc: u32, hw: u32, rd: u32| {
            0x1280_0000 | (sf << 31) | (opc << 29) | (hw << 21) | (0x1234 << 5) | rd
        };
        let x7 = slot::dest(7);
        let one = |insn: u32| words(&[insn]).0;
        assert_eq!(one(mov(1, 2, 3, 7)), [x7, 0x1234_0000_0000_0000], "movz x7, lsl #48");
        assert_eq!(one(mov(0, 2, 1, 7)), [x7, 0x1234_0000], "movz w7, lsl #16");
        assert_eq!(one(mov(1, 0, 0, 7)), [x7, 0xffff_ffff_ffff_edcb], "movn x7");
        assert_eq!(one(mov(0, 0, 1, 7)), [x7, 0xedcb_ffff], "movn w7, lsl #16");
        let itself = slot::ops(x7, 0, x7, 0);
        assert_eq!(one(mov(1, 3, 2, 7)), [itself, 0xffff_0000_ffff_ffff, 0x1234_0000_0000], "movk x7, lsl #32");
        assert_eq!(one(mov(0, 3, 0, 7)), [itself, 0xffff_0000, 0x1234], "movk w7");
        for opc in [0u32, 2, 3] {
            assert!(one(mov(1, opc, 0, 31)).is_empty(), "into xzr it is nothing");
        }

        // A constant in pieces is one, as far as the pieces are of the same register
        // at the same width.
        let pieces = [mov(1, 0, 0, 7), mov(1, 3, 1, 7), mov(1, 3, 3, 7), mov(1, 3, 2, 6)];
        assert_eq!(words(&pieces), (vec![x7, 0x1234_ffff_1234_edcb], 3));
        assert_eq!(words(&[mov(1, 2, 0, 7), mov(0, 3, 1, 7)]), (vec![x7, 0x1234], 1), "a movk of w7 clears the rest");
        assert_eq!(words(&[mov(0, 2, 0, 7), mov(0, 3, 2, 7)]).1, 1, "and one past the end of w7 is no instruction");
        // As many as a constant has, or a program of nothing else is one instruction.
        assert_eq!(words(&[[mov(1, 2, 0, 7)].as_slice(), &[mov(1, 3, 1, 7); 5000]].concat()).1, 4);
    }

    /// `N` selects the width for a bitfield and must agree with `sf`, and a
    /// 32-bit operation names no bit at 32 or above — in `imms` or in `immr`.
    /// None of the three was read, so a 32-bit `SBFM` asking for bit 40 of a
    /// `W` register ran.
    #[test]
    fn a_bitfield_is_the_width_its_n_and_sf_agree_on() {
        let mut d = Decoder::new();
        let bf = |sf: u32, opc: u32, n: u32, immr: u32, imms: u32| {
            0x1300_0000 | (sf << 31) | (opc << 29) | (n << 22) | (immr << 16) | (imms << 10)
        };
        for opc in 0..3u32 {
            assert!(d.decodes(bitfield, bf(0, opc, 0, 0, 0)), "32-bit, N = 0");
            assert!(d.decodes(bitfield, bf(1, opc, 1, 0, 0)), "64-bit, N = 1");
            assert!(
                !d.decodes(bitfield, bf(0, opc, 1, 0, 0)),
                "32-bit with N = 1"
            );
            assert!(
                !d.decodes(bitfield, bf(1, opc, 0, 0, 0)),
                "64-bit with N = 0"
            );
            assert!(!d.decodes(bitfield, bf(0, opc, 0, 0, 32)), "imms 32 of a W");
            assert!(!d.decodes(bitfield, bf(0, opc, 0, 32, 0)), "immr 32 of a W");
            // The same numbers are fine at 64 bits.
            assert!(d.decodes(bitfield, bf(1, opc, 1, 32, 32)));
        }
        // `opc = 3` names nothing at either width, and already did not decode.
        assert!(!d.decodes(bitfield, bf(1, 3, 1, 0, 0)));
    }

    /// A 32-bit `EXTR` rotates by less than 32: the field is six bits wide for
    /// both widths and the top half is unallocated for the narrow one. The
    /// shifted-register forms already applied that rule and this was the one
    /// place it was missing.
    #[test]
    fn a_32_bit_extract_rotates_by_less_than_32() {
        let mut d = Decoder::new();
        let extr = |sf: u32, n: u32, imms: u32| 0x1380_0000 | (sf << 31) | (n << 22) | (imms << 10);
        assert!(
            d.decodes(decode, extr(0, 0, 31)),
            "31 is the largest 32-bit rotate"
        );
        assert!(!d.decodes(decode, extr(0, 0, 32)));
        assert!(!d.decodes(decode, extr(0, 0, 63)));
        assert!(
            d.decodes(decode, extr(1, 1, 63)),
            "and 63 is fine at 64 bits"
        );
    }
}
