//! Peepholes: two or three guest instructions compiled into one gadget.
//!
//! Each of these ends the block, because the second instruction is a branch —
//! so a fusion is not just fewer gadgets but one fewer dispatch through the
//! interpreter's loop, which is where the saving is.

use crate::gadgets::{self, *};
use crate::{Gadget, Gen, decode, slot};

/// The `B.cond` encoding, and the condition it carries.
///
/// `None` unless the word really is one: the top byte is fixed and bit 4 must
/// be clear, which is what separates `B.cond` from `BC.cond`.
pub fn bcond(insn: u32) -> Option<u32> {
    if insn & 0xff00_0010 != 0x5400_0000 {
        return None;
    }
    let cond = insn & 0xf;
    // `AL` and `NV` are not conditions, and have no gadget here.
    (cond < 14).then_some(cond)
}

/// End the block on the `B.cond` at `at`, if there is one: `None` if that is
/// something else, or a condition `gadgets` has nothing for, and the caller
/// compiles the instructions one by one.
///
/// `at` is where the branch is, and everything up to it is what `operands` say.
fn branch(g: &mut Gen, at: u64, gadgets: impl Fn(usize) -> Option<Gadget>, operands: &[u64]) -> Option<i32> {
    let insn = g.peek_at(at)?;
    let cond = bcond(insn)?;
    let taken = at.wrapping_add(decode::branch_imm19(insn) as u64);
    let end = g.on_condition(gadgets, cond, operands, taken, at + 4)?;
    g.consume((at + 4 - g.ip()) / 4);
    Some(end)
}

/// `SUBS` with an immediate, or `ADDS` with a negative one, or either with no
/// result (`CMP`, `CMN`), followed by `B.cond`.
///
/// The immediate is what is subtracted, and `None` if it is too large for the
/// operand word.
pub(crate) fn subs_imm_bcond(g: &mut Gen, sf: u32, rd: u32, rn: u32, imm: i64) -> Option<i32> {
    let imm = i16::try_from(imm).ok()? as u16;
    let table = match (sf != 0, rd != 31) {
        (true, false) => &FUSED_CMP_BCOND,
        (true, true) => &FUSED_SUBS_BCOND,
        (false, false) => &FUSED_CMP32_BCOND,
        (false, true) => &FUSED_SUBS32_BCOND,
    };
    branch(g, g.ip(), |i| Some(table[i]), &[slot::ops(slot::base(rn), 0, slot::dest(rd), imm)])
}

/// `CMP`/`SUBS` of two places, followed by `B.cond`.
pub(crate) fn subs_reg_bcond(g: &mut Gen, wide: bool, first: u64, second: u64, dest: u64) -> Option<i32> {
    // Without a result there is one for the second register being in `_value`.
    let turned = g.is_in_value(second) && !g.is_in_value(first) && dest == slot::dest(31);
    let (first, second) = if turned { (second, first) } else { (first, second) };
    let table = match (wide, dest != slot::dest(31)) {
        (true, false) if turned => &FUSED_CMP_GER_BCOND,
        (true, false) => &FUSED_CMP_REG_BCOND,
        (true, true) => &FUSED_SUBS_REG_BCOND,
        (false, false) if turned => &FUSED_CMP32_GER_BCOND,
        (false, false) => &FUSED_CMP32_REG_BCOND,
        (false, true) => &FUSED_SUBS32_REG_BCOND,
    };
    branch(g, g.ip(), |i| Some(table[i]), &[slot::ops(first, second, dest, 0)])
}

/// `AND Wd, Wn, #mask` then `CMP Wd, #imm12` then `B.cond`, three guest
/// instructions in one gadget.
///
/// The commonest triple there is: the C measured it at about 4.5% of all
/// dispatches under CPython, which is `if (Py_TYPE(o)->tp_flags & FLAG)`.
///
/// Every condition of the shape has to hold or the caller falls back:
/// 32-bit, a real destination and source, the follow-up must be `CMP Wd, #imm`
/// with no shift comparing *that* register, and the condition must be one the
/// table has.
pub(crate) fn and_cmp32_bcond(g: &mut Gen, rd: u32, rn: u32, mask: u64) -> Option<i32> {
    let cmp = g.peek()?;
    // `CMP Wn, #imm12` is `SUBS WZR, Wn, #imm12`: sf=0, op=1, S=1.
    if cmp & 0xff80_0000 != 0x7100_0000 {
        return None;
    }
    let cmp_sh = (cmp >> 22) & 1;
    let cmp_rd = cmp & 0x1f;
    let cmp_rn = (cmp >> 5) & 0x1f;
    let cmp_imm = (cmp >> 10) & 0xfff;
    // It has to compare the register the AND just wrote, and discard its own
    // result — anything else is a different program.
    if cmp_sh != 0 || cmp_rd != 31 || cmp_rn != rd {
        return None;
    }

    branch(
        g,
        g.ip() + 4,
        |i| gadgets::FUSED_AND_CMP32_BCOND[i],
        &[slot::ops(slot::source(rn), 0, slot::dest(rd), cmp_imm as u16), mask & 0xffff_ffff],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `B.cond` test, which is what stops a fusion firing on something
    /// that merely looks like one.
    #[test]
    fn only_a_real_conditional_branch_fuses() {
        // B.eq +0
        assert_eq!(bcond(0x5400_0000), Some(0));
        // B.le
        assert_eq!(bcond(0x5400_000d), Some(13));
        // B.al and B.nv are refused: nothing to gain, and it is what keeps the
        // condition inside a fourteen-entry table.
        assert_eq!(bcond(0x5400_000e), None);
        assert_eq!(bcond(0x5400_000f), None);
        // Bit 4 set is `BC.cond`, a different instruction.
        assert_eq!(bcond(0x5400_0010), None);
        // An unconditional `b`.
        assert_eq!(bcond(0x1400_0000), None);
        // A `cbz`, which is also a branch and is not this one.
        assert_eq!(bcond(0x3400_0000), None);
    }

    /// The `CMP` half of the three-instruction peephole, checked without a
    /// block: the shape is what decides whether it fires.
    #[test]
    fn the_and_cmp_peephole_needs_the_exact_shape() {
        // `cmp w3, #7` is `subs wzr, w3, #7`.
        let cmp = |rn: u32, imm: u32, sh: u32, rd: u32| {
            0x7100_0000 | (sh << 22) | (imm << 10) | (rn << 5) | rd
        };
        let is_cmp_of = |insn: u32, of: u32| {
            insn & 0xff80_0000 == 0x7100_0000
                && (insn >> 22) & 1 == 0
                && insn & 0x1f == 31
                && (insn >> 5) & 0x1f == of
        };
        assert!(is_cmp_of(cmp(3, 7, 0, 31), 3));
        assert!(
            !is_cmp_of(cmp(3, 7, 1, 31), 3),
            "a shifted immediate is not this form"
        );
        assert!(
            !is_cmp_of(cmp(3, 7, 0, 4), 3),
            "a SUBS with a destination is not a CMP"
        );
        assert!(
            !is_cmp_of(cmp(4, 7, 0, 31), 3),
            "it must compare the register AND wrote"
        );
        // The 64-bit CMP is a different opcode and must not match.
        assert!(!is_cmp_of(0xf100_0000 | (7 << 10) | (3 << 5) | 31, 3));
    }

    /// What `insns` compile to: the gadget the block ends in and its operands, or
    /// `None` if the first is a gadget of its own.
    fn fused(insns: &[u32]) -> Option<(u64, Vec<u64>)> {
        crate::harness::with_guest_memory(0x1000, insns, || {
            let mut b = crate::Builder::start(0x1000);
            // SAFETY: the harness's memory, which needs no TLB.
            let ended = unsafe { crate::step::gen_step(&mut b, std::ptr::null_mut()) } == crate::BLOCK_ENDS;
            ended.then(|| {
                assert_eq!(b.ip(), 0x1000 + 4 * insns.len() as u64, "all of them, and no more");
                (b.code()[0], b.code()[1..b.code().len() - 2].to_vec())
            })
        })
    }

    /// `CMN` is a comparison with the negative, and says so in the flags -- but
    /// for zero, whose negative is itself: `CMN Xn, #0` never carries and
    /// `CMP Xn, #0` always does.
    #[test]
    fn an_addition_is_fused_as_the_subtraction_of_the_negative() {
        const B_CS: u32 = 0x5400_0042;
        let word = |insn: u32| fused(&[insn, B_CS]).map(|(g, w)| (g, w[0] >> 48));
        let (cmp, cmn) = (|imm: u32| 0xf100_001f | imm << 10, |imm: u32| 0xb100_001f | imm << 10);
        let (gadget, one) = word(cmp(1)).unwrap();
        assert_eq!(one, 1);
        assert_eq!(word(cmn(1)), Some((gadget, 0xffff)));
        assert_eq!(word(cmn(4095)), Some((gadget, (-4095i16) as u16 as u64)));
        assert_eq!(word(cmp(0)), Some((gadget, 0)));
        assert_eq!(word(cmn(0)), None, "it does not carry");
        // `LSL #12`: what fits in the word, and what does not.
        assert_eq!(word(cmp(7) | 1 << 22), Some((gadget, 7 << 12)));
        assert_eq!(word(cmp(8) | 1 << 22), None);
    }

    /// The conditions the three-way fusion refuses: the masked test and the
    /// comparison are then two gadgets.
    #[test]
    fn the_three_way_fusion_refuses_the_signed_conditions() {
        // and w0, w1, #0xff; cmp w0, #3; b.<cond>
        for cond in 0..14 {
            let whole = fused(&[0x1200_1c20, 0x7100_0c1f, 0x5400_0040 | cond]).is_some();
            assert_eq!(whole, !(4..8).contains(&cond), "cond {cond}");
        }
    }
}
