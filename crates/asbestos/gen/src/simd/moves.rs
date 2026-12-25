//! Moves: of an element, between a vector register and a general one, of a constant, and
//! the instructions that choose.
//!
//! An element is a place in the frame like any register, some bytes into its vector. So
//! `UMOV` is the load of a byte or a halfword that `UXTB` is, `INS` is a store of one,
//! and there is no gadget here that knows about lanes.

use super::{REPLICATE, VECTORS};
use crate::gadgets::*;
use crate::{DECODED, Gadget, Gen, slot};
use std::ffi::c_int;

/// Part of a register, a byte to all of it, as a whole one. By the width, as a shift.
static MOVE: [Gadget; 5] = [
    gadget_vector_move_8,
    gadget_vector_move_16,
    gadget_vector_move_32,
    gadget_vector_move_64,
    gadget_vector_move_128,
];
static INSERT: [Gadget; 4] =
    [gadget_vector_insert_8, gadget_vector_insert_16, gadget_vector_insert_32, gadget_vector_insert_64];

/// `FCSEL`, by the precision and the condition.
static CHOOSE: [[Gadget; 14]; 2] = [
    [
        gadget_fcsel_s_eq,
        gadget_fcsel_s_ne,
        gadget_fcsel_s_cs,
        gadget_fcsel_s_cc,
        gadget_fcsel_s_mi,
        gadget_fcsel_s_pl,
        gadget_fcsel_s_vs,
        gadget_fcsel_s_vc,
        gadget_fcsel_s_hi,
        gadget_fcsel_s_ls,
        gadget_fcsel_s_ge,
        gadget_fcsel_s_lt,
        gadget_fcsel_s_gt,
        gadget_fcsel_s_le,
    ],
    [
        gadget_fcsel_d_eq,
        gadget_fcsel_d_ne,
        gadget_fcsel_d_cs,
        gadget_fcsel_d_cc,
        gadget_fcsel_d_mi,
        gadget_fcsel_d_pl,
        gadget_fcsel_d_vs,
        gadget_fcsel_d_vc,
        gadget_fcsel_d_hi,
        gadget_fcsel_d_ls,
        gadget_fcsel_d_ge,
        gadget_fcsel_d_lt,
        gadget_fcsel_d_gt,
        gadget_fcsel_d_le,
    ],
];

/// The next gadget, if the condition holds, and otherwise the flags that are given.
static UNLESS: [Gadget; 14] = [
    gadget_unless_eq,
    gadget_unless_ne,
    gadget_unless_cs,
    gadget_unless_cc,
    gadget_unless_mi,
    gadget_unless_pl,
    gadget_unless_vs,
    gadget_unless_vc,
    gadget_unless_hi,
    gadget_unless_ls,
    gadget_unless_ge,
    gadget_unless_lt,
    gadget_unless_gt,
    gadget_unless_le,
];

/// The element width and the lane index, out of the five-bit `imm5` field.
///
/// The lowest set bit says the width and everything above it is the index, so
/// `xxxx1` is a byte with a four-bit index and `x1000` a doubleword with one
/// bit. `None` when that is none of the four, which names no width at all — five
/// instructions read this field and every one of them has to handle that.
fn imm5_lane(imm5: u32) -> Option<(u32, u32)> {
    let size = imm5.trailing_zeros();
    (size < 4).then(|| (size, imm5 >> (size + 1)))
}

/// Part of a register, `1 << log2` bytes at `place`, as the whole of `d`.
pub(super) fn whole(g: &mut Gen, log2: u32, place: u64, d: u32) {
    g.start(MOVE[log2 as usize], slot::ops(place, 0, slot::vector(d) / 2, 0));
}

fn insert(g: &mut Gen, log2: u32, from: u64, to: u64) {
    g.start(INSERT[log2 as usize], slot::ops(from, 0, 0, to as u16));
}

pub fn decode(g: &mut Gen, insn: u32) -> Option<c_int> {
    copies(g, insn).or_else(|| between(g, insn)).or_else(|| choices(g, insn))
}

/// `DUP`, `INS`, `UMOV` and `SMOV`: `0 Q op 01110000 imm5 0 imm4 1 Rn Rd`.
fn copies(g: &mut Gen, insn: u32) -> Option<c_int> {
    let q = (insn >> 30) & 1;
    let (d, n) = (insn & 0x1f, (insn >> 5) & 0x1f);
    let (size, index) = imm5_lane((insn >> 16) & 0x1f)?;
    let element = |v: u32, index: u32| slot::vector(v) + ((index as u64) << size);
    let imm4 = (insn >> 11) & 0xf;

    // `DUP` of an element into a scalar.
    if insn & 0xffe0_fc00 == 0x5e00_0400 {
        whole(g, size, element(n, index), d);
        return Some(DECODED);
    }
    // `INS` of an element, whose own index is `imm4`, with nothing below its size.
    if insn & 0xffe0_8400 == 0x6e00_0400 {
        insert(g, size, element(n, imm4 >> size), element(d, index));
        return Some(DECODED);
    }
    if insn & 0xbfe0_8400 != 0x0e00_0400 {
        return None;
    }
    match imm4 {
        // `DUP` of an element, and of a general register. There is no `.1d`.
        0 | 1 if size != 3 || q != 0 => {
            let from = if imm4 == 0 { element(n, index) } else { slot::source(n) };
            g.start(REPLICATE[(2 * size + q).min(6) as usize], slot::ops(from, 0, slot::vector(d) / 2, 0));
        }
        // `INS` of a general register.
        3 if q != 0 => insert(g, size, slot::source(n), element(d, index)),
        // `SMOV`, to a register wider than the element, and `UMOV`, which has one
        // width for each: a doubleword with `Q`, and the others without.
        5 | 7 => {
            let gadget = match (imm4, size, q) {
                (5, 0, 0) => gadget_move_sxtb_32,
                (5, 0, _) => gadget_move_sxtb_64,
                (5, 1, 0) => gadget_move_sxth_32,
                (5, 1, _) => gadget_move_sxth_64,
                (5, 2, 1) => gadget_move_sxtw,
                (7, 0, 0) => gadget_move_uxtb,
                (7, 1, 0) => gadget_move_uxth,
                (7, 2, 0) => gadget_move_32,
                (7, 3, 1) => gadget_move_64,
                _ => return None,
            };
            g.op(gadget, element(n, index), 0, slot::dest(d), 0);
        }
        _ => return None,
    }
    Some(DECODED)
}

/// `FMOV` between a general register and a vector one of its width, or the upper half of
/// one: `sf 00 11110 ftype 1 rmode 11x 000000 Rn Rd`.
fn between(g: &mut Gen, insn: u32) -> Option<c_int> {
    let (d, n) = (insn & 0x1f, (insn >> 5) & 0x1f);
    match insn & 0xffff_fc00 {
        0x1e26_0000 => g.op(gadget_move_32, slot::vector(n), 0, slot::dest(d), 0),
        0x9e66_0000 => g.op(gadget_move_64, slot::vector(n), 0, slot::dest(d), 0),
        0x9eae_0000 => g.op(gadget_move_64, slot::vector(n) + 8, 0, slot::dest(d), 0),
        0x1e27_0000 => whole(g, 2, slot::source(n), d),
        0x9e67_0000 => whole(g, 3, slot::source(n), d),
        0x9eaf_0000 => insert(g, 3, slot::source(n), slot::vector(d) + 8),
        _ => return None,
    }
    Some(DECODED)
}

/// `FCSEL` and `FCCMP`: `0 00 11110 ftype 1 Rm cond x1 Rn ...`.
fn choices(g: &mut Gen, insn: u32) -> Option<c_int> {
    let (d, n, m) = (insn & 0x1f, (insn >> 5) & 0x1f, (insn >> 16) & 0x1f);
    let double = (insn >> 22) & 1;
    let cond = (insn >> 12) & 0xf;
    match insn & 0xffa0_0c00 {
        // `AL` and `NV` both hold.
        0x1e20_0c00 if cond >= 14 => whole(g, 2 + double, slot::vector(n), d),
        0x1e20_0c00 => {
            let gadget = CHOOSE[double as usize][cond as usize];
            g.start(gadget, slot::ops(slot::vector(n), slot::vector(m) / 2, slot::vector(d) / 2, 0));
        }
        0x1e20_0400 => {
            // `FCMP`, or `FCMPE` by the same bit.
            let compare = VECTORS.index.find(0x1e20_2000 | double << 22 | insn & 0x10)?;
            if cond < 14 {
                g.start(UNLESS[cond as usize], (insn as u64 & 0xf) << 28);
            }
            VECTORS.run(g, compare, slot::vector(n), slot::vector(m), 0, 0);
        }
        _ => return None,
    }
    Some(DECODED)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `imm5`'s lowest set bit is the width and the rest is the lane, so the same
    /// field means a byte with sixteen lanes or a doubleword with two.
    #[test]
    fn imm5_names_a_width_and_a_lane() {
        // `v0.b[13]`: 1 then 1101.
        assert_eq!(imm5_lane(0b11011), Some((0, 13)));
        // `v0.h[5]`: 10 then 101.
        assert_eq!(imm5_lane(0b10110), Some((1, 5)));
        // `v0.s[3]`: 100 then 11.
        assert_eq!(imm5_lane(0b11100), Some((2, 3)));
        // `v0.d[1]`: 1000 then 1.
        assert_eq!(imm5_lane(0b11000), Some((3, 1)));
        // Zero names no width, and every caller has to handle that.
        assert_eq!(imm5_lane(0), None);
        assert_eq!(imm5_lane(0b10000), None);
    }
}
