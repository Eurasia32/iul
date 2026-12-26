//! `0 Q U 011110 immh:immb opcode 1 Rn Rd` and `01 U 111110 ...`: shifts by an
//! immediate, but for those the table has, which are `SHRN`, `SQSHLU`, the lengthening
//! by nothing and the fixed-point conversions.
//!
//! # A shift by an immediate is one by a register
//!
//! The width and the amount are seven bits between them, so an instruction each would
//! be a gadget for every amount. But `USHL` takes its amount from a register, a signed
//! byte in every lane, and to the right if it is negative. So the gadgets are those,
//! with the immediate put in every byte, and the rest is made of them: an accumulation
//! is a shift and an addition, and a narrowing one is a shift and a narrowing.
//!
//! # The width and the amount share a field
//!
//! `immh:immb` holds both, and which way round is what the instruction is about: for a
//! left shift it is the width *plus* the amount, and for every other form it is
//! twice the width *minus* the amount. Reading one as the other gives a plausible
//! shift by the wrong distance. The width is the top set bit of `immh`, and `immh` of
//! zero is a different instruction, `MOVI` and its kind.

use super::{SHIFT_INSERT, VECTORS, sized};
use crate::{DECODED, Gen, slot};
use std::ffi::c_int;

/// What becomes of the shifted value.
#[derive(Clone, Copy, PartialEq)]
enum Then {
    Done,
    /// It is added to the destination.
    Added,
    /// It is put into the destination, whose other bits stay.
    Inserted,
    /// It is narrowed, by the instruction that is this word, or this one as a scalar.
    Narrowed(u32, Option<u32>),
    /// It was lengthened first.
    Lengthened,
}

const SSHL: u32 = 0x0e20_4400;
const USHL: u32 = 0x2e20_4400;
const SQSHL: u32 = 0x0e20_4c00;
const UQSHL: u32 = 0x2e20_4c00;
const SRSHL: u32 = 0x0e20_5400;
const URSHL: u32 = 0x2e20_5400;
const XTN: u32 = 0x0e21_2800;
const SQXTUN: Then = Then::Narrowed(0x2e21_2800, Some(0x7e21_2800));
const SQXTN: Then = Then::Narrowed(0x0e21_4800, Some(0x5e21_4800));
const UQXTN: Then = Then::Narrowed(0x2e21_4800, Some(0x7e21_4800));

/// By `U` and the opcode: the register shift it is, to the left or not, and then.
static SHIFTS: &[(u32, u32, u32, bool, Then)] = &[
    (0, 0x00, SSHL, false, Then::Done),      // SSHR
    (1, 0x00, USHL, false, Then::Done),      // USHR
    (0, 0x02, SSHL, false, Then::Added),     // SSRA
    (1, 0x02, USHL, false, Then::Added),     // USRA
    (0, 0x04, SRSHL, false, Then::Done),     // SRSHR
    (1, 0x04, URSHL, false, Then::Done),     // URSHR
    (0, 0x06, SRSHL, false, Then::Added),    // SRSRA
    (1, 0x06, URSHL, false, Then::Added),    // URSRA
    (1, 0x08, USHL, false, Then::Inserted),  // SRI
    (0, 0x0a, USHL, true, Then::Done),       // SHL
    (1, 0x0a, USHL, true, Then::Inserted),   // SLI
    (0, 0x0e, SQSHL, true, Then::Done),      // SQSHL
    (1, 0x0e, UQSHL, true, Then::Done),      // UQSHL
    (0, 0x11, URSHL, false, Then::Narrowed(XTN, None)), // RSHRN
    (1, 0x10, SSHL, false, SQXTUN),          // SQSHRUN
    (1, 0x11, SRSHL, false, SQXTUN),         // SQRSHRUN
    (0, 0x12, SSHL, false, SQXTN),           // SQSHRN
    (1, 0x12, USHL, false, UQXTN),           // UQSHRN
    (0, 0x13, SRSHL, false, SQXTN),          // SQRSHRN
    (1, 0x13, URSHL, false, UQXTN),          // UQRSHRN
    (0, 0x14, USHL, true, Then::Lengthened), // SSHLL
    (1, 0x14, USHL, true, Then::Lengthened), // USHLL
];

pub fn decode(g: &mut Gen, insn: u32) -> Option<c_int> {
    let scalar = insn & 0xdf80_0400 == 0x5f00_0400;
    if !scalar && insn & 0x9f80_0400 != 0x0f00_0400 {
        return None;
    }
    let immh = (insn >> 19) & 0xf;
    if immh == 0 {
        return None;
    }
    let q = (insn >> 30) & 1;
    let u = (insn >> 29) & 1;
    let opcode = (insn >> 11) & 0x1f;
    let &(_, _, shift, left, then) = SHIFTS.iter().find(|s| (s.0, s.1) == (u, opcode))?;

    let size = immh.ilog2();
    let bits = 8 << size;
    let field = (insn >> 16) & 0x7f;
    let amount = if left { field - bits } else { 2 * bits - field };
    let by = if left { amount as i16 } else { -(amount as i16) };
    let (d, n) = (slot::vector(insn & 0x1f), slot::vector((insn >> 5) & 0x1f));

    // The shift, on lanes of `size` in the whole register or half of it, or on one.
    let shifted = |g: &mut Gen, size: u32, q: u32, scalar: bool, from: u64, to: u64| {
        let word = if scalar { shift & 0x2fff_ffff | 0x5000_0000 | size << 22 } else { sized(shift, size, q) };
        let gadget = VECTORS.index.by_amount(word)?;
        VECTORS.run(g, gadget, from, 0, to, by as u16);
        Some(())
    };

    match then {
        Then::Narrowed(narrow, one) => {
            // The amount is of lanes twice as wide, of which there is a whole register.
            let narrow = if scalar { one? } else { sized(narrow, size, q) };
            let gadget = VECTORS.index.find(if scalar { narrow | size << 22 } else { narrow })?;
            shifted(g, size + 1, 1, false, n, slot::VECTOR_TEMP)?;
            VECTORS.run(g, gadget, slot::VECTOR_TEMP, 0, d, 0);
        }
        Then::Lengthened => {
            if scalar || size == 3 {
                return None;
            }
            let long = VECTORS.index.find(0x0f00_a400 | u << 29 | q << 30 | bits << 16)?;
            let step = VECTORS.index.by_amount(sized(shift, size + 1, 1))?;
            VECTORS.run(g, long, n, 0, slot::VECTOR_TEMP, 0);
            VECTORS.run(g, step, slot::VECTOR_TEMP, 0, d, by as u16);
        }
        // A scalar is a doubleword, but for the saturating ones.
        _ if scalar && size != 3 && !matches!(shift, SQSHL | UQSHL) => return None,
        Then::Done => shifted(g, size, q, scalar, n, d)?,
        Then::Added => {
            let add = VECTORS.index.find(if scalar { 0x5ee0_8400 } else { sized(0x0e20_8400, size, q) })?;
            shifted(g, size, q, scalar, n, slot::VECTOR_TEMP)?;
            VECTORS.run(g, add, d, slot::VECTOR_TEMP, d, 0);
        }
        Then::Inserted => {
            if !scalar && size == 3 && q == 0 {
                return None;
            }
            let lane = u64::MAX >> (64 - bits);
            let taken = if left { lane << amount & lane } else { lane.checked_shr(amount).unwrap_or(0) };
            g.start(SHIFT_INSERT[if scalar { 6 } else { 2 * size + q } as usize], slot::ops(n, 0, d / 2, by as u16));
            g.emit((0..64 / bits).fold(0, |v, i| v | taken << (i * bits)));
        }
    }
    Some(DECODED)
}
