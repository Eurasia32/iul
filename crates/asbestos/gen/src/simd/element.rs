//! `0 Q U 01111 size L M Rm opcode H 0 Rn Rd` and `01 U 11111 ...`: an operation whose
//! second operand is one element of a register.
//!
//! It is the operation on two registers, with the element in every lane of the second.
//! So the element is copied out, and what is here is which operation that is.
//!
//! # The index and the register share three bits
//!
//! For a halfword the register is one of sixteen and `H:L:M` is the index; for a word
//! the register has `M` and the index is `H:L`; for a doubleword it is `H`, and `L`
//! must be zero. Reading `M` as the wrong one of the two is another register *and*
//! another lane.

use super::{REPLICATE, VECTORS, sized};
use crate::{DECODED, Gen, slot};
use std::ffi::c_int;

/// By `U` and the opcode: the operation on two registers, as a vector and as a scalar,
/// where there is one.
static OPERATIONS: &[(u32, u32, Option<u32>, Option<u32>)] = &[
    (0, 0x8, Some(0x0e20_9c00), None),              // MUL
    (1, 0x0, Some(0x0e20_9400), None),              // MLA
    (1, 0x4, Some(0x2e20_9400), None),              // MLS
    (0, 0xa, Some(0x0e20_c000), None),              // SMULL
    (1, 0xa, Some(0x2e20_c000), None),              // UMULL
    (0, 0x2, Some(0x0e20_8000), None),              // SMLAL
    (1, 0x2, Some(0x2e20_8000), None),              // UMLAL
    (0, 0x6, Some(0x0e20_a000), None),              // SMLSL
    (1, 0x6, Some(0x2e20_a000), None),              // UMLSL
    (0, 0xc, Some(0x0e20_b400), Some(0x5e20_b400)), // SQDMULH
    (0, 0xd, Some(0x2e20_b400), Some(0x7e20_b400)), // SQRDMULH
    (0, 0xb, Some(0x0e20_d000), Some(0x5e20_d000)), // SQDMULL
    (0, 0x3, Some(0x0e20_9000), Some(0x5e20_9000)), // SQDMLAL
    (0, 0x7, Some(0x0e20_b000), Some(0x5e20_b000)), // SQDMLSL
];

/// The same of floating-point numbers, where the low bit of `size` is the precision.
static FLOATS: &[(u32, u32, u32, u32)] = &[
    (0, 0x9, 0x2e20_dc00, 0x1e20_0800), // FMUL
    (1, 0x9, 0x0e20_dc00, 0x5e20_dc00), // FMULX
    (0, 0x1, 0x0e20_cc00, 0x5f80_1000), // FMLA
    (0, 0x5, 0x0ea0_cc00, 0x5f80_5000), // FMLS
];

/// Which register, and which element of it.
fn element(insn: u32, size: u32) -> Option<(u32, u32)> {
    let l = (insn >> 21) & 1;
    let m = (insn >> 20) & 1;
    let rm = (insn >> 16) & 0xf;
    let h = (insn >> 11) & 1;
    match size {
        1 => Some((rm, (h << 2) | (l << 1) | m)),
        2 => Some(((m << 4) | rm, (h << 1) | l)),
        3 if l == 0 => Some(((m << 4) | rm, h)),
        _ => None,
    }
}

pub fn decode(g: &mut Gen, insn: u32) -> Option<c_int> {
    let scalar = insn & 0xdf00_0400 == 0x5f00_0000;
    if !scalar && insn & 0x9f00_0400 != 0x0f00_0000 {
        return None;
    }
    let q = (insn >> 30) & 1;
    let u = (insn >> 29) & 1;
    let size = (insn >> 22) & 3;
    let opcode = (insn >> 12) & 0xf;
    let (rm, index) = element(insn, size)?;

    let word = if let Some(&(_, _, vector, one)) = FLOATS.iter().find(|f| (f.0, f.1) == (u, opcode)) {
        // `size` is 2 or 3, and 1 is a half, which is `features`'.
        let precision = (size.checked_sub(2)?) << 22;
        if scalar { one | precision } else { vector | precision | q << 30 }
    } else {
        let &(_, _, vector, one) = OPERATIONS.iter().find(|o| (o.0, o.1) == (u, opcode))?;
        if !(1..3).contains(&size) {
            return None;
        }
        if scalar { one? | size << 22 } else { sized(vector?, size, q) }
    };
    // What has no such vector -- one double -- is not in the table.
    let gadget = VECTORS.index.find(word)?;

    let place = slot::vector(rm) + ((index as u64) << size);
    g.start(REPLICATE[(2 * size + 1).min(6) as usize], slot::ops(place, 0, slot::VECTOR_TEMP / 2, 0));
    let (d, n) = (slot::vector(insn & 0x1f), slot::vector((insn >> 5) & 0x1f));
    VECTORS.run(g, gadget, n, slot::VECTOR_TEMP, d, 0);
    Some(DECODED)
}

#[cfg(test)]
mod tests {
    use super::element;

    #[test]
    fn the_index_and_the_register_share_three_bits() {
        // H=1, L=1, M=1, Rm<3:0>=0b0101.
        let insn = (1u32 << 21) | (1 << 20) | (0b0101 << 16) | (1 << 11);
        // Halfword: M belongs to the index, and v16 to v31 cannot be named.
        assert_eq!(element(insn, 1), Some((0b00101, 0b111)));
        // Word: M belongs to the register.
        assert_eq!(element(insn, 2), Some((0b10101, 0b11)));
        // Doubleword: L must be clear.
        assert_eq!(element(insn, 3), None);
        assert_eq!(element(insn & !(1 << 21), 3), Some((0b10101, 0b1)));
        // Bytes have no by-element form.
        assert_eq!(element(insn, 0), None);
    }
}
