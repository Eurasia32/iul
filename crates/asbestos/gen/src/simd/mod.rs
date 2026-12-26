//! SIMD and floating-point.
//!
//! Most of these are one instruction and one gadget: `crates/asbestos/vector` lists them,
//! and what is on the list is run on the places its registers are in. An encoding that
//! is not there is one of the few that are put together here from those that are, or is
//! not an instruction:
//!
//! | | |
//! | --- | --- |
//! | [`moves`] | elements, general registers, `FCSEL` and `FCCMP` |
//! | [`shift`] | shifts by an immediate |
//! | [`element`] | operations by one element |
//! | [`modimm`] | constants |
//! | [`crypto`] | what the oldest host has no instruction for, and tables of several registers |
//!
//! `fiber_frame.vector_temp` is what one gadget of an instruction leaves for the next.
//!
//! # What checks it
//!
//! Every encoding in the class at random, one at a time on the CPU and here, found the
//! same answers and the same refusals.

use crate::gadgets::*;
use crate::{DECODED, Gadget, Gen, slot};
use asbestos_vector::{Found, Index, Shape};
use std::ffi::c_int;
use std::sync::LazyLock;

pub mod crypto;
pub mod element;
pub mod modimm;
pub mod moves;
pub mod shift;

/// `DUP`, by arrangement: `size:Q`, without the `.1d` there is none of.
static REPLICATE: [Gadget; 7] = [
    gadget_vector_replicate_8b,
    gadget_vector_replicate_16b,
    gadget_vector_replicate_4h,
    gadget_vector_replicate_8h,
    gadget_vector_replicate_2s,
    gadget_vector_replicate_4s,
    gadget_vector_replicate_2d,
];

/// `SLI` and `SRI` the same way, with the scalar in the place of `.1d`.
static SHIFT_INSERT: [Gadget; 8] = [
    gadget_vector_shift_insert_8b,
    gadget_vector_shift_insert_16b,
    gadget_vector_shift_insert_4h,
    gadget_vector_shift_insert_8h,
    gadget_vector_shift_insert_2s,
    gadget_vector_shift_insert_4s,
    gadget_vector_shift_insert_1d,
    gadget_vector_shift_insert_2d,
];

/// `size` and `Q` where a vector instruction has them.
fn sized(word: u32, size: u32, q: u32) -> u32 {
    word | size << 22 | q << 30
}

/// The listed gadgets: which there are, and where those of each shape start and how far
/// they are apart.
pub(crate) struct Vectors {
    pub index: Index,
    at: [(u64, u64); Shape::ALL.len()],
}

/// Made the first time a block with one of them is compiled, in some tens of
/// microseconds.
pub(crate) static VECTORS: LazyLock<Vectors> = LazyLock::new(|| {
    let index = Index::new();
    let at = Shape::ALL.map(|shape| {
        let (start, end) = assembled(shape);
        let count = index.count(shape) as u64;
        assert!(count != 0 && (end - start).is_multiple_of(count), "{shape:?} is not {count} gadgets");
        (start, (end - start) / count)
    });
    Vectors { index, at }
});

impl Vectors {
    /// Run a gadget of the list on these places. A general register's is one of
    /// [`slot`]'s, and the third source goes where an immediate does.
    pub fn run(&self, g: &mut Gen, found: Found, first: u64, second: u64, dest: u64, imm: u16) {
        let (start, each) = self.at[found.shape as usize];
        // A vector register's place is in sixteens, and a general one's in eights.
        let general = found.shape == Shape::ToGeneral;
        let ops = slot::ops(first, second / 2, if general { dest } else { dest / 2 }, imm);
        // SAFETY: `found.index` is one of the gadgets there are of this shape.
        unsafe { g.start_at(start + each * found.index as u64, ops) };
        g.left_in_value(general.then_some(dest));
    }

    /// Run the instruction that `insn` is, on its own registers.
    fn run_as_it_is(&self, g: &mut Gen, found: Found, insn: u32) {
        let register = |at: u32| (insn >> at) & 0x1f;
        let first = if found.shape == Shape::FromGeneral { slot::source(register(5)) } else { slot::vector(register(5)) };
        let dest = if found.shape == Shape::ToGeneral { slot::dest(register(0)) } else { slot::vector(register(0)) };
        let third = if found.shape == Shape::Three { slot::vector(register(10)) / 16 } else { 0 };
        self.run(g, found, first, slot::vector(register(16)), dest, third as u16);
    }
}

/// Where the gadgets of a shape are.
#[cfg(not(test))]
fn assembled(shape: Shape) -> (u64, u64) {
    macro_rules! bounds {
        ($($shape:ident $start:ident $end:ident,)*) => {{
            unsafe extern "C" {
                $(static $start: [u8; 0]; static $end: [u8; 0];)*
            }
            match shape {
                $(Shape::$shape => (&raw const $start as u64, &raw const $end as u64),)*
            }
        }};
    }
    bounds! {
        One vector_one vector_one_end,
        OneKept vector_one_kept vector_one_kept_end,
        Two vector_two vector_two_end,
        TwoKept vector_two_kept vector_two_kept_end,
        Three vector_three vector_three_end,
        ToGeneral vector_to_general vector_to_general_end,
        FromGeneral vector_from_general vector_from_general_end,
        Compare vector_compare vector_compare_end,
        CompareZero vector_compare_zero vector_compare_zero_end,
        ByAmount vector_by_amount vector_by_amount_end,
    }
}

/// A test links no assembly: somewhere no stand-in of a gadget is.
#[cfg(test)]
fn assembled(shape: Shape) -> (u64, u64) {
    let start = (shape as u64 + 1) << 48;
    (start, start + 32 * Index::new().count(shape) as u64)
}

/// Expand an eight-bit floating-point immediate into single and double
/// precision, as `VFPExpandImm` defines it.
///
/// The C had two of these — one that built the bits and one that computed
/// `(16 + frac) / 2^(7 - exp)` in host `double` and reinterpreted the result,
/// after inverting bit 6 of the field to make the exponent read as a small
/// unsigned number. They agree, because both are the same eight bits spread
/// the same way; there is one here, and it is the bit construction, because
/// that is the one whose correctness can be read off the encoding.
///
/// `sign` is bit 7, `exp` is bit 6 repeated to fill the exponent and then
/// *inverted in its top bit*, and the low four bits are the top of the
/// fraction. That is what makes the representable set ±[0.125, 31].
pub(crate) fn vfp_expand(imm8: u8) -> (u32, u64) {
    let sign = ((imm8 >> 7) & 1) as u64;
    let b = ((imm8 >> 6) & 1) as u64;
    let cdefgh = (imm8 & 0x3f) as u64;
    let top2 = (cdefgh >> 4) & 3;
    let frac = cdefgh & 0xf;

    let exp32 = ((1 - b) << 7) | (if b != 0 { 0x1f } else { 0 } << 2) | top2;
    let single = ((sign << 31) | (exp32 << 23) | (frac << 19)) as u32;

    let exp64 = ((1 - b) << 10) | (if b != 0 { 0xff } else { 0 } << 2) | top2;
    let double = (sign << 63) | (exp64 << 52) | (frac << 48);

    (single, double)
}

/// Decode one SIMD or floating-point instruction.
pub fn decode(g: &mut Gen, insn: u32) -> c_int {
    // `MOV` of a vector is `ORR` of it with itself.
    if insn & 0xbfe0_fc00 == 0x0ea0_1c00 && (insn >> 16) & 0x1f == (insn >> 5) & 0x1f {
        moves::whole(g, 3 + ((insn >> 30) & 1), slot::vector((insn >> 5) & 0x1f), insn & 0x1f);
        return DECODED;
    }
    if let Some(found) = VECTORS.index.find(insn) {
        VECTORS.run_as_it_is(g, found, insn);
        return DECODED;
    }
    moves::decode(g, insn)
        // Before `modimm`: they are one encoding, and `immh` of zero tells them apart.
        .or_else(|| shift::decode(g, insn))
        .or_else(|| modimm::decode(g, insn))
        .or_else(|| element::decode(g, insn))
        .or_else(|| crypto::decode(g, insn))
        .unwrap_or_else(|| g.undefined())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two constants every guest uses. `1.0` is the one an assembler
    /// writes as `fmov d0, #1.0`, and its encoded byte is `0x70`.
    #[test]
    fn the_floating_point_immediates_are_the_ones_the_hardware_makes() {
        let (single, double) = vfp_expand(0x70);
        assert_eq!(single, 1.0f32.to_bits());
        assert_eq!(double, 1.0f64.to_bits());
        // `-1.0` is the same byte with the sign bit.
        let (single, double) = vfp_expand(0xf0);
        assert_eq!(single, (-1.0f32).to_bits());
        assert_eq!(double, (-1.0f64).to_bits());
        // `2.0`: exp one higher.
        let (single, double) = vfp_expand(0x00);
        assert_eq!(single, 2.0f32.to_bits());
        assert_eq!(double, 2.0f64.to_bits());
        // The two ends of the range this encoding can name.
        assert_eq!(vfp_expand(0x40).1, 0.125f64.to_bits(), "the smallest");
        assert_eq!(vfp_expand(0x3f).1, 31.0f64.to_bits(), "the largest");
    }

    /// The value the C computed in floating point, over the whole domain. Both
    /// spellings have to agree for every one of the 256 bytes, or a constant a
    /// compiler folded into an `FMOV` comes out different from the one it
    /// meant.
    #[test]
    fn the_bit_construction_agrees_with_the_arithmetic() {
        for raw in 0u16..256 {
            let raw = raw as u8;
            // What `arm64_fpimm_to_bits` did: invert bit 6, then read a sign,
            // a three-bit exponent and a four-bit fraction out of the result.
            let flipped = raw ^ 0x40;
            let sign = (flipped >> 7) & 1;
            let exp = ((flipped >> 4) & 7) as i32;
            let frac = (flipped & 0xf) as f64;
            let mut value = (16.0 + frac) / f64::from(1u32 << (7 - exp));
            if sign != 0 {
                value = -value;
            }
            let (single, double) = vfp_expand(raw);
            assert_eq!(double, value.to_bits(), "imm8 {raw:#04x}");
            assert_eq!(single, (value as f32).to_bits(), "imm8 {raw:#04x}");
        }
    }

    /// Encodings a real arm64 kernel answers SIGILL for and this decoder used to
    /// run (`insn_diff` against a real kernel found each), and their allocated
    /// neighbours, which must still decode. Two hundred words were of these
    /// shapes in every hundred thousand random ones.
    #[test]
    fn unallocated_simd_encodings_are_undefined() {
        use crate::harness::Decoder;
        let mut d = Decoder::new();
        for (name, insn) in [
            ("addp .1d", 0x0eef_be1cu32),
            ("fmaxnm three-same .1d", 0x0e7c_c666),
            ("shift immh=1xxx, Q=0", 0x2f66_e54b),
            ("fmla by element .1d", 0x0fd7_530a),
            ("fmul by element, sz:L = 11", 0x2fd5_9a78),
            ("dup .1d, element", 0x0e08_0420),
            ("dup .1d, general", 0x0e08_0c00),
            ("sha1c with bit 15", 0x5e0e_80b1),
            ("aesd with size 3", 0x4ee8_592d),
            ("umov Xd from a byte", 0x4e07_3cc4),
            ("umaxv .2s", 0x2eb0_a832),
            ("fcvtzs Wd, Dn, #33", 0x1e58_3963),
            ("fcvt s, s", 0x1e22_4000),
            ("fmov w, d", 0x1e66_0000),
            ("fcmp with a low bit of its opcode2", 0x1e20_2001),
            ("ext .8b, #8", 0x2e02_4020),
            ("smov w, s", 0x0e04_2c20),
            ("mul by an element of a byte vector", 0x0f02_8020),
            ("rev32 of words", 0x2ea0_0820),
            ("sqdmulh of bytes", 0x0e22_b420),
            ("shl d, by an amount of a word", 0x5f2f_5420),
        ] {
            assert!(!d.decodes(decode, insn), "{name} ({insn:#010x}) is unallocated");
        }
        for (name, insn) in [
            ("addp .2d", 0x4eef_be1cu32),
            ("fmaxnm .2d", 0x4e7c_c666),
            ("shl .2d", 0x4f4f_5400),
            ("dup .2d", 0x4e08_0420),
            ("dup .2d, general", 0x4e08_0c00),
            ("aesd", 0x4e28_5820),
            ("umov Xd from a doubleword", 0x4e08_3c00),
            ("umaxv .4s", 0x6eb0_a820),
            ("fcvt d, s", 0x1e22_c000),
            ("fmov x, v.d[1]", 0x9eae_0000),
            ("ext .8b, #7", 0x2e02_3820),
            ("smov x, s", 0x4e04_2c20),
            ("sqshl b, #3", 0x5f0b_7420),
            ("tbl of four registers from v30", 0x4e02_63c0),
            ("fcvtzs Wd, Dn, #33 (scale 31 is not allowed, 47 is)", 0x1e58_bc00),
        ] {
            assert!(d.decodes(decode, insn), "{name} ({insn:#010x}) is allocated");
        }
    }
}
