//! Loads and stores: every way a guest reaches memory.
//!
//! The largest class, and the one where a mistake is quietest — a load from
//! the wrong address returns *something*, and a store to one corrupts memory
//! that is read much later. Eight groups:
//!
//! | | |
//! | --- | --- |
//! | atomics | the LSE read-modify-writes, `CAS` and `CASP` |
//! | exclusives | `LDXR`/`STXR`, the pair forms, and the ordered `LDAR`/`STLR` |
//! | literal | `LDR` from a pc-relative address |
//! | unsigned immediate | the scaled offset form, which is most of them |
//! | register offset | with an extend and a scale |
//! | unscaled and indexed | `LDUR`/`STUR` and the pre- and post-index forms |
//! | pair | `LDP`/`STP`, including the prologue and epilogue idioms |
//! | SIMD structures | `LD1`–`LD4` and their single-lane and replicating forms |
//!
//! # One gadget, and a table of them
//!
//! What an access does to memory -- a width, a direction, a sign -- is a row of
//! [`ACCESSES`], and how it finds the address is a column. So every form of every
//! one of them is one gadget, and nothing below chooses between a fast one and
//! a general one.
//!
//! # The three that are not an optimisation
//!
//! - **`CASP` at `sz = 1` is a true sixteen-byte atomic**, and it is matched
//!   before the single-register `CAS` for that reason: handling it as a 64-bit
//!   compare-and-swap tears the pair. That is exactly the `libpas`
//!   `pas_versioned_field {value, version}` corruption that hangs Bun.
//! - **`STXP` must be a real compare-and-swap** against what `LDXP` loaded.
//!   Emulating it as a store pair that always succeeds tears every lock-free
//!   algorithm built on the exclusive pair.
//! - **The barriers around the ordered forms are real**, because guest threads
//!   are host threads sharing host memory.
//!
//! # What checks it
//!
//! `atomics_probe` and `xpage_probe` for the first two groups, against a real
//! CPU; and every other guest test for the rest, because a program whose loads
//! and stores are wrong does not run at all.

use crate::gadgets::*;
use crate::{DECODED, Gadget, Gen, decode, slot};
use std::ffi::c_int;

#[path = "addressed.rs"]
mod addressed;
#[path = "atomics.rs"]
mod atomics;
#[path = "simd_access.rs"]
mod simd_access;

pub fn decode(g: &mut Gen, insn: u32) -> c_int {
    // The LSE read-modify-writes.
    if insn & 0x3f20_0c00 == 0x3820_0000 {
        return atomics::atomic_rmw(g, insn);
    }
    // `CASP` at both widths, **before** the single-register `CAS`: the 64-bit
    // one is a sixteen-byte atomic and the plain `CAS` mask would swallow it.
    if insn & 0xffa0_7c00 == 0x4820_7c00 {
        return atomics::casp(g, insn, true);
    }
    if insn & 0xffa0_7c00 == 0x0820_7c00 {
        return atomics::casp(g, insn, false);
    }
    if insn & 0x3fa0_7c00 == 0x08a0_7c00 {
        return atomics::cas(g, insn);
    }
    if insn & 0x3b00_0000 == 0x1800_0000 {
        return addressed::literal(g, insn);
    }
    if insn & 0x3b00_0000 == 0x3900_0000 {
        return addressed::unsigned_imm(g, insn);
    }
    if insn & 0x3b20_0c00 == 0x3820_0800 {
        return addressed::reg_offset(g, insn);
    }
    if insn & 0x3a00_0000 == 0x2800_0000 {
        return addressed::pair(g, insn);
    }
    if insn & 0x3b20_0000 == 0x3800_0000 {
        return addressed::unscaled_or_indexed(g, insn);
    }
    if insn & 0x3f00_0000 == 0x0800_0000 {
        return atomics::exclusive(g, insn);
    }
    if insn & 0xbfbf_0000 == 0x0c00_0000 {
        return simd_access::simd_structs(g, insn, false);
    }
    if insn & 0xbfa0_0000 == 0x0c80_0000 {
        return simd_access::simd_structs(g, insn, true);
    }
    // Bits 20:16 name the post-index register, and are zero without one.
    if insn & 0xbf9f_0000 == 0x0d00_0000 {
        return simd_access::simd_single(g, insn, false);
    }
    if insn & 0xbf80_0000 == 0x0d80_0000 {
        return simd_access::simd_single(g, insn, true);
    }

    g.undefined()
}

// ---------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------

/// How the base register takes part in an access with an offset.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// It is left alone.
    Offset,
    /// The sum is the address, and goes back to it.
    Pre,
    /// It is the address, and the sum goes back to it.
    Post,
}

/// The gadgets of one access: by [`Mode`], and by how the index is extended and
/// whether it is scaled by the width.
struct Access {
    offset: [Gadget; 3],
    /// `LSL`, `UXTW`, `SXTW`.
    index: [Gadget; 3],
    scaled: [Gadget; 3],
}

macro_rules! access {
    ($imm:ident $pre:ident $post:ident, $lsl:ident $uxtw:ident $sxtw:ident) => {
        access!($imm $pre $post, $lsl $uxtw $sxtw, $lsl $uxtw $sxtw)
    };
    ($imm:ident $pre:ident $post:ident, $lsl:ident $uxtw:ident $sxtw:ident, $lsls:ident $uxtws:ident $sxtws:ident) => {
        Access { offset: [$imm, $pre, $post], index: [$lsl, $uxtw, $sxtw], scaled: [$lsls, $uxtws, $sxtws] }
    };
}

/// By size and by `opc`: store, load, load with the sign to 64 bits, and to 32.
///
/// The last of the words and the last two of the doublewords name nothing, or
/// `PRFM`, and are answered before anything looks here.
static INTEGER: [[Access; 4]; 4] = [
    [
        access!(gadget_str8_imm gadget_str8_pre gadget_str8_post, gadget_str8_lsl gadget_str8_uxtw gadget_str8_sxtw),
        access!(gadget_ldr8_imm gadget_ldr8_pre gadget_ldr8_post, gadget_ldr8_lsl gadget_ldr8_uxtw gadget_ldr8_sxtw),
        access!(gadget_ldrs8to64_imm gadget_ldrs8to64_pre gadget_ldrs8to64_post, gadget_ldrs8to64_lsl gadget_ldrs8to64_uxtw gadget_ldrs8to64_sxtw),
        access!(gadget_ldrs8to32_imm gadget_ldrs8to32_pre gadget_ldrs8to32_post, gadget_ldrs8to32_lsl gadget_ldrs8to32_uxtw gadget_ldrs8to32_sxtw),
    ],
    [
        access!(gadget_str16_imm gadget_str16_pre gadget_str16_post, gadget_str16_lsl gadget_str16_uxtw gadget_str16_sxtw, gadget_str16_lsl_scaled gadget_str16_uxtw_scaled gadget_str16_sxtw_scaled),
        access!(gadget_ldr16_imm gadget_ldr16_pre gadget_ldr16_post, gadget_ldr16_lsl gadget_ldr16_uxtw gadget_ldr16_sxtw, gadget_ldr16_lsl_scaled gadget_ldr16_uxtw_scaled gadget_ldr16_sxtw_scaled),
        access!(gadget_ldrs16to64_imm gadget_ldrs16to64_pre gadget_ldrs16to64_post, gadget_ldrs16to64_lsl gadget_ldrs16to64_uxtw gadget_ldrs16to64_sxtw, gadget_ldrs16to64_lsl_scaled gadget_ldrs16to64_uxtw_scaled gadget_ldrs16to64_sxtw_scaled),
        access!(gadget_ldrs16to32_imm gadget_ldrs16to32_pre gadget_ldrs16to32_post, gadget_ldrs16to32_lsl gadget_ldrs16to32_uxtw gadget_ldrs16to32_sxtw, gadget_ldrs16to32_lsl_scaled gadget_ldrs16to32_uxtw_scaled gadget_ldrs16to32_sxtw_scaled),
    ],
    [
        access!(gadget_str32_imm gadget_str32_pre gadget_str32_post, gadget_str32_lsl gadget_str32_uxtw gadget_str32_sxtw, gadget_str32_lsl_scaled gadget_str32_uxtw_scaled gadget_str32_sxtw_scaled),
        access!(gadget_ldr32_imm gadget_ldr32_pre gadget_ldr32_post, gadget_ldr32_lsl gadget_ldr32_uxtw gadget_ldr32_sxtw, gadget_ldr32_lsl_scaled gadget_ldr32_uxtw_scaled gadget_ldr32_sxtw_scaled),
        access!(gadget_ldrs32to64_imm gadget_ldrs32to64_pre gadget_ldrs32to64_post, gadget_ldrs32to64_lsl gadget_ldrs32to64_uxtw gadget_ldrs32to64_sxtw, gadget_ldrs32to64_lsl_scaled gadget_ldrs32to64_uxtw_scaled gadget_ldrs32to64_sxtw_scaled),
        access!(gadget_ldrs32to64_imm gadget_ldrs32to64_pre gadget_ldrs32to64_post, gadget_ldrs32to64_lsl gadget_ldrs32to64_uxtw gadget_ldrs32to64_sxtw, gadget_ldrs32to64_lsl_scaled gadget_ldrs32to64_uxtw_scaled gadget_ldrs32to64_sxtw_scaled),
    ],
    [
        access!(gadget_str64_imm gadget_str64_pre gadget_str64_post, gadget_str64_lsl gadget_str64_uxtw gadget_str64_sxtw, gadget_str64_lsl_scaled gadget_str64_uxtw_scaled gadget_str64_sxtw_scaled),
        access!(gadget_ldr64_imm gadget_ldr64_pre gadget_ldr64_post, gadget_ldr64_lsl gadget_ldr64_uxtw gadget_ldr64_sxtw, gadget_ldr64_lsl_scaled gadget_ldr64_uxtw_scaled gadget_ldr64_sxtw_scaled),
        access!(gadget_ldr64_imm gadget_ldr64_pre gadget_ldr64_post, gadget_ldr64_lsl gadget_ldr64_uxtw gadget_ldr64_sxtw, gadget_ldr64_lsl_scaled gadget_ldr64_uxtw_scaled gadget_ldr64_sxtw_scaled),
        access!(gadget_ldr64_imm gadget_ldr64_pre gadget_ldr64_post, gadget_ldr64_lsl gadget_ldr64_uxtw gadget_ldr64_sxtw, gadget_ldr64_lsl_scaled gadget_ldr64_uxtw_scaled gadget_ldr64_sxtw_scaled),
    ],
];

/// By width, a byte to sixteen, and store or load.
static VECTOR: [[Access; 2]; 5] = [
    [
        access!(gadget_str_b_imm gadget_str_b_pre gadget_str_b_post, gadget_str_b_lsl gadget_str_b_uxtw gadget_str_b_sxtw),
        access!(gadget_ldr_b_imm gadget_ldr_b_pre gadget_ldr_b_post, gadget_ldr_b_lsl gadget_ldr_b_uxtw gadget_ldr_b_sxtw),
    ],
    [
        access!(gadget_str_h_imm gadget_str_h_pre gadget_str_h_post, gadget_str_h_lsl gadget_str_h_uxtw gadget_str_h_sxtw, gadget_str_h_lsl_scaled gadget_str_h_uxtw_scaled gadget_str_h_sxtw_scaled),
        access!(gadget_ldr_h_imm gadget_ldr_h_pre gadget_ldr_h_post, gadget_ldr_h_lsl gadget_ldr_h_uxtw gadget_ldr_h_sxtw, gadget_ldr_h_lsl_scaled gadget_ldr_h_uxtw_scaled gadget_ldr_h_sxtw_scaled),
    ],
    [
        access!(gadget_str_s_imm gadget_str_s_pre gadget_str_s_post, gadget_str_s_lsl gadget_str_s_uxtw gadget_str_s_sxtw, gadget_str_s_lsl_scaled gadget_str_s_uxtw_scaled gadget_str_s_sxtw_scaled),
        access!(gadget_ldr_s_imm gadget_ldr_s_pre gadget_ldr_s_post, gadget_ldr_s_lsl gadget_ldr_s_uxtw gadget_ldr_s_sxtw, gadget_ldr_s_lsl_scaled gadget_ldr_s_uxtw_scaled gadget_ldr_s_sxtw_scaled),
    ],
    [
        access!(gadget_str_d_imm gadget_str_d_pre gadget_str_d_post, gadget_str_d_lsl gadget_str_d_uxtw gadget_str_d_sxtw, gadget_str_d_lsl_scaled gadget_str_d_uxtw_scaled gadget_str_d_sxtw_scaled),
        access!(gadget_ldr_d_imm gadget_ldr_d_pre gadget_ldr_d_post, gadget_ldr_d_lsl gadget_ldr_d_uxtw gadget_ldr_d_sxtw, gadget_ldr_d_lsl_scaled gadget_ldr_d_uxtw_scaled gadget_ldr_d_sxtw_scaled),
    ],
    [
        access!(gadget_str_q_imm gadget_str_q_pre gadget_str_q_post, gadget_str_q_lsl gadget_str_q_uxtw gadget_str_q_sxtw, gadget_str_q_lsl_scaled gadget_str_q_uxtw_scaled gadget_str_q_sxtw_scaled),
        access!(gadget_ldr_q_imm gadget_ldr_q_pre gadget_ldr_q_post, gadget_ldr_q_lsl gadget_ldr_q_uxtw gadget_ldr_q_sxtw, gadget_ldr_q_lsl_scaled gadget_ldr_q_uxtw_scaled gadget_ldr_q_sxtw_scaled),
    ],
];

/// The access an encoding names, where `(size, V, opc)` is one that exists: see
/// [`register_form_allocated`]. The second is how many bytes it moves, as a shift.
fn access(size: u32, v: u32, opc: u32) -> (&'static Access, u32) {
    if v == 0 {
        return (&INTEGER[size as usize][opc as usize], size);
    }
    // A 128-bit access is `size == 0` with the high `opc` bit, which is the one
    // place the size field does not give the width.
    let log2 = if opc & 2 != 0 { 4 } else { size };
    (&VECTOR[log2 as usize][opc as usize & 1], log2)
}

/// Where what is moved goes, or comes from.
#[derive(Clone, Copy)]
enum Moved {
    Loaded(u64),
    Stored(u64),
    Vector(u64),
}

fn moved(v: u32, load: bool, rt: u32) -> Moved {
    match (v, load) {
        (1, _) => Moved::Vector(slot::vector(rt)),
        (_, true) => Moved::Loaded(slot::dest(rt)),
        (_, false) => Moved::Stored(slot::source(rt)),
    }
}

impl Moved {
    /// The operand word of the access, as `memory.S` has it: a general register that is
    /// stored is the first source, and the base is, otherwise.
    fn ops(self, base: u64, index: u64, offset: u16) -> u64 {
        match self {
            Moved::Loaded(place) => slot::ops(base, index, place, offset),
            Moved::Stored(place) => slot::ops(place, index, base, offset),
            // In sixteens, where the others are in eights.
            Moved::Vector(place) => slot::ops(base, index, place / 2, offset),
        }
    }

    /// Which place `_value` is still the same as after the access: the general register's
    /// or the base's, unless the base has been written since.
    fn left(self, base: u64, writeback: bool) -> Option<u64> {
        let place = match self {
            Moved::Loaded(place) | Moved::Stored(place) => place,
            Moved::Vector(_) => base,
        };
        (!writeback || place != base).then_some(place)
    }
}

impl Gen<'_, '_> {
    /// An access at `rn + offset`. `at` is where it is a base, and what is there
    /// is written back in the modes that do.
    fn access_at(&mut self, access: &Access, mode: Mode, at: u64, offset: i64, moved: Moved) {
        let (at, offset) = match i16::try_from(offset) {
            Ok(offset) => (at, offset),
            // Sixteen bytes times four thousand. The writeback of a sum is of nine
            // bits, so it is not one of those.
            Err(_) => {
                debug_assert!(mode == Mode::Offset);
                self.op(gadget_add_word_64, at, 0, slot::TEMP, 0);
                self.emit(offset as u64);
                (slot::TEMP, 0)
            }
        };
        self.start(access.offset[mode as usize], moved.ops(at, 0, offset as u16));
        self.left_in_value(moved.left(at, mode != Mode::Offset));
    }

    /// The address `rn` is, for an access that is a call: into `_addr`.
    pub(super) fn address(&mut self, rn: u32) {
        self.start(gadget_address, slot::ops(slot::base(rn), 0, 0, 0));
    }

    /// `Xn += bytes`, after an access.
    fn advance(&mut self, rn: u32, bytes: u64) {
        let rn = slot::base(rn);
        self.op(gadget_add_imm_64, rn, 0, rn, bytes as u16);
    }

    /// `DMB ISH`. It moves nothing.
    pub(crate) fn barrier(&mut self) {
        self.barrier_of(gadget_dmb);
    }

    /// One of the three.
    pub(crate) fn barrier_of(&mut self, gadget: Gadget) {
        let value = self.s().in_value;
        self.start(gadget, 0);
        self.left_in_value(value);
    }

    /// `LDAR` and its relatives, at `rn + offset`: an acquire of `1 << size` bytes.
    pub(crate) fn load_acquire(&mut self, size: u32, rn: u32, rt: u32, offset: i16) {
        let gadget = [gadget_ldar8, gadget_ldar16, gadget_ldar32, gadget_ldar64][size as usize];
        self.ordered(gadget, moved(0, true, rt), rn, offset);
    }

    /// `STLR` and its relatives: a release.
    pub(crate) fn store_release(&mut self, size: u32, rn: u32, rt: u32, offset: i16) {
        let gadget = [gadget_stlr8, gadget_stlr16, gadget_stlr32, gadget_stlr64][size as usize];
        self.ordered(gadget, moved(0, false, rt), rn, offset);
    }

    fn ordered(&mut self, gadget: Gadget, moved: Moved, rn: u32, offset: i16) {
        let at = slot::base(rn);
        self.start(gadget, moved.ops(at, 0, offset as u16));
        self.left_in_value(moved.left(at, false));
    }
}

/// A load or a store of a general register at `Xn + offset`, for the ordered forms that
/// have no gadget of their own. `opc` as in the encodings of the plain ones.
pub(super) fn plain(g: &mut Gen, size: u32, opc: u32, rn: u32, rt: u32, offset: i64) {
    let (access, _) = access(size, 0, opc);
    g.access_at(access, Mode::Offset, slot::base(rn), offset, moved(0, opc != 0, rt));
}

/// Whether `(size, V, opc)` names a load or store that exists.
///
/// The unsigned-immediate, unscaled, indexed, unprivileged and register-offset
/// forms all share this table, and **none of them was applying it**: `opc` was
/// read for the bits that pick load-against-store and sign-extension, and the
/// combinations that name nothing were decoded as whichever neighbour those
/// bits happened to select. `tests/guest/src/bin/decode_probe.rs` swept the
/// group and found 205 encodings a real kernel answers `SIGILL` for.
///
/// The rules, and each is a width rule:
///
/// - A **SIMD** access has a load and a store at every size, and only at
///   `size == 0` the two extra opcodes — which are the 128-bit pair, the one
///   place the size field does not give the width.
/// - A 32-bit integer load can sign-extend to 64 (`LDRSW`); there is nothing
///   for a 64-bit one to extend to, so `(2, 3)` and `(3, 3)` name nothing.
/// - `(3, 2)` is `PRFM`, which exists only in the forms that have one.
///
/// `prefetch` is that last distinction: the unsigned-immediate, unscaled and
/// register-offset forms have a prefetch and the pre-indexed, post-indexed and
/// unprivileged ones do not.
pub(super) fn register_form_allocated(size: u32, v: u32, opc: u32, prefetch: bool) -> bool {
    if v != 0 {
        return opc < 2 || size == 0;
    }
    match (size, opc) {
        (2, 3) | (3, 3) => false,
        (3, 2) => prefetch,
        _ => true,
    }
}

#[cfg(test)]
#[path = "ldst_tests.rs"]
mod tests;
