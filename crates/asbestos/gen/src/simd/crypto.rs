//! The cryptographic extensions beyond the oldest host's, and table lookup over several
//! registers.
//!
//! # What is implemented, and why that decides `AT_HWCAP`
//!
//! AES, PMULL, SHA-1 and SHA-256 are the host's own instructions, in
//! `crates/asbestos/vector`; SHA-512, the four SHA-3 instructions and some of SM3 and
//! SM4 are here. Every crypto library branches on `AT_HWCAP`
//! before using any of them, so an extension that is decoded and *not*
//! advertised is one that never runs — which is how four of these went
//! untested for as long as they existed. See `crates/kernel/initstack`.

use crate::gadgets::*;
use crate::{DECODED, Gadget, Gen, slot};
use asbestos_crypto::slow;
use emu_tlb::access::SlowFn;
use std::ffi::c_int;

/// Fixed-pattern crypto instructions run in Rust through `slow_call` (see
/// `asbestos_crypto::slow`): the four SHA-512 instructions, `RAX1`,
/// `SM3PARTW1` and `SM4E`.
///
/// SHA-512, SM3 and `RAX1` share the `011` group, so each needs the full mask
/// — the three-register SHA-512 instructions differ from `RAX1` only in bits
/// 11:10. SHA-512 runs in software because `FEAT_SHA512` is ARMv8.2 (Apple
/// A13+), above the iOS 13 Apple A9 host floor (`armv8-a+crypto`). Two-register
/// entries (`SHA512SU0`, `SM4E`) ignore the `rm` field in their `slow_call`.
static SLOW_OPS: &[(u32, u32, SlowFn)] = &[
    (0xffe0_fc00, 0xce60_8000, slow::slow_sha512h),
    (0xffe0_fc00, 0xce60_8400, slow::slow_sha512h2),
    (0xffe0_fc00, 0xce60_8800, slow::slow_sha512su1),
    (0xffe0_fc00, 0xce60_8c00, slow::slow_rax1),
    (0xffe0_fc00, 0xce60_c000, slow::slow_sm3partw1),
    (0xffff_fc00, 0xcec0_8000, slow::slow_sha512su0),
    (0xffff_fc00, 0xcec0_8400, slow::slow_sm4e),
];

/// `TBL` and `TBX` over two to four registers: by which, how many and `Q`.
static TABLE: [[[Gadget; 2]; 3]; 2] = [
    [
        [gadget_vector_tbl_2_8b, gadget_vector_tbl_2_16b],
        [gadget_vector_tbl_3_8b, gadget_vector_tbl_3_16b],
        [gadget_vector_tbl_4_8b, gadget_vector_tbl_4_16b],
    ],
    [
        [gadget_vector_tbx_2_8b, gadget_vector_tbx_2_16b],
        [gadget_vector_tbx_3_8b, gadget_vector_tbx_3_16b],
        [gadget_vector_tbx_4_8b, gadget_vector_tbx_4_16b],
    ],
];

pub fn decode(g: &mut Gen, insn: u32) -> Option<c_int> {
    let rd = (insn & 0x1f) as u64;
    let rn = ((insn >> 5) & 0x1f) as u64;
    let rm = ((insn >> 16) & 0x1f) as u64;
    let q = (insn >> 30) & 1;

    // `0 Q 001110000 Rm 0 len op 00 Rn Rd`: a table lookup over one to four
    // registers, with `op` choosing whether an out-of-range index gives zero
    // (`TBL`) or leaves the destination byte alone (`TBX`). A table of one is on the
    // list, and one that goes on at v0 is not in one piece in the frame.
    if insn & 0xbfe0_8c00 == 0x0e00_0000 {
        let op = (insn >> 12) & 1;
        let len = (insn >> 13) & 3;
        if len == 0 {
            return None;
        }
        if rn as u32 + len > 31 {
            let f: SlowFn = if op != 0 { slow::slow_tbx } else { slow::slow_tbl };
            g.slow_call(f, rd | (rn << 8) | (rm << 16) | ((len as u64) << 24) | ((q as u64) << 28));
            return Some(DECODED);
        }
        let gadget = TABLE[op as usize][len as usize - 1][q as usize];
        g.start(gadget, slot::ops(slot::vector(rn as u32), slot::vector(rm as u32) / 2, slot::vector(rd as u32) / 2, 0));
        return Some(DECODED);
    }

    if let Some(&(_, _, f)) = SLOW_OPS.iter().find(|(mask, v, _)| *v == insn & *mask) {
        g.slow_call(f, rd | (rn << 8) | (rm << 16));
        return Some(DECODED);
    }

    // XAR: exclusive-or two vectors and rotate the result, which is the whole
    // of a Keccak round's final step.
    //
    // Nothing decoded it until 2026-09-02, though the helper and the gadget
    // were both here — only the *SVE* encoding was, which is a different
    // instruction that happens to share the mnemonic. Every Keccak
    // implementation on aarch64 uses this one, so a guest computing SHA-3 died
    // on an illegal instruction. `tests/guest/src/bin/crypto_probe.rs` is what
    // found it.
    if insn & 0xffe0_0000 == 0xce80_0000 {
        let imm = ((insn >> 10) & 0x3f) as u64;
        g.slow_call(slow::slow_xar, rd | (rn << 8) | (rm << 16) | (imm << 24));
        return Some(DECODED);
    }

    // EOR3 and BCAX, the two four-register SHA-3 instructions. They are one
    // bit of the group field apart and both were needed before a Keccak round
    // would run at all.
    let four_reg: [(u32, SlowFn); 2] = [(0xce00_0000, slow::slow_eor3), (0xce20_0000, slow::slow_bcax)];
    for (value, f) in four_reg {
        if insn & 0xffe0_8000 == value {
            let ra = ((insn >> 10) & 0x1f) as u64;
            g.slow_call(f, rd | (rn << 8) | (rm << 16) | (ra << 24));
            return Some(DECODED);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::Decoder;

    /// `EXT Vd.8B, Vn.8B, Vm.8B, #imm4` with imm4 >= 8 is unallocated. It was
    /// decoded, and its gadget spun forever in a jump table (`0x2e125a66`,
    /// imm4 = 11). This cannot be a guest test: the guest never returns.
    #[test]
    fn a_64_bit_ext_needs_an_index_below_eight() {
        let mut d = Decoder::new();
        let ext = |q: u32, imm4: u32| 0x2e00_0000 | (q << 30) | (imm4 << 11) | (2 << 16) | (3 << 5);
        for imm4 in 0..8 {
            assert!(d.decodes(crate::simd::decode, ext(0, imm4)), "ext .8b #{imm4}");
        }
        for imm4 in 8..16 {
            assert!(!d.decodes(crate::simd::decode, ext(0, imm4)), "ext .8b #{imm4}");
        }
        assert!(d.decodes(crate::simd::decode, ext(1, 15)), "ext .16b #15");
        assert!(!d.decodes(crate::simd::decode, 0x2e12_5a66), "the reported word");
    }

    /// Every exact-match entry has to survive its own mask.
    #[test]
    fn every_entry_survives_its_own_mask() {
        for (mask, v, _) in SLOW_OPS {
            assert_eq!(v & mask, *v, "{v:#010x}");
        }
    }

    /// `RAX1` shares its eleven top bits with the three SHA-512 instructions,
    /// which is why it cannot be matched on those alone. This is the check
    /// that the four are distinguishable at all.
    #[test]
    fn rax1_and_the_sha512_group_need_the_low_bits() {
        let group: Vec<u32> = SLOW_OPS
            .iter()
            .map(|(_, v, _)| *v)
            .filter(|v| v & 0xffe0_0000 == 0xce60_0000)
            .collect();
        assert_eq!(group.len(), 5, "four SHA-512/RAX1 and SM3PARTW1");
        // Under the eleven-bit mask they are one value.
        for v in &group {
            assert_eq!(v & 0xffe0_0000, 0xce60_0000);
        }
        // Under the full one they are five.
        let mut full: Vec<u32> = group.iter().map(|v| v & 0xffe0_fc00).collect();
        full.sort_unstable();
        full.dedup();
        assert_eq!(full.len(), 5);
    }

    /// `EOR3` and `BCAX` are matched on the top eleven bits *and* bit 15,
    /// because `Ra` sits at 14:10 and would otherwise be part of the compare.
    #[test]
    fn the_four_register_forms_leave_room_for_ra() {
        let eor3 = 0xce00_0000u32 | (0x1f << 10);
        assert_eq!(eor3 & 0xffe0_8000, 0xce00_0000);
        let bcax = 0xce20_0000u32 | (0x1f << 10);
        assert_eq!(bcax & 0xffe0_8000, 0xce20_0000);
        // And they are not each other.
        assert_ne!(eor3 & 0xffe0_8000, bcax & 0xffe0_8000);
    }
}
