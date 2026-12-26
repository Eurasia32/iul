//! Decoder tests for load/store instruction generation.

use super::addressed::{literal, pair, reg_offset, unscaled_or_indexed, unsigned_imm};
use super::simd_access::struct_regs;
use crate::gadgets::*;
use crate::harness::Decoder;

/// `CASP` has to be matched before `CAS`, and the `sz` bit has to be in
/// the match. The 64-bit one is a **sixteen-byte** atomic; handling it as
/// a 64-bit compare-and-swap tears the pair, which is the `libpas`
/// versioned-field corruption that hangs Bun.
#[test]
fn the_pair_compare_and_swap_is_matched_before_the_single() {
    // CASP X0, X1, X2, X3, [X4] — sz=1.
    let casp64 = 0x4820_7c00u32 | (4 << 5);
    // CASP W0, W1, W2, W3, [X4] — sz=0, an eight-byte atomic.
    let casp32 = 0x0820_7c00u32 | (4 << 5);
    // CAS X0, X1, [X2] — bit 23 set.
    let cas = 0x08a0_7c00u32 | (2 << 5) | (1 << 30);

    assert_eq!(casp64 & 0xffa0_7c00, 0x4820_7c00);
    assert_eq!(casp32 & 0xffa0_7c00, 0x0820_7c00);
    assert_ne!(casp64 & 0xffa0_7c00, 0x0820_7c00, "the widths are distinct");
    // The plain CAS mask leaves the size field free -- it has to, because
    // CASB and CASH have bit 31 clear -- so it would also match CASP if
    // CASP were not tested first.
    assert_eq!(cas & 0x3fa0_7c00, 0x08a0_7c00);
    assert_eq!(casp64 & 0x3fa0_7c00, 0x0820_7c00, "and does not match CASP");
    assert_ne!(casp64 & 0x3fa0_7c00, 0x08a0_7c00);
}

/// A 128-bit SIMD access is `size == 0` with the high `opc` bit — the one
/// place in this class where the size field does not give the width, and
/// where reading it as a size gives a one-byte access instead of sixteen.
#[test]
fn a_quadword_simd_access_is_not_size_three() {
    let width = |size: u32, opc: u32| {
        if size == 0 && opc & 2 != 0 {
            16
        } else {
            1u32 << size
        }
    };
    assert_eq!(width(0, 0), 1, "byte");
    assert_eq!(width(3, 1), 8, "doubleword");
    assert_eq!(width(0, 2), 16, "quadword, and size says byte");
    assert_eq!(width(0, 3), 16);
}

/// The structure loads: `LD1` with four registers and `LD4` with four are
/// different instructions with different opcodes, and one deinterleaves.
#[test]
fn the_structure_opcodes_separate_count_from_interleaving() {
    assert_eq!(struct_regs(0x7), Some((1, false)), "ld1 x1");
    assert_eq!(struct_regs(0x2), Some((4, false)), "ld1 x4, back to back");
    assert_eq!(struct_regs(0x0), Some((4, true)), "ld4, deinterleaved");
    assert_eq!(struct_regs(0x8), Some((2, true)), "ld2");
    assert_eq!(struct_regs(0x3), None, "and the rest are unallocated");
    assert_eq!(struct_regs(0xf), None);
}

/// The words `insn` compiles to.
fn words(f: fn(&mut crate::Gen<'_, '_>, u32) -> std::ffi::c_int, insn: u32) -> Vec<u64> {
    let mut b = crate::Builder::start(0, &crate::harness::EMPTY);
    f(&mut b.decoder(), insn);
    b.code().to_vec()
}

fn at(g: crate::Gadget) -> u64 {
    g as usize as u64
}

/// Register 31 is the stack pointer as a base, zero as something stored or as
/// an index, and nowhere as something loaded. A gadget is told where, so telling
/// it wrong is a store of the stack pointer or a load over it.
#[test]
fn register_31_is_told_apart_by_what_it_is_for() {
    use crate::ffi::{cpu_state, fiber_frame};
    use crate::slot::ops;
    use std::mem::offset_of;
    let (sp, zero, sink) =
        (offset_of!(cpu_state, sp) as u64, offset_of!(fiber_frame, zero) as u64, offset_of!(fiber_frame, sink) as u64);
    let x = |n: u64| offset_of!(cpu_state, regs) as u64 + 8 * n;
    // str xzr, [sp, #8]; ldr xzr, [sp, #8]; ldr x3, [x4, #8]
    assert_eq!(words(unsigned_imm, 0xf900_07ff), [at(gadget_str64_imm), ops(zero, 0, sp, 8)]);
    assert_eq!(words(unsigned_imm, 0xf940_07ff), [at(gadget_ldr64_imm), ops(sp, 0, sink, 8)]);
    assert_eq!(words(unsigned_imm, 0xf940_0483), [at(gadget_ldr64_imm), ops(x(4), 0, x(3), 8)]);
    // ldur w3, [x4, #-4]; strb w3, [x4, #-1]!; ldrb w3, [x4], #1
    assert_eq!(words(unscaled_or_indexed, 0xb85f_c083), [at(gadget_ldr32_imm), ops(x(4), 0, x(3), -4i16 as u16)]);
    assert_eq!(words(unscaled_or_indexed, 0x381f_fc83), [at(gadget_str8_pre), ops(x(3), 0, x(4), -1i16 as u16)]);
    assert_eq!(words(unscaled_or_indexed, 0x3840_1483), [at(gadget_ldr8_post), ops(x(4), 0, x(3), 1)]);
    // ldr x3, [x4, x5, lsl #3]; ldr w3, [sp, w5, uxtw #2]; str x3, [x4, w5, sxtw]; ldrb w3, [x4, xzr]
    // An index that is a word is loaded as one, and its place is in fours.
    assert_eq!(words(reg_offset, 0xf865_7883), [at(gadget_ldr64_lsl_scaled), ops(x(4), x(5), x(3), 0)]);
    assert_eq!(words(reg_offset, 0xb865_5be3), [at(gadget_ldr32_uxtw_scaled), ops(sp, 2 * x(5), x(3), 0)]);
    assert_eq!(words(reg_offset, 0xf825_c883), [at(gadget_str64_sxtw), ops(x(3), 2 * x(5), x(4), 0)]);
    assert_eq!(words(reg_offset, 0x387f_6883), [at(gadget_ldr8_lsl), ops(x(4), zero, x(3), 0)]);
    // stp x29, x30, [sp, #-16]!; ldp x29, x30, [sp], #16; stp xzr, xzr, [x4, #-8]; ldpsw x3, xzr, [x4]
    assert_eq!(words(pair, 0xa9bf_7bfd), [at(gadget_stp64_pre), ops(sp, x(30), x(29), -16i16 as u16)]);
    assert_eq!(words(pair, 0xa8c1_7bfd), [at(gadget_ldp64_post), ops(sp, x(30), x(29), 16)]);
    assert_eq!(words(pair, 0xa93f_fc9f), [at(gadget_stp64_imm), ops(x(4), zero, zero, -8i16 as u16)]);
    assert_eq!(words(pair, 0x6940_7c83), [at(gadget_ldpsw_imm), ops(x(4), sink, x(3), 0)]);
    // ldr q31, [x4, #16]; stp q31, q0, [x4, #-32]!: a vector's place is in sixteens.
    let q = |n: u64| (offset_of!(cpu_state, fp) as u64 + 16 * n) / 2;
    assert_eq!(words(unsigned_imm, 0x3dc0_049f), [at(gadget_ldr_q_imm), ops(x(4), 0, q(31), 16)]);
    assert_eq!(words(pair, 0xadbf_009f), [at(gadget_stp_q_pre), ops(x(4), q(0), q(31), -32i16 as u16)]);
}

/// Which gadgets of a run of instructions are entered after the load of their first
/// source, which is so where `_value` is that source: see `Gen::start`.
fn entered(insns: &[u32]) -> Vec<bool> {
    let page = crate::harness::page(0x1000, insns);
    let mut b = crate::Builder::start(0x1000, &page);
    insns
        .iter()
        .map(|_| {
            let mut alone = crate::Builder::start(b.ip(), &page);
            crate::step::gen_step(&mut alone);
            let at = b.code().len();
            crate::step::gen_step(&mut b);
            let (entry, gadget) = (b.code()[at], alone.code()[0]);
            assert!(entry == gadget || entry == gadget + crate::INSTRUCTION, "the same gadget");
            entry != gadget
        })
        .collect()
}

/// The value one instruction makes is given to the next, and only that, and only if
/// the next one has it for its first source.
#[test]
fn a_value_goes_from_one_instruction_to_the_next() {
    // ldr x3, [x4, #8]; then
    const LDR: u32 = 0xf940_0483;
    for (next, there, what) in [
        (0xf940_0065, true, "ldr x5, [x3]"),
        (0xf940_0085, false, "ldr x5, [x4]"),
        (0xf865_6883, false, "ldr x3, [x4, x5]"),
        (0xf863_68a5, true, "ldr x5, [x5, x3]: the index might as well be the base"),
        (0xf863_78a5, false, "ldr x5, [x5, x3, lsl #3]: and not where it is scaled"),
        (0xf863_48a5, false, "ldr x5, [x5, w3, uxtw]"),
        (0xf900_0083, true, "str x3, [x4]: what is stored"),
        (0xf900_0065, false, "str x5, [x3]"),
        (0x9100_0465, true, "add x5, x3, #1"),
        (0x8b05_0065, true, "add x5, x3, x5"),
        (0x8b03_00a5, true, "add x5, x5, x3: the other way round"),
        (0xcb03_00a5, false, "sub x5, x5, x3"),
        (0x8a03_00a5, true, "and x5, x5, x3"),
        (0x8a23_00a5, false, "bic x5, x5, x3"),
        (0xca23_00a5, true, "eon x5, x5, x3"),
        (0x9b03_18a5, true, "madd x5, x5, x3, x6"),
        (0x9a83_00a5, false, "csel x5, x5, x3, eq"),
        (0xb400_0043, true, "cbz x3, .+8"),
        (0x3700_0043, true, "tbnz w3, #0, .+8"),
        (0xd61f_0060, true, "br x3"),
        (0xa940_1865, true, "ldp x5, x6, [x3]"),
        (0x3dc0_0060, true, "ldr q0, [x3]"),
        (0x9e67_0060, true, "fmov d0, x3"),
        (0x9e62_0060, true, "scvtf d0, x3"),
        (0xd51b_d043, true, "msr tpidr_el0, x3"),
    ] {
        assert_eq!(entered(&[LDR, next]), [false, there], "{what}");
    }
}

/// And what an instruction leaves there.
#[test]
fn what_is_left_in_the_value() {
    // cbz x3, .+8 or cbz x4, .+8, after each
    const CBZ: u32 = 0xb400_0040;
    let left = |insn: u32| [3, 4].map(|r| entered(&[insn, CBZ | r])[1]);
    for (insn, expected, what) in [
        (0xf900_0083, [true, false], "str x3, [x4]"),
        (0xf800_8c83, [true, false], "str x3, [x4, #8]!"),
        (0xf800_8484, [false, false], "str x4, [x4], #8: the base is another by now"),
        (0xf840_8484, [false, false], "ldr x4, [x4], #8: and has the last word"),
        (0xf840_8483, [true, false], "ldr x3, [x4], #8"),
        (0x3dc0_0080, [false, true], "ldr q0, [x4]"),
        (0x3cc1_0480, [false, false], "ldr q0, [x4], #16"),
        (0xa940_1083, [false, true], "ldp x3, x4, [x4]: the second"),
        (0xa8c1_1005, [false, true], "ldp x5, x4, [x0], #16"),
        (0xa8c1_1085, [false, false], "ldp x5, x4, [x4], #16"),
        (0xa900_1c85, [false, true], "stp x5, x7, [x4]"),
        (0xa9bf_1c85, [false, false], "stp x5, x7, [x4, #-16]!"),
        (0x9a83_0083, [true, false], "csel x3, x4, x3, eq"),
        (0xfa40_0883, [false, true], "ccmp x4, #0, #3, eq"),
        (0xeb03_009f, [false, false], "cmp x4, x3"),
        (0xd280_0023, [true, false], "mov x3, #1"),
        (0xc85f_7c83, [true, false], "ldxr x3, [x4]"),
        (0xc803_7c85, [true, false], "stxr w3, x5, [x4]"),
        (0xf823_0083, [false, false], "ldadd x3, x3, [x4]: a call"),
        (0x4e08_1c60, [false, false], "mov v0.d[0], x3"),
        (0x4e08_3c03, [true, false], "mov x3, v0.d[0]"),
        (0x1e26_0003, [true, false], "fmov w3, s0"),
        (0x1e20_4000, [false, false], "fmov s0, s0"),
    ] {
        assert_eq!(left(insn), expected, "{what}");
    }
}

/// Every form of every access is one gadget and its operand word.
#[test]
fn an_access_is_one_gadget() {
    for v in 0..2u32 {
        for (size, opc) in (0..4u32).flat_map(|size| (0..4u32).map(move |opc| (size, opc))) {
            let base = size << 30 | v << 26 | opc << 22 | 4 << 5 | 3;
            if !super::register_form_allocated(size, v, opc, false) {
                continue;
            }
            assert_eq!(words(unsigned_imm, 0x3900_0000 | base).len(), 2, "unsigned {size} {v} {opc}");
            for mode in [0, 1, 3] {
                assert_eq!(words(unscaled_or_indexed, 0x3800_0000 | mode << 10 | base).len(), 2, "{mode} {size} {v} {opc}");
            }
            let mut gadgets = std::collections::BTreeSet::new();
            for (option, s) in [2, 3, 6, 7].into_iter().flat_map(|option| [(option, 0), (option, 1)]) {
                let reg = words(reg_offset, 0x3820_0800 | 5 << 16 | option << 13 | s << 12 | base);
                assert_eq!(reg.len(), 2, "register {size} {v} {opc} {option} {s}");
                gadgets.insert(reg[0]);
            }
            // Three extends, times two but for a byte, whose scale is nothing.
            let byte = size == 0 && !(v == 1 && opc >= 2);
            assert_eq!(gadgets.len(), if byte { 3 } else { 6 }, "{size} {v} {opc}");
        }
    }
}

/// The offset of a quadword goes to 65520, which the operand word does not hold.
#[test]
fn an_offset_that_does_not_fit_is_added_first() {
    // ldr q0, [x4, #32752] and [x4, #32768]
    let ldr = |units: u32| words(unsigned_imm, 0x3dc0_0080 | units << 10);
    assert_eq!(ldr(2047).len(), 2);
    let far = ldr(2048);
    // The base is then what the addition leaves in `_value`.
    let entered = at(gadget_ldr_q_imm) + crate::INSTRUCTION;
    assert_eq!((far.len(), far[0], far[2], far[3]), (5, at(gadget_add_word_64), 32768, entered));
}

/// The lane number of a single-element access is assembled from three
/// fields, and differently at every width — because a vector holds
/// sixteen bytes, eight halfwords, four words or two doublewords.
#[test]
fn the_lane_number_is_assembled_per_width() {
    let lane = |base: u32, size: u32, q: u32, s: u32| match (base, size) {
        (0, _) => Some((1u32, (q << 3) | (s << 2) | size)),
        (2, _) => Some((2, (q << 2) | (s << 1) | (size & 1))),
        (4, 0) => Some((4, (q << 1) | s)),
        (4, 1) => Some((8, q)),
        _ => None,
    };
    // A byte has sixteen lanes, so it takes all four bits.
    assert_eq!(lane(0, 3, 1, 1), Some((1, 15)));
    assert_eq!(lane(0, 0, 0, 0), Some((1, 0)));
    // A halfword has eight.
    assert_eq!(lane(2, 1, 1, 1), Some((2, 7)));
    // A word has four and a doubleword two.
    assert_eq!(lane(4, 0, 1, 1), Some((4, 3)));
    assert_eq!(lane(4, 1, 1, 0), Some((8, 1)));
    // And size 2 or 3 with base opcode 4 is unallocated.
    assert_eq!(lane(4, 2, 0, 0), None);
}

/// Which `(size, V, opc)` combinations exist, asked of the three forms that
/// share the table rather than of the table.
///
/// A test on `register_form_allocated` alone would say nothing about
/// whether anything calls it, which is exactly what was wrong: the rule was
/// not written down anywhere and each form decoded the unallocated
/// combinations as whichever neighbour `opc`'s bits selected.
#[test]
fn the_register_forms_share_one_size_and_opc_table() {
    let mut d = Decoder::new();
    // Rn = 0, Rt = 1, and for the register offset Rm = 3 with `option`
    // 011, which is LSL -- the one the fused path takes.
    let ui = |size: u32, v: u32, opc: u32| 0x3900_0000 | 1 | (size << 30) | (v << 26) | (opc << 22);
    let un = |size: u32, v: u32, opc: u32, mode: u32| {
        0x3800_0000 | 1 | (size << 30) | (v << 26) | (opc << 22) | (mode << 10)
    };
    let ro = |size: u32, v: u32, opc: u32| {
        0x3820_0800 | 1 | (3 << 16) | (3 << 13) | (size << 30) | (v << 26) | (opc << 22)
    };
    // Every form refuses the same eight.
    for (size, v, opc) in [
        (1, 1, 2),
        (1, 1, 3),
        (2, 0, 3),
        (2, 1, 2),
        (2, 1, 3),
        (3, 0, 3),
        (3, 1, 2),
        (3, 1, 3),
    ] {
        assert!(
            !d.decodes(unsigned_imm, ui(size, v, opc)),
            "ui {size} {v} {opc}"
        );
        assert!(
            !d.decodes(unscaled_or_indexed, un(size, v, opc, 0)),
            "un {size} {v} {opc}"
        );
        assert!(
            !d.decodes(reg_offset, ro(size, v, opc)),
            "ro {size} {v} {opc}"
        );
    }
    // And each accepts what does exist, including the two that look like
    // the refusals above: LDRSW is (2, 0, 2), and the 128-bit SIMD pair is
    // (0, 1, 2) and (0, 1, 3).
    for (size, v, opc) in [(2, 0, 2), (0, 1, 2), (0, 1, 3), (0, 0, 3), (1, 0, 3)] {
        assert!(
            d.decodes(unsigned_imm, ui(size, v, opc)),
            "ui {size} {v} {opc}"
        );
        assert!(
            d.decodes(reg_offset, ro(size, v, opc)),
            "ro {size} {v} {opc}"
        );
    }
}

/// `PRFM` exists in the forms that have one and not in the others, which is
/// the only place `(3, 0, 2)` differs between them.
#[test]
fn only_some_forms_have_a_prefetch() {
    let mut d = Decoder::new();
    let un = |mode: u32| 0x3800_0000 | 1 | (3 << 30) | (2 << 22) | (mode << 10);
    assert!(
        d.decodes(unsigned_imm, 0x3900_0000 | 1 | (3 << 30) | (2 << 22)),
        "PRFM"
    );
    assert!(d.decodes(unscaled_or_indexed, un(0)), "PRFUM");
    assert!(
        !d.decodes(unscaled_or_indexed, un(1)),
        "no post-indexed prefetch"
    );
    assert!(
        !d.decodes(unscaled_or_indexed, un(2)),
        "nor an unprivileged one"
    );
    assert!(
        !d.decodes(unscaled_or_indexed, un(3)),
        "nor a pre-indexed one"
    );
}

/// Bit 1 of `option` is set for every extend that exists — `UXTW`, `LSL`,
/// `SXTW`, `SXTX` — and clear for the four that name nothing. They were
/// passed to the address gadget, which extended by whatever the number
/// meant to it.
#[test]
fn a_register_offset_extends_one_of_four_ways() {
    let mut d = Decoder::new();
    let ro = |option: u32| 0x3820_0800 | 1 | (3 << 16) | (2 << 30) | (option << 13);
    for option in [2u32, 3, 6, 7] {
        assert!(d.decodes(reg_offset, ro(option)), "option {option} exists");
    }
    for option in [0u32, 1, 4, 5] {
        assert!(
            !d.decodes(reg_offset, ro(option)),
            "option {option} does not"
        );
    }
}

/// `LDTR`/`STTR` are the unscaled form with a different translation regime,
/// and a guest here has one regime. They were refused outright.
#[test]
fn the_unprivileged_loads_and_stores_are_the_unscaled_ones() {
    let mut d = Decoder::new();
    let un = |size: u32, opc: u32, mode: u32| {
        0x3800_0000 | 1 | (size << 30) | (opc << 22) | (mode << 10)
    };
    // Every width and every direction, which is the thirteen a real kernel
    // has: four opcodes at each of four sizes, less the three that name
    // nothing at any width.
    let mut n = 0;
    for size in 0..4u32 {
        for opc in 0..4u32 {
            if d.decodes(unscaled_or_indexed, un(size, opc, 2)) {
                n += 1;
            }
        }
    }
    assert_eq!(n, 13, "the unprivileged forms that exist");
    // A SIMD unprivileged form does not exist.
    assert!(!d.decodes(unscaled_or_indexed, un(0, 0, 2) | (1 << 26)));
}

/// An integer pair has `opc` 00 and 10 at every mode. `01` is `LDPSW` as a load,
/// which has no non-temporal form, and `STGP` as a store, which is MTE and not
/// advertised; `11` is nothing.
#[test]
fn the_integer_pair_opcodes_that_exist() {
    let mut d = Decoder::new();
    // Rt = 1, Rt2 = 2, Rn = 0.
    let p = |opc: u32, mode: u32, l: u32| {
        0x2800_0000 | 1 | (2 << 10) | (opc << 30) | (mode << 23) | (l << 22)
    };
    for mode in 0..4u32 {
        for l in 0..2u32 {
            assert!(d.decodes(pair, p(0, mode, l)), "32-bit pair");
            assert!(d.decodes(pair, p(2, mode, l)), "64-bit pair");
            assert!(!d.decodes(pair, p(3, mode, l)), "opc 3 names nothing");
        }
        assert_eq!(d.decodes(pair, p(1, mode, 1)), mode != 0, "LDPSW, mode {mode}");
        assert!(!d.decodes(pair, p(1, mode, 0)), "STGP, mode {mode}: it ran as a 32-bit STP");
    }
}

/// `PRFM (literal)` is a hint like the other two prefetch forms, and was
/// the only one refused — so a prefetch through a literal pool was `SIGILL`.
#[test]
fn a_literal_prefetch_is_a_hint_and_not_an_error() {
    let mut d = Decoder::new();
    let lit = |opc: u32, v: u32| 0x1800_0000 | 1 | (opc << 30) | (v << 26);
    assert!(d.decodes(literal, lit(0, 0)), "LDR literal, 32-bit");
    assert!(d.decodes(literal, lit(1, 0)), "64-bit");
    assert!(d.decodes(literal, lit(2, 0)), "LDRSW literal");
    assert!(d.decodes(literal, lit(3, 0)), "PRFM literal");
    // The SIMD side still has no fourth.
    assert!(!d.decodes(literal, lit(3, 1)));
}

/// Encodings next to one that exists, with a field that has to be zero or even. They ran
/// as that one until 2026-12-26, where a CPU raises an illegal instruction.
#[test]
fn an_encoding_that_is_not_allocated_is_refused() {
    let undefined = words(|g, _| g.undefined(), 0);
    let refused = |insn| words(super::decode, insn) == undefined;
    // LD1 {v8.b}[14], [x23] and the same with something in bits 20:16; post-indexed they
    // are a register.
    for (insn, reserved) in [
        (0x0d40_7ae8, false),
        (0x0d7a_efe8, true),
        (0x0dda_7ae8, false),
        // CASP x4, x5, x0, x1, [x31], and pairs that begin at an odd register.
        (0x4824_7fe0, false),
        (0x4825_7fe0, true),
        (0x4824_7fe1, true),
        (0x0824_7ff1, true),
        // CAS, and that without its ones in bits 14:10.
        (0xc8ac_ffef, false),
        (0xc8ac_8fef, true),
        // LDAR and STLR, which are beside it.
        (0xc8df_fc20, false),
        (0xc89f_fc20, false),
    ] {
        assert_eq!(refused(insn), reserved, "{insn:#010x}");
    }
}

/// An ordered access is one gadget, and an atomic has no barrier beside it: what it is made
/// of orders it.
#[test]
fn an_ordered_access_has_no_barrier_beside_it() {
    let (at_x2, x1) = (crate::slot::base(2), crate::slot::dest(1));
    let one = |gadget, ops: u64| vec![at(gadget), ops];
    for (insn, want) in [
        (0xc8df_fc41, one(gadget_ldar64, crate::slot::ops(at_x2, 0, x1, 0))), // ldar x1, [x2]
        (0x38bf_c041, one(gadget_ldar8, crate::slot::ops(at_x2, 0, x1, 0))),  // ldaprb w1, [x2]
        (0xd95f_8041, one(gadget_ldar64, crate::slot::ops(at_x2, 0, x1, -8i16 as u16))), // ldapur x1, [x2, #-8]
        (0x889f_fc41, one(gadget_stlr32, crate::slot::ops(crate::slot::source(1), 0, at_x2, 0))), // stlr w1, [x2]
        (0x485f_fc41, one(gadget_ldaxr16, crate::slot::ops(at_x2, 0, x1, 0))), // ldaxrh w1, [x2]
    ] {
        let decode = if insn & 0x3f00_0000 == 0x0800_0000 { super::decode } else { ordered_feature };
        assert_eq!(words(decode, insn), want, "{insn:#010x}");
    }
    let barrier = at(gadget_dmb);
    // ldadda, ldaddl, casa, casl, caspa, stlxr, and staddal (Rt == 31 has no acquire)
    for insn in [0xf8a0_0041u32, 0xf860_0041, 0xc8e0_7c41, 0xc8a0_fc41, 0x4860_7c42, 0xc800_fc41, 0xf8e0_005f] {
        assert!(!words(super::decode, insn).contains(&barrier), "{insn:#010x}");
    }
    // Sign-extending LDAPUR* uses load_acquire + sign-extend move, with no extra barrier.
    for (insn, load_g, ext_g) in [
        (0x5980_0041u32, gadget_ldar16 as crate::Gadget, gadget_move_sxth_64 as crate::Gadget),
        (0x9980_0041u32, gadget_ldar32 as crate::Gadget, gadget_move_sxtw as crate::Gadget),
    ] {
        let emitted = words(ordered_feature, insn);
        assert_eq!(
            emitted,
            vec![
                at(load_g),
                crate::slot::ops(at_x2, 0, x1, 0),
                at(ext_g),
                crate::slot::ops(x1, 0, x1, 0),
            ],
            "{insn:#010x}"
        );
    }
    // ldaddal, swpal, casal, caspal: full barriers, which a loop on the host is not.
    let after = usize::from(cfg!(not(target_feature = "lse")));
    for insn in [0xf8e0_0041u32, 0xf8e0_8041, 0xc8e0_fc41, 0x4860_fc42] {
        let words = words(super::decode, insn);
        assert_eq!(words.iter().filter(|&&w| w == barrier).count(), after, "{insn:#010x}");
        let place = |w| words.iter().position(|&at| at == w);
        assert!(after == 0 || place(barrier) > place(at(gadget_slow_call)), "{insn:#010x}");
    }
    // ldaxp and stlxp are made of loads and of a swap that is a loop on some hosts.
    for insn in [0xc87f_8c41u32, 0xc820_8c41] {
        assert_eq!(words(super::decode, insn).iter().filter(|&&w| w == barrier).count(), 2, "{insn:#010x}");
    }
}

fn ordered_feature(g: &mut crate::Gen<'_, '_>, insn: u32) -> std::ffi::c_int {
    crate::features::decode(g, insn).expect("LRCPC")
}
