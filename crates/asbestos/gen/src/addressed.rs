//! Addressed integer and vector load/store instruction decoders.

use super::*;

// ---------------------------------------------------------------------------
// The addressed loads and stores
// ---------------------------------------------------------------------------

/// `LDR` from a pc-relative address, which is how a large constant is loaded.
/// The address is known when the block is compiled.
pub(super) fn literal(g: &mut Gen, insn: u32) -> c_int {
    let opc = (insn >> 30) & 0x3;
    let v = (insn >> 26) & 1;
    let rt = insn & 0x1f;

    let (access, _) = match (v, opc) {
        (0, 0) => access(2, 0, 1),
        (0, 1) => access(3, 0, 1),
        (0, 2) => access(2, 0, 2),
        // `PRFM (literal)`. A hint with no effect here, like the other two prefetch
        // forms -- and unlike them it was refused, so a program that prefetched
        // through a literal pool took `SIGILL`.
        (0, _) => return DECODED,
        (_, 0) => access(2, 1, 1),
        (_, 1) => access(3, 1, 1),
        (_, 2) => access(0, 1, 3),
        _ => return g.undefined(),
    };
    let target = g.orig_ip().wrapping_add(decode::branch_imm19(insn) as u64);
    g.constant_at(slot::TEMP, target);
    g.access_at(access, Mode::Offset, slot::TEMP, 0, moved(v, true, rt));
    DECODED
}

/// The scaled unsigned-immediate form, which is the commonest way a field is
/// read out of a structure.
pub(super) fn unsigned_imm(g: &mut Gen, insn: u32) -> c_int {
    let size = (insn >> 30) & 0x3;
    let v = (insn >> 26) & 1;
    let opc = (insn >> 22) & 0x3;
    let imm12 = (insn >> 10) & 0xfff;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;

    if !register_form_allocated(size, v, opc, true) {
        return g.undefined();
    }
    // `PRFM`, a prefetch hint. It has no effect here and must not fault.
    if v == 0 && size == 3 && opc == 2 {
        return DECODED;
    }
    let (access, log2) = access(size, v, opc);
    let offset = (imm12 as i64) << log2;
    g.access_at(access, Mode::Offset, slot::base(rn), offset, moved(v, is_load(v, opc), rt));
    DECODED
}

/// Whether `opc` is one of the loads: any but zero, for a general register, where
/// two are loads with a sign, and the low bit for a vector one, where the high one is
/// a width.
fn is_load(v: u32, opc: u32) -> bool {
    if v != 0 { opc & 1 != 0 } else { opc != 0 }
}

/// The register-offset form: `[Xn, Xm, extend #shift]`, which is how an array
/// is indexed.
pub(super) fn reg_offset(g: &mut Gen, insn: u32) -> c_int {
    let size = (insn >> 30) & 0x3;
    let v = (insn >> 26) & 1;
    let opc = (insn >> 22) & 0x3;
    let rm = (insn >> 16) & 0x1f;
    let option = (insn >> 13) & 0x7;
    let s = (insn >> 12) & 1;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;

    // Four of the eight `option` values name an extend that exists: `010`
    // (UXTW), `011` (LSL), `110` (SXTW) and `111` (SXTX) -- which is to say
    // bit 1 must be set. The other four were decoded and handed to the address
    // gadget, which extended by whatever the number meant to it: 128
    // encodings, every one `SIGILL` on a real kernel.
    if option & 2 == 0 {
        return g.undefined();
    }
    if !register_form_allocated(size, v, opc, true) {
        return g.undefined();
    }
    if v == 0 && size == 3 && opc == 2 {
        return DECODED; // PRFM
    }

    let (access, log2) = access(size, v, opc);
    let gadgets = if s != 0 { &access.scaled } else { &access.index };
    let (base, index) = (slot::base(rn), slot::source(rm));
    let moved = moved(v, is_load(v, opc), rt);
    // Of the four extensions `UXTX` and `SXTX` extend nothing. An index that is a
    // word is loaded as one, whose place the gadget has in fours.
    let (gadget, base, index) = match option {
        2 => (gadgets[1], base, 2 * index),
        6 => (gadgets[2], base, 2 * index),
        // An index that is neither extended nor scaled might as well be the base.
        _ if s == 0 || log2 == 0 => {
            let (base, index) = g.either_first(base, index);
            (gadgets[0], base, index)
        }
        _ => (gadgets[0], base, index),
    };
    g.start(gadget, moved.ops(base, index, 0));
    g.left_in_value(moved.left(base, false));
    DECODED
}

/// `LDUR`/`STUR` and the pre- and post-indexed forms, which share an encoding
/// separated by two bits at 11:10.
pub(super) fn unscaled_or_indexed(g: &mut Gen, insn: u32) -> c_int {
    let size = (insn >> 30) & 0x3;
    let v = (insn >> 26) & 1;
    let opc = (insn >> 22) & 0x3;
    // The 9-bit offset is **signed**.
    let imm9 = decode::sign_extend(((insn >> 12) & 0x1ff) as u64, 9);
    let mode = (insn >> 10) & 0x3; // 0 unscaled, 1 post, 2 unprivileged, 3 pre
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;

    // Only the unscaled form has a prefetch: `PRFUM`. There is no post-indexed,
    // pre-indexed or unprivileged one.
    if !register_form_allocated(size, v, opc, mode == 0) {
        return g.undefined();
    }
    if v == 0 && size == 3 && opc == 2 {
        return DECODED; // PRFUM
    }

    let mode = match mode {
        3 => Mode::Pre,
        1 => Mode::Post,
        // `LDTR`/`STTR`, the unprivileged forms. On a real kernel they read and
        // write through the EL0 translation regime while running at EL1, which is
        // what `mode == 2` is *for*; this used to refuse them with a comment saying
        // they "need a second translation regime".
        //
        // A guest here has one regime and nothing else — every access it makes is
        // already the unprivileged one — so these are `LDUR`/`STUR` exactly.
        // Thirteen encodings answered `SIGILL`, and a compiler emits them: they are
        // what `__builtin_...` uaccess helpers and hand-written copy loops use.
        2 if v != 0 => return g.undefined(),
        _ => Mode::Offset,
    };
    // A load with writeback into its own base register is CONSTRAINED
    // UNPREDICTABLE: the base has the last word here.
    let (access, _) = access(size, v, opc);
    g.access_at(access, mode, slot::base(rn), imm9, moved(v, is_load(v, opc), rt));
    DECODED
}

/// The pairs, by [`Mode`]: a load or a store of two of something. `LDPSW` moves words
/// like the 32-bit `LDP` and widens them like `LDRSW`.
struct Pair {
    store: Option<[Gadget; 3]>,
    load: [Gadget; 3],
    log2: u32,
}

/// By `V` and `opc`. `11` is nothing at all, and `01` of the general registers is two
/// different instructions: `LDPSW` as a load, and `STGP` as a store, which is MTE and
/// not advertised.
static PAIRS: [[Option<Pair>; 4]; 2] = [
    [
        Some(Pair {
            store: Some([gadget_stp32_imm, gadget_stp32_pre, gadget_stp32_post]),
            load: [gadget_ldp32_imm, gadget_ldp32_pre, gadget_ldp32_post],
            log2: 2,
        }),
        Some(Pair { store: None, load: [gadget_ldpsw_imm, gadget_ldpsw_pre, gadget_ldpsw_post], log2: 2 }),
        Some(Pair {
            store: Some([gadget_stp64_imm, gadget_stp64_pre, gadget_stp64_post]),
            load: [gadget_ldp64_imm, gadget_ldp64_pre, gadget_ldp64_post],
            log2: 3,
        }),
        None,
    ],
    [
        Some(Pair {
            store: Some([gadget_stp_s_imm, gadget_stp_s_pre, gadget_stp_s_post]),
            load: [gadget_ldp_s_imm, gadget_ldp_s_pre, gadget_ldp_s_post],
            log2: 2,
        }),
        Some(Pair {
            store: Some([gadget_stp_d_imm, gadget_stp_d_pre, gadget_stp_d_post]),
            load: [gadget_ldp_d_imm, gadget_ldp_d_pre, gadget_ldp_d_post],
            log2: 3,
        }),
        Some(Pair {
            store: Some([gadget_stp_q_imm, gadget_stp_q_pre, gadget_stp_q_post]),
            load: [gadget_ldp_q_imm, gadget_ldp_q_pre, gadget_ldp_q_post],
            log2: 4,
        }),
        None,
    ],
];

/// `LDP`/`STP`, including the two idioms every function prologue and epilogue
/// is made of.
pub(super) fn pair(g: &mut Gen, insn: u32) -> c_int {
    let opc = (insn >> 30) & 0x3;
    let v = (insn >> 26) & 1;
    let mode = (insn >> 23) & 0x7; // 1 post, 2 signed offset, 3 pre, 0 non-temporal
    let load = (insn >> 22) & 1 != 0;
    let imm7 = decode::sign_extend(((insn >> 15) & 0x7f) as u64, 7);
    let rt2 = (insn >> 10) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;

    let how = match mode {
        // `LDNP`/`STNP`, whose non-temporal hint is advisory: the addressing is the
        // signed-offset one.
        0 | 2 => Mode::Offset,
        3 => Mode::Pre,
        1 => Mode::Post,
        _ => return g.undefined(),
    };
    // `LDPSW` has no non-temporal form.
    if v == 0 && opc == 1 && mode == 0 {
        return g.undefined();
    }
    let Some(pair) = &PAIRS[v as usize][opc as usize] else {
        return g.undefined();
    };
    let gadgets = if load { &pair.load } else {
        let Some(store) = &pair.store else {
            return g.undefined();
        };
        store
    };
    let offset = (imm7 << pair.log2) as i16;
    let base = slot::base(rn);
    let (one, two) = match (v, load) {
        (1, _) => (slot::vector(rt) / 2, slot::vector(rt2) / 2),
        (_, true) => (slot::dest(rt), slot::dest(rt2)),
        (_, false) => (slot::source(rt), slot::source(rt2)),
    };
    g.start(gadgets[how as usize], slot::ops(base, two, one, offset as u16));
    // As for one register, a base that is loaded has the base in it afterwards.
    let left = if load && v == 0 { two } else { base };
    g.left_in_value((how == Mode::Offset || left != base).then_some(left));
    DECODED
}
