//! Addressed integer load/store instruction decoders.

use super::*;

// ---------------------------------------------------------------------------
// The addressed loads and stores
// ---------------------------------------------------------------------------

/// `LDR` from a pc-relative address, which is how a large constant is loaded.
/// The address is known when the block is compiled, so the gadget takes it.
pub(super) fn literal(g: &mut Gen, insn: u32) -> c_int {
    let opc = (insn >> 30) & 0x3;
    let v = (insn >> 26) & 1;
    let rt = insn & 0x1f;

    // `PRFM (literal)`. A hint with no effect here, like the other two prefetch
    // forms -- and unlike them it was refused, so a program that prefetched
    // through a literal pool took `SIGILL`. Answered before the address is
    // computed, because nothing would read it.
    if v == 0 && opc == 3 {
        return DECODED;
    }

    let target = g.orig_ip().wrapping_add(decode::branch_imm19(insn) as u64);

    g.gadget(gadget_calc_addr_pc_rel);
    g.emit(target);

    if v != 0 {
        let gadget = match opc {
            0 => gadget_ldr_simd_s,
            1 => gadget_ldr_simd_d,
            2 => gadget_ldr_simd_q,
            _ => return g.undefined(),
        };
        g.gadget(gadget);
        g.emit(rt as u64);
        return DECODED;
    }

    let gadget = match opc {
        0 => gadget_load32,
        1 => gadget_load64,
        2 => gadget_load32_sx,
        _ => unreachable!("opc 3 answered above"),
    };
    g.gadget(gadget);
    g.store_reg(rt);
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

    if v != 0 {
        // A 128-bit access is `size == 0` with the high `opc` bit, which is
        // the one place the size field does not give the width.
        let q = size == 0 && opc & 2 != 0;
        let scale = if q { 4 } else { size };
        let bytes = if q { 16 } else { 1 << size };
        g.addr_imm(rn, ((imm12 as u64) << scale) as i64);
        let Some(gadget) = simd_gadget(bytes, opc & 1 == 1) else {
            return g.undefined();
        };
        g.gadget(gadget);
        g.emit(rt as u64);
        return DECODED;
    }

    // `PRFM`, a prefetch hint. It has no effect here and must not fault.
    if size == 3 && opc == 2 {
        return DECODED;
    }

    let offset = (imm12 as i64) << size;
    immediate(g, size, opc, Mode::Offset, rn, rt, offset);
    DECODED
}

/// How the base register takes part.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// It is left alone.
    Offset,
    /// The sum is the address, and goes back to it.
    Pre,
    /// It is the address, and the sum goes back to it.
    Post,
}

/// One integer load or store at an immediate offset, in one gadget: operands
/// `[rt | rn << 16 | offset << 32]`, the registers as the places they are in
/// (`slot`), so register 31 takes no gadget of its own. False for the
/// sign-extending loads that write their base back, which are rare enough for
/// the three-gadget path.
fn immediate(g: &mut Gen, size: u32, opc: u32, mode: Mode, rn: u32, rt: u32, offset: i64) -> bool {
    let by_mode = |all: [Gadget; 3]| all[mode as usize];
    let plain = mode == Mode::Offset;
    let gadget = match (opc, size) {
        (0, 0) => by_mode([gadget_str8_imm, gadget_str8_pre, gadget_str8_post]),
        (0, 1) => by_mode([gadget_str16_imm, gadget_str16_pre, gadget_str16_post]),
        (0, 2) => by_mode([gadget_str32_imm, gadget_str32_pre, gadget_str32_post]),
        (0, _) => by_mode([gadget_str64_imm, gadget_str64_pre, gadget_str64_post]),
        (1, 0) => by_mode([gadget_ldr8_imm, gadget_ldr8_pre, gadget_ldr8_post]),
        (1, 1) => by_mode([gadget_ldr16_imm, gadget_ldr16_pre, gadget_ldr16_post]),
        (1, 2) => by_mode([gadget_ldr32_imm, gadget_ldr32_pre, gadget_ldr32_post]),
        (1, _) => by_mode([gadget_ldr64_imm, gadget_ldr64_pre, gadget_ldr64_post]),
        (2, 0) if plain => gadget_ldrs8to64_imm,
        (2, 1) if plain => gadget_ldrs16to64_imm,
        (2, 2) if plain => gadget_ldrs32to64_imm,
        (3, 0) if plain => gadget_ldrs8to32_imm,
        (3, 1) if plain => gadget_ldrs16to32_imm,
        _ => return false,
    };
    g.gadget(gadget);
    let value = if opc == 0 { slot::source(rt) } else { slot::dest(rt) };
    g.emit(value | slot::base(rn) << 16 | (offset as i32 as u32 as u64) << 32);
    true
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
    // bit 1 must be set. The other four were decoded and handed to
    // `calc_addr_reg`, which extended by whatever the number meant to it: 128
    // encodings, every one `SIGILL` on a real kernel.
    if option & 2 == 0 {
        return g.undefined();
    }
    if !register_form_allocated(size, v, opc, true) {
        return g.undefined();
    }

    if v != 0 {
        let q = size == 0 && opc & 2 != 0;
        let bytes = if q { 16 } else { 1 << size };
        let shift = if s != 0 { if q { 4 } else { size } } else { 0 };
        g.addr_reg(rn, rm, option, shift);
        let Some(gadget) = simd_gadget(bytes, opc & 1 != 0) else {
            return g.undefined();
        };
        g.gadget(gadget);
        g.emit(rt as u64);
        return DECODED;
    }

    if size == 3 && opc == 2 {
        return DECODED; // PRFM
    }

    let shift = if s != 0 { size } else { 0 };
    let is_load = opc == 1 || opc == 2 || opc == 3;
    let sign_extend = opc >= 2;
    let to64 = opc == 2;

    // One gadget for all of it, but for a byte or a halfword that is
    // sign-extended. Of the four extensions `UXTX` and `SXTX` extend nothing.
    let by_extend = |all: [Gadget; 3]| match option {
        2 => all[1],
        6 => all[2],
        _ => all[0],
    };
    let gadget = match (opc, size) {
        (0, 0) => Some(by_extend([gadget_str8_lsl, gadget_str8_uxtw, gadget_str8_sxtw])),
        (0, 1) => Some(by_extend([gadget_str16_lsl, gadget_str16_uxtw, gadget_str16_sxtw])),
        (0, 2) => Some(by_extend([gadget_str32_lsl, gadget_str32_uxtw, gadget_str32_sxtw])),
        (0, _) => Some(by_extend([gadget_str64_lsl, gadget_str64_uxtw, gadget_str64_sxtw])),
        (1, 0) => Some(by_extend([gadget_ldr8_lsl, gadget_ldr8_uxtw, gadget_ldr8_sxtw])),
        (1, 1) => Some(by_extend([gadget_ldr16_lsl, gadget_ldr16_uxtw, gadget_ldr16_sxtw])),
        (1, 2) => Some(by_extend([gadget_ldr32_lsl, gadget_ldr32_uxtw, gadget_ldr32_sxtw])),
        (1, _) => Some(by_extend([gadget_ldr64_lsl, gadget_ldr64_uxtw, gadget_ldr64_sxtw])),
        (2, 2) => Some(by_extend([gadget_ldrs32to64_lsl, gadget_ldrs32to64_uxtw, gadget_ldrs32to64_sxtw])),
        _ => None,
    };
    if let Some(gadget) = gadget {
        g.gadget(gadget);
        let value = if is_load { slot::dest(rt) } else { slot::source(rt) };
        g.emit(value | slot::base(rn) << 16 | slot::source(rm) << 32 | (shift as u64) << 48);
        return DECODED;
    }

    g.addr_reg(rn, rm, option, shift);
    if is_load {
        let Some(gadget) = load_gadget(size, sign_extend, to64) else {
            return g.undefined();
        };
        g.gadget(gadget);
        g.store_reg(rt);
    } else {
        g.load_reg(rt);
        let Some(gadget) = store_gadget(size) else {
            return g.undefined();
        };
        g.gadget(gadget);
    }
    DECODED
}

/// `LDUR`/`STUR` and the pre- and post-indexed forms, which share an encoding
/// separated by two bits at 11:10.
pub(super) fn unscaled_or_indexed(g: &mut Gen, insn: u32) -> c_int {
    let size = (insn >> 30) & 0x3;
    let v = (insn >> 26) & 1;
    let opc = (insn >> 22) & 0x3;
    // The 9-bit offset is **signed**, and it is why every shift of it below
    // goes through `as u64`: shifting a negative left is undefined in C, and
    // this decoder runs for every instruction translated.
    let imm9 = decode::sign_extend(((insn >> 12) & 0x1ff) as u64, 9);
    let mode = (insn >> 10) & 0x3; // 0 unscaled, 1 post, 2 unprivileged, 3 pre
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;

    // Only the unscaled form has a prefetch: `PRFUM`. There is no post-indexed,
    // pre-indexed or unprivileged one.
    if !register_form_allocated(size, v, opc, mode == 0) {
        return g.undefined();
    }

    if v != 0 {
        let q = size == 0 && opc & 2 != 0;
        let bytes = if q { 16 } else { 1u32 << size };
        match mode {
            0 | 3 => g.addr_imm(rn, imm9),
            1 => g.addr_base(rn),
            _ => return g.undefined(),
        }
        let Some(gadget) = simd_gadget(bytes, opc & 1 != 0) else {
            return g.undefined();
        };
        g.gadget(gadget);
        g.emit(rt as u64);
        if mode == 1 || mode == 3 {
            // `update_base` rather than `writeback_addr`, so the whole 64-bit
            // register is written rather than the computed address's width.
            g.gadget(gadget_update_base);
            g.emit(rn as u64 | ((imm9 as u64) << 8));
        }
        return DECODED;
    }

    if size == 3 && opc == 2 {
        return DECODED; // PRFUM
    }

    // `LDTR`/`STTR`, the unprivileged forms. On a real kernel they read and
    // write through the EL0 translation regime while running at EL1, which is
    // what `mode == 2` is *for*; this used to refuse them with a comment saying
    // they "need a second translation regime".
    //
    // A guest here has one regime and nothing else — every access it makes is
    // already the unprivileged one — so these are `LDUR`/`STUR` exactly.
    // Thirteen encodings answered `SIGILL`, and a compiler emits them: they are
    // what `__builtin_...` uaccess helpers and hand-written copy loops use.
    let is_pre = mode == 3;
    let is_unscaled = mode == 0 || mode == 2;
    let is_load = opc == 1 || opc == 2 || opc == 3;

    // A load with writeback into its own base register is CONSTRAINED
    // UNPREDICTABLE — the writeback and the loaded value both want the
    // register — so it takes the generic chain rather than a guess. Register 31
    // is two different ones there.
    let how = match mode {
        3 => Mode::Pre,
        1 => Mode::Post,
        _ => Mode::Offset,
    };
    let conflict = how != Mode::Offset && is_load && rn == rt && rn != 31;
    if !conflict && immediate(g, size, opc, how, rn, rt, imm9) {
        return DECODED;
    }

    if is_pre || is_unscaled {
        g.addr_imm(rn, imm9);
    } else {
        g.addr_base(rn);
    }

    if is_load {
        let Some(gadget) = load_gadget(size, opc >= 2, opc == 2) else {
            return g.undefined();
        };
        g.gadget(gadget);
        g.store_reg(rt);
    } else {
        g.load_reg(rt);
        let Some(gadget) = store_gadget(size) else {
            return g.undefined();
        };
        g.gadget(gadget);
    }

    if !is_unscaled {
        if is_pre {
            g.gadget(gadget_writeback_addr);
            g.emit(rn as u64);
        } else {
            g.gadget(gadget_update_base);
            g.emit(rn as u64 | ((imm9 as u64) << 8));
        }
    }
    DECODED
}

/// `LDP`/`STP`, including the two idioms every function prologue and epilogue
/// is made of.
pub(super) fn pair(g: &mut Gen, insn: u32) -> c_int {
    let opc = (insn >> 30) & 0x3;
    let v = (insn >> 26) & 1;
    let mode = (insn >> 23) & 0x7; // 1 post, 2 signed offset, 3 pre, 0 non-temporal
    let l = (insn >> 22) & 1;
    let imm7 = decode::sign_extend(((insn >> 15) & 0x7f) as u64, 7);
    let rt2 = (insn >> 10) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;

    let is_pre = mode == 3;
    let is_post = mode == 1;
    // Mode 0 is `LDNP`/`STNP`, whose non-temporal hint is advisory: the
    // addressing is the signed-offset one.
    let is_offset = mode == 2 || mode == 0;
    if !is_pre && !is_post && !is_offset {
        return g.undefined();
    }

    // Which `opc` values exist for an integer pair. `11` is nothing at all, and
    // `01` is two different instructions: `LDPSW` as a load, which has no
    // non-temporal form, and `STGP` as a store, which is MTE and not advertised.
    // The SIMD side already refuses `11` in its own match.
    if v == 0 && (opc == 3 || (opc == 1 && (mode == 0 || l == 0))) {
        return g.undefined();
    }

    if v != 0 {
        let bytes: i64 = match opc {
            0 => 4,
            1 => 8,
            2 => 16,
            _ => return g.undefined(),
        };
        let offset = imm7 * bytes;
        if is_post {
            g.addr_base(rn);
        } else {
            g.addr_imm(rn, offset);
        }
        let gadget = match (opc, l != 0) {
            (0, true) => gadget_ldp_simd_s,
            (1, true) => gadget_ldp_simd_d,
            (2, true) => gadget_ldp_simd_q,
            (0, false) => gadget_stp_simd_s,
            (1, false) => gadget_stp_simd_d,
            (2, false) => gadget_stp_simd_q,
            _ => return g.undefined(),
        };
        g.gadget(gadget);
        g.emit(rt as u64 | ((rt2 as u64) << 8));
        if is_post {
            g.gadget(gadget_update_base);
            g.emit(rn as u64 | ((offset as u64) << 8));
        } else if is_pre {
            g.gadget(gadget_writeback_addr);
            g.emit(rn as u64);
        }
        return DECODED;
    }

    let is64 = opc == 2;
    // `LDPSW` moves words like the 32-bit `LDP` and widens them like `LDRSW`.
    // It ran as the first, so a pair of negative words loaded as positive
    // doublewords. No fast gadget covers it, so what must not happen below is a
    // choice made on `is64` alone.
    let signed = opc == 1;
    let offset = imm7 * if is64 { 8 } else { 4 };

    // The prologue and the epilogue of nearly every function are here: `STP X29,
    // X30, [SP, #-N]!` and `LDP X29, X30, [SP], #N`. Not a pair that writes back
    // to a register it transfers, where the generic chain is what gets the order
    // right.
    let conflict = !is_offset && rn != 31 && (rn == rt || rn == rt2);
    let gadget: Option<Gadget> = match (l != 0, opc, is_pre, is_post) {
        _ if conflict => None,
        (true, 2, false, false) => Some(gadget_ldp64_imm),
        (true, 2, true, _) => Some(gadget_ldp64_pre),
        (true, 2, _, true) => Some(gadget_ldp64_post),
        (false, 2, false, false) => Some(gadget_stp64_imm),
        (false, 2, true, _) => Some(gadget_stp64_pre),
        (false, 2, _, true) => Some(gadget_stp64_post),
        (true, 1, false, false) => Some(gadget_ldpsw_imm),
        (true, _, false, false) => Some(gadget_ldp32_imm),
        (false, _, false, false) => Some(gadget_stp32_imm),
        _ => None,
    };
    if let Some(gadget) = gadget {
        g.gadget(gadget);
        let value = if l != 0 { slot::dest } else { slot::source };
        g.emit(value(rt) | value(rt2) << 16 | slot::base(rn) << 32 | (offset as i16 as u16 as u64) << 48);
        return DECODED;
    }

    if is_post {
        g.addr_base(rn);
    } else {
        g.addr_imm(rn, offset);
    }
    g.gadget(match (l != 0, is64) {
        _ if signed => gadget_ldpsw,
        (true, true) => gadget_ldp64,
        (true, false) => gadget_ldp32,
        (false, true) => gadget_stp64,
        (false, false) => gadget_stp32,
    });
    g.emit(rt as u64 | ((rt2 as u64) << 8));
    if is_post {
        g.gadget(gadget_update_base);
        g.emit(rn as u64 | ((offset as u64) << 8));
    } else {
        g.gadget(gadget_writeback_addr);
        g.emit(rn as u64);
    }
    DECODED
}
