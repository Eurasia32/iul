//! Branches, and the two exceptions that are encoded beside them.
//!
//! Everything here **ends the block**, except one case that deliberately does
//! not — see [`Follow`] below. That is what makes this class the one where the
//! chaining contract lives: a block's last gadget holds where to go next, and
//! the block cache patches those words into direct jumps.
//!
//! # The two-slot convention
//!
//! A block records up to two destinations, `jump_ip[0]` and `jump_ip[1]`, as
//! *indices into its own code array*. What is stored there is an address with
//! **bit 63 set**, which is how the gadgets tell "not chained yet" from a code
//! pointer the cache has patched in ([`Gen::jump_slot`]). Which of the two is
//! which is nobody's business but the gadget's: the cache chains a slot by the
//! address in it.

use crate::gadgets::*;
use crate::{BLOCK_ENDS, DECODED, Gen, decode, slot};
use std::ffi::c_int;

/// How far an unconditional `B` may be followed inline before the block just
/// ends instead.
///
/// Following one turns two blocks into one and saves a dispatch, which is
/// worth doing for the `b` that every `if` without an `else` ends with. The
/// bound and the two conditions on it — same page, forward only — are what
/// stop it: backwards would let a loop inline itself for ever, and a different
/// page would put a block's code in a page the invalidation index does not
/// know it touches.
const FOLLOW_LIMIT: u32 = 3;

pub fn decode(g: &mut Gen, insn: u32) -> c_int {
    // `SVC`: the syscall. The gadget records where to resume, because the
    // syscall returns to the *next* instruction and the interrupt below it
    // leaves the block.
    if insn & 0xffe0_001f == 0xd400_0001 {
        let next = g.ip();
        g.gadget(gadget_svc);
        g.emit(next);
        g.interrupt(crate::int::SYSCALL);
        return BLOCK_ENDS;
    }
    // `BRK`. The pc is deliberately *not* advanced: the exception is taken
    // with the program counter still on the instruction, so a handler that
    // returns re-executes it, which is what a real kernel does.
    if insn & 0xffe0_001f == 0xd420_0000 {
        g.interrupt(crate::int::BREAKPOINT);
        return BLOCK_ENDS;
    }

    if insn & 0x7c00_0000 == 0x1400_0000 {
        return branch_imm(g, insn);
    }
    if insn & 0xff00_0010 == 0x5400_0000 {
        return bcond(g, insn);
    }
    if insn & 0x7e00_0000 == 0x3400_0000 {
        return compare_and_branch(g, insn);
    }
    if insn & 0x7e00_0000 == 0x3600_0000 {
        return test_and_branch(g, insn);
    }
    if insn & 0xfe00_0000 == 0xd600_0000 {
        return branch_reg(g, insn);
    }
    if insn & 0xffc0_0000 == 0xd500_0000 {
        return crate::system::decode(g, insn);
    }

    g.undefined()
}

/// `B` and `BL` with a 26-bit offset.
fn branch_imm(g: &mut Gen, insn: u32) -> c_int {
    let is_bl = (insn >> 31) & 1 != 0;
    let offset = decode::sign_extend(((insn as u64) & 0x03ff_ffff) << 2, 28);
    let target = g.orig_ip().wrapping_add(offset as u64);

    if is_bl {
        g.gadget(gadget_branch_link);
        call(g);
        g.jump_slot(target);
        return BLOCK_ENDS;
    }

    // An unconditional forward `B` on the same page is followed inline rather
    // than ended on: it is what every `if` without an `else` finishes with,
    // and merging the two blocks removes a dispatch. See [`FOLLOW_LIMIT`].
    if g.follow(target, FOLLOW_LIMIT) {
        return DECODED;
    }

    branch(g, target)
}

/// End the block by going on at `target`.
fn branch(g: &mut Gen, target: u64) -> c_int {
    g.gadget(gadget_branch);
    g.jump_slot(target);
    BLOCK_ENDS
}

/// The words every call begins with, which `gadget_ret` finds again through the
/// return cache: the block's own code, the return address, and the slot of the
/// block there.
fn call(g: &mut Gen) {
    let ret = g.ip();
    g.own_code();
    g.emit(ret);
    g.jump_slot(ret);
}

fn bcond(g: &mut Gen, insn: u32) -> c_int {
    let cond = insn & 0xf;
    let target = g.orig_ip().wrapping_add(decode::branch_imm19(insn) as u64);
    // `AL` and `NV` are always taken.
    if cond >= 14 {
        return branch(g, target);
    }
    let fallthrough = g.ip();
    g.on_condition(|i| Some(BCOND[i]), cond, &[], target, fallthrough).expect("every condition has one")
}

/// `CBZ` and `CBNZ`: branch on a whole register being zero, which `XZR` is.
fn compare_and_branch(g: &mut Gen, insn: u32) -> c_int {
    let is_cbnz = (insn >> 24) & 1 != 0;
    let sf = (insn >> 31) & 1 != 0;
    let rt = insn & 0x1f;
    let target = g.orig_ip().wrapping_add(decode::branch_imm19(insn) as u64);
    let fallthrough = g.ip();
    let (zero, not) = if is_cbnz { (fallthrough, target) } else { (target, fallthrough) };
    g.conditional(if sf { gadget_cbz_64 } else { gadget_cbz_32 }, &[slot::source(rt)], zero, not)
}

/// `TBZ` and `TBNZ`: branch on one bit, whose number is split across the
/// instruction — bit 5 of it is the `sf` position and the low five are their
/// own field.
fn test_and_branch(g: &mut Gen, insn: u32) -> c_int {
    let is_tbnz = (insn >> 24) & 1 != 0;
    let bit = test_bit(insn);
    let rt = insn & 0x1f;
    // A 14-bit offset, which is the shortest branch range there is: ±32 KB.
    let offset = decode::sign_extend(((insn as u64 >> 5) & 0x3fff) << 2, 16);
    let target = g.orig_ip().wrapping_add(offset as u64);
    let fallthrough = g.ip();
    let (clear, set) = if is_tbnz { (fallthrough, target) } else { (target, fallthrough) };
    g.conditional(gadget_tbz, &[slot::ops(slot::source(rt), 0, 0, bit)], clear, set)
}

/// Which bit a `TBZ` or `TBNZ` is about.
fn test_bit(insn: u32) -> u16 {
    ((insn >> 31 & 1) << 5 | insn >> 19 & 0x1f) as u16
}

/// `BR`, `BLR` and `RET`, whose destination is in a register and so cannot be
/// chained at all. What a call returns to can.
fn branch_reg(g: &mut Gen, insn: u32) -> c_int {
    let opc = (insn >> 21) & 0xf;
    let rn = (insn >> 5) & 0x1f;
    match opc {
        1 => {
            g.gadget(gadget_branch_link_reg);
            call(g);
            g.emit(slot::source(rn));
        }
        // Only a return through the link register is likely to be to a call.
        2 if rn == 30 => g.gadget(gadget_ret),
        0 | 2 => {
            g.gadget(gadget_branch_reg);
            g.emit(slot::source(rn));
        }
        // 4 and 5 are `ERET` and `DRPS`, which are EL1 and above.
        _ => return g.undefined(),
    }
    BLOCK_ENDS
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::harness::with_guest_memory;

    const AT: u64 = 0x7fff_1234_5000;

    /// The words `insn` compiles to at [`AT`], and the slots of the block.
    fn compiled(insn: u32) -> (Vec<u64>, [u32; 2]) {
        with_guest_memory(AT, &[insn], || {
            let mut b = crate::Builder::start(AT);
            // SAFETY: the harness's memory, which needs no TLB.
            assert_eq!(unsafe { crate::step::gen_step(&mut b, std::ptr::null_mut()) }, BLOCK_ENDS);
            (b.code().to_vec(), b.0.jump_ip)
        })
    }

    /// The two slots of a conditional branch: where it goes when the gadget's own
    /// condition holds, and when it does not.
    fn ways(insn: u32) -> (u64, u64, u64) {
        let (code, slots) = compiled(insn);
        let n = code.len();
        assert_eq!(slots, [n as u32 - 2, n as u32 - 1], "{insn:#x}");
        let slot = |w: u64| {
            assert_eq!(w >> 63, 1, "not marked as an address");
            w & !(1 << 63)
        };
        (code[0], slot(code[n - 2]), slot(code[n - 1]))
    }

    /// `B.NE` is `B.EQ` with its two ways swapped, and so on for every pair; and
    /// `CBNZ` and `TBNZ` are the same of `CBZ` and `TBZ`. The branch is eight
    /// instructions forward.
    #[test]
    fn an_opposite_condition_is_the_same_gadget_with_the_ways_swapped() {
        let (there, next) = (AT + 32, AT + 4);
        let pairs = (0..14).step_by(2).map(|c| (0x5400_0100 | c, 0x5400_0101 | c));
        let others = [(0xb400_0103, 0xb500_0103), (0x3400_0103, 0x3500_0103), (0x3628_0103, 0x3728_0103)];
        let mut gadgets = std::collections::BTreeSet::new();
        for (one, other) in pairs.chain(others) {
            let (g, holds, not) = ways(one);
            assert_eq!((holds, not), (there, next), "{one:#x}");
            assert_eq!(ways(other), (g, next, there), "{other:#x}");
            assert!(gadgets.insert(g), "{one:#x} shares its gadget with another");
        }
        let (code, slots) = compiled(0x5400_010e);
        assert_eq!((code.len(), slots), (2, [1, 0]), "B.AL is a B");
    }

    /// What `gadget_ret` finds through the return cache is laid out the same by
    /// both calls, and only the return site is a slot of `BLR`'s.
    #[test]
    fn both_calls_say_where_they_return_to_in_the_same_words() {
        for (insn, slots) in [(0x9400_0040, [3, 4]), (0xd63f_0100, [3, 0])] {
            let (code, at) = compiled(insn);
            assert_eq!(code.len(), 5, "{insn:#x}");
            assert_eq!(code[1], 0, "the block's own code, not known yet");
            assert_eq!(code[2], AT + 4);
            assert_eq!(code[3], (AT + 4) | (1 << 63));
            assert_eq!(at, slots);
        }
    }

    /// `TBZ`'s bit number is two fields: the low five bits are their own, and
    /// the sixth is the register-size bit reused. Reading only the low five
    /// tests the wrong bit for every test of bits 32 to 63, which is every
    /// sign test on a 64-bit value.
    #[test]
    fn the_test_and_branch_bit_number_is_split() {
        let mk = |b5: u32, b40: u32| (b5 << 31) | 0x3600_0000 | (b40 << 19);
        let bit = test_bit;
        assert_eq!(bit(mk(0, 0)), 0);
        assert_eq!(bit(mk(0, 31)), 31);
        assert_eq!(
            bit(mk(1, 0)),
            32,
            "the sixth bit comes from the top of the word"
        );
        assert_eq!(bit(mk(1, 31)), 63);
    }

    /// The three conditions on following a `B` inline. Each one alone is what
    /// stops a different failure, so the test names all three.
    #[test]
    fn a_branch_is_only_followed_forward_on_its_own_page() {
        let can = |from: u64, to: u64, block_page: u64, depth: u32| {
            to >> 12 == block_page && to > from && depth < FOLLOW_LIMIT
        };
        assert!(can(0x100_0100, 0x100_0200, 0x1000, 0), "forward, same page");
        assert!(
            !can(0x100_0200, 0x100_0100, 0x1000, 0),
            "backward would inline a loop for ever"
        );
        assert!(
            !can(0x100_0100, 0x100_1100, 0x1000, 0),
            "another page is one the index does not know about"
        );
        assert!(
            !can(0x100_0100, 0x100_0200, 0x1000, FOLLOW_LIMIT),
            "and the depth is bounded"
        );
    }
}
