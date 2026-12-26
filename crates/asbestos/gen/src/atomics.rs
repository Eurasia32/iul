//! Atomic and exclusive load/store instruction decoders.
//!
//! # Release and acquire
//!
//! Guest threads are host threads, and each ordered instruction is that instruction of
//! the host's, or a stronger one: `LDAR` and `STLR` are gadgets of those names, and what
//! goes through `slow_call` (`atomic_rmw`, `atomic_cas`, `atomic_cas128`, `c_stxr_cas`)
//! uses `SeqCst` host atomics, which are `ldaddal`, `casal` and `caspal`, or a loop of
//! `ldaxr` and `stlxr`. So the host orders them against each other and against the plain
//! accesses around them as the guest's CPU does.
//!
//! That includes a **release followed by an RCsc acquire** (`STLR; LDAR`, and the
//! `STLXR`/`LDAXR` and atomic `A`/`L` forms of the same), of which the load may not be
//! satisfied before the store is observed. Store buffering
//!
//! ```text
//! T0: stlr 1, [x]; ldar r0, [y]      T1: stlr 1, [y]; ldar r1, [x]
//! ```
//!
//! must never end with `r0 == r1 == 0`, and C++/Rust `SeqCst` stores and loads
//! are exactly this pair on arm64, so Dekker-style locks rely on it.
//! `tests/guest/src/bin/ordering_litmus.rs` looks for it.
//!
//! And an atomic with both `A` and `L` is a full barrier, for the plain accesses on either
//! side of it too: compilers make `__sync_fetch_and_add` of an `LDADDAL` and nothing else.
//! That is of the one instruction. The loop is not, whose `stlxr` a later load may pass --
//! Linux has a `dmb ish` after its own for this (8e86f0b409a4) -- and a library built for
//! `aarch64-apple-ios` has the loop, since there are devices without the instruction. So
//! there it has a barrier after it ([`Gen::slow_atomic`]).
//!
//! What is left with a plain access has `dmb ish` on **both** sides of it, for the same
//! reason: the pairs `LDAXP` and `STLXP`, an access that is not aligned to its size, and,
//! with one, the sign-extending `LDAPUR`, which is RCpc and may pass an earlier `STLR`.
//!
//! Until 2026-12-26 all of them were made of plain accesses and barriers, and the atomics
//! had barriers beside what already ordered them.

use super::*;

// ---------------------------------------------------------------------------
// Atomics
// ---------------------------------------------------------------------------

impl Gen<'_, '_> {
    /// `f(arg)`, which has both the acquire and the release, for an atomic with `acquire`
    /// and `release`.
    fn slow_atomic(&mut self, f: emu_tlb::access::SlowFn, arg: u64, acquire: bool, release: bool) {
        self.slow_call(f, arg);
        if cfg!(not(target_feature = "lse")) && acquire && release {
            self.barrier();
        }
    }
}

/// `LDADD`, `LDCLR`, `LDEOR`, `LDSET`, the four extremes and `SWP`.
pub(super) fn atomic_rmw(g: &mut Gen, insn: u32) -> c_int {
    let size = (insn >> 30) & 0x3;
    let rs = (insn >> 16) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;
    let op = (insn >> 12) & 0xf;

    // Nine operations, 0 through 8. Anything above is unallocated.
    if op > 0x8 {
        return g.undefined();
    }

    g.address(rn);
    g.slow_atomic(
        emu_tlb::access::slow_atomic_rmw,
        rs as u64 | ((size as u64) << 8) | ((op as u64) << 16) | ((rt as u64) << 24),
        // `Rt == 31` (`ST*`) has no acquire semantics even if bit 23 is set.
        insn & 1 << 23 != 0 && rt != 31,
        insn & 1 << 22 != 0,
    );
    DECODED
}

/// `CASP`, at both widths.
///
/// `wide` is the `sz` bit, and it is the whole difference: the 64-bit form is
/// a **true sixteen-byte atomic** over `{Rs, Rs+1}` against sixteen bytes of
/// memory, and the 32-bit one is an eight-byte atomic over a pair of words.
/// Treating the first as a 64-bit compare-and-swap tears the pair, which is
/// the `libpas` versioned-field corruption that hangs Bun.
pub(super) fn casp(g: &mut Gen, insn: u32, wide: bool) -> c_int {
    let rs = (insn >> 16) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;
    // A pair begins at an even register.
    if (rs | rt) & 1 != 0 {
        return g.undefined();
    }

    g.address(rn);
    let f: emu_tlb::access::SlowFn =
        if wide { emu_tlb::access::slow_casp } else { emu_tlb::access::slow_casp32 };
    g.slow_atomic(f, rs as u64 | ((rt as u64) << 8), insn & 1 << 22 != 0, insn & 1 << 15 != 0);
    DECODED
}

/// `CAS` at any width. The old value goes back into `Rs`, which is what the
/// instruction does — the expected register is also the result.
pub(super) fn cas(g: &mut Gen, insn: u32) -> c_int {
    let size = (insn >> 30) & 0x3;
    let rs = (insn >> 16) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;

    g.address(rn);
    let arg = rs as u64 | ((rt as u64) << 8) | ((size as u64) << 16);
    g.slow_atomic(emu_tlb::access::slow_atomic_cas, arg, insn & 1 << 22 != 0, insn & 1 << 15 != 0);
    DECODED
}

// ---------------------------------------------------------------------------
// The exclusives
// ---------------------------------------------------------------------------

/// `LDXR`/`STXR` and their pair and ordered relatives, which share one
/// encoding separated by three single bits.
pub(super) fn exclusive(g: &mut Gen, insn: u32) -> c_int {
    let size = (insn >> 30) & 0x3;
    let o2 = (insn >> 23) & 1; // 1: the ordered, non-exclusive forms
    let l = (insn >> 22) & 1; // 1: load
    let o1 = (insn >> 21) & 1; // 1: a pair
    let rs = (insn >> 16) & 0x1f;
    let o0 = (insn >> 15) & 1; // 1: with acquire or release
    let rt2 = (insn >> 10) & 0x1f;
    let rn = (insn >> 5) & 0x1f;
    let rt = insn & 0x1f;

    if o2 == 0 && o1 == 1 {
        // The pair forms move sixteen bytes, so only the two wide sizes exist.
        if size != 2 && size != 3 {
            return g.undefined();
        }
        if l != 0 {
            if o0 != 0 {
                g.barrier(); // LDAXP: an acquire, ordered after an earlier STLR
            }
            g.address(rn);
            g.slow_call(emu_tlb::access::slow_ldxp, rt as u64 | ((rt2 as u64) << 8) | ((size as u64) << 16));
            if o0 != 0 {
                g.barrier();
            }
        } else {
            // `STXP` is a real compare-and-swap against what `LDXP` loaded.
            // A store pair that always reports success tears every lock-free
            // algorithm built on the exclusive pair — the 128-bit
            // `__atomic_compare_exchange` fallback is exactly one.
            if o0 != 0 {
                g.barrier();
            }
            g.address(rn);
            g.slow_call(
                emu_tlb::access::slow_stxp,
                rt as u64 | ((rt2 as u64) << 8) | ((rs as u64) << 16) | ((size as u64) << 24),
            );
            if o0 != 0 {
                g.barrier(); // STLXP: a release, ordered before a later LDAXP
            }
        }
        return DECODED;
    }

    if o2 == 1 {
        // `CAS`'s place, without what makes it one: unallocated.
        if o1 == 1 {
            return g.undefined();
        }
        // `LDAR`/`STLR`: ordered but not exclusive, so no `Rs` and no result.
        if l != 0 {
            g.load_acquire(size, rn, rt, 0);
        } else {
            g.store_release(size, rn, rt, 0);
        }
        return DECODED;
    }

    if l != 0 {
        let gadgets = if o0 == 0 {
            [gadget_ldxr8, gadget_ldxr16, gadget_ldxr32, gadget_ldxr64]
        } else {
            [gadget_ldaxr8, gadget_ldaxr16, gadget_ldaxr32, gadget_ldaxr64]
        };
        g.op(gadgets[size as usize], slot::base(rn), 0, slot::dest(rt), 0);
    } else {
        // A release whichever it is: a `casal`.
        g.op(gadget_stxr, slot::base(rn), slot::source(rt), slot::dest(rs), size as u16);
    }
    DECODED
}
