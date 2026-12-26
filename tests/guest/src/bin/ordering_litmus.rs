//! Store-buffering litmus tests for the release/acquire instructions.
//!
//! T0: store 1 to X; load Y.   T1: store 1 to Y; load X.
//! `r0 == 0 && r1 == 0` means a load was satisfied before the earlier store was
//! observed. For every pair below (a release store followed by an RCsc acquire
//! load) the architecture forbids it, and C++/Rust `SeqCst` is exactly this
//! pair on arm64, so Dekker-style locks break when it happens. The expected
//! count is 0 on a real arm64 kernel and is asserted here.
//!
//! And of message passing: T0 stores a value and then says so, T1 sees that it was said
//! and loads the value. `said && value == 0` is forbidden for a release and an acquire,
//! and for plain accesses with a barrier of stores and one of loads.
//!
//! And of an atomic with both, which is a full barrier: no access after it, a plain one
//! neither, is satisfied before it or before what came before it.
//!
//! `stlr -> ldapr` is the control: LDAPR is RCpc and may pass an earlier STLR,
//! so the count is printed and not asserted (hardware may or may not show it).

use guest_tests::{Harness, check};
use std::arch::asm;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};

/// Sixteen-byte aligned so the pair instructions can target it.
#[repr(align(16))]
struct Cell(AtomicU64, AtomicU64);
static X: Cell = Cell(AtomicU64::new(0), AtomicU64::new(0));
static Y: Cell = Cell(AtomicU64::new(0), AtomicU64::new(0));

type Side = unsafe fn(*mut u64, *mut u64) -> u64;

// Fixed registers (t x9, a x10, b x11, u x12, s w13, q x14, r x15) so that
// STLUR can be emitted as a raw word; the assembler here lacks FEAT_LRCPC2.
macro_rules! side {
    ($name:ident, $($asm:literal),+) => {
        #[inline(never)]
        unsafe fn $name(a: *mut u64, b: *mut u64) -> u64 {
            let r: u64;
            unsafe {
                asm!(".arch_extension lse", ".arch_extension rcpc", $($asm),+,
                    in("x10") a, in("x11") b,
                    out("x9") _, out("x12") _, out("x13") _, out("x14") _, out("x15") r,
                    options(nostack));
            }
            r
        }
    };
}

side!(stlr_ldar, "mov x9, #1", "stlr x9, [x10]", "ldar x15, [x11]");
side!(stlur_ldar, "mov x9, #1", ".inst 0xd9000149 /* stlur x9, [x10] */", "ldar x15, [x11]");
side!(stlr_ldapr, "mov x9, #1", "stlr x9, [x10]", "ldapr x15, [x11]");
side!(stlxr_ldaxr, "mov x9, #1",
    "2: ldxr x12, [x10]", "stlxr w13, x9, [x10]", "cbnz w13, 2b", "ldaxr x15, [x11]");
side!(stlr_ldadda, "mov x9, #1", "stlr x9, [x10]", "ldadda xzr, x15, [x11]");
side!(stlr_casa, "mov x9, #1", "stlr x9, [x10]", "mov x15, #0", "casa x15, xzr, [x11]");
side!(stlr_swpa, "mov x9, #1", "stlr x9, [x10]", "swpa xzr, x15, [x11]");
// Release-only RMW, then an acquire: the release half must be ordered too.
side!(ldaddl_ldar, "mov x9, #1", "ldaddl x9, xzr, [x10]", "ldar x15, [x11]");
side!(stlxp_ldaxp, "mov x9, #1",
    "2: ldxp x12, x14, [x10]", "stlxp w13, x9, x9, [x10]", "cbnz w13, 2b",
    "ldaxp x15, x14, [x11]");

// A full barrier, beside plain accesses.
side!(swpal_ldr, "mov x9, #1", "swpal x9, x13, [x10]", "ldr x15, [x11]");
side!(casal_ldr, "mov x9, #1", "mov x12, #0", "casal x12, x9, [x10]", "ldr x15, [x11]");
side!(caspal_ldr, "mov x12, #0", "mov x13, #0", "mov x14, #1", "mov x15, #1", "caspal x12, x13, x14, x15, [x10]", "ldr x15, [x11]");
side!(str_ldaddal_ldr, "mov x9, #1", "str x9, [x10]", "add x12, x10, #8", "ldaddal xzr, x13, [x12]", "ldr x15, [x11]");

// An access that is not aligned to its size, in one granule: another way through here. The
// value has a bit in every byte.
side!(stlr_ldar_unaligned, "mov x9, #0x0101010101010101", "stlr x9, [x10]", "add x12, x11, #1", "ldar w15, [x12]");
side!(unaligned_stlr_ldar, "mov w9, #0x01010101", "add x12, x10, #1", "stlr w9, [x12]", "ldar x15, [x11]");
side!(stlr_ldaxr_unaligned, "mov x9, #0x0101010101010101", "stlr x9, [x10]", "add x12, x11, #1", "ldaxr w15, [x12]");

// Message passing: `a` is what is passed and `b` where it is said. The writers answer
// nothing; the readers a bit for what was said and one for a value that was missing.
macro_rules! reader {
    ($name:ident, $($asm:literal),+) => {
        side!($name, $($asm),+, "cmp x9, #0", "cset x15, ne", "cmp x12, #0", "cinc x15, x15, eq", "cmp x9, #0", "csel x15, x15, xzr, ne");
    };
}
side!(say_stlr, "mov x9, #1", "str x9, [x10]", "stlr x9, [x11]", "mov x15, #0");
side!(say_swpl, "mov x9, #1", "str x9, [x10]", "swpl x9, xzr, [x11]", "mov x15, #0");
side!(say_dmb, "mov x9, #1", "str x9, [x10]", "dmb ishst", "str x9, [x11]", "mov x15, #0");
reader!(hear_ldar, "ldar x9, [x11]", "ldr x12, [x10]");
reader!(hear_ldapr, "ldapr x9, [x11]", "ldr x12, [x10]");
reader!(hear_ldaxr, "ldaxr x9, [x11]", "ldr x12, [x10]");
reader!(hear_dmb, "ldr x9, [x11]", "dmb ishld", "ldr x12, [x10]");

fn spin_until(v: &AtomicU32, want: u32) {
    while v.load(Acquire) != want {
        std::hint::spin_loop();
    }
}

/// Runs `n` rounds and returns how many ended with both loads reading 0.
fn litmus(f: Side, n: u32) -> u64 {
    let other = move |a: *mut u64, b: *mut u64| unsafe { f(b, a) };
    rounds(move |a, b| unsafe { f(a, b) }, other, |r0, r1| r0 == 0 && r1 == 0, n)
}

/// How many of `n` rounds of `say` beside `hear` end with word of a value that is missing.
fn message(say: Side, hear: Side, n: u32) -> u64 {
    rounds(move |a, b| unsafe { say(a, b) }, move |a, b| unsafe { hear(a, b) }, |_, heard| heard == 2, n)
}

fn rounds(
    first: impl Fn(*mut u64, *mut u64) -> u64,
    second: impl Fn(*mut u64, *mut u64) -> u64 + Send + 'static,
    is_forbidden: impl Fn(u64, u64) -> bool,
    n: u32,
) -> u64 {
    let go = Arc::new(AtomicU32::new(0));
    let done = Arc::new(AtomicU32::new(0));
    let r1s = Arc::new(AtomicU64::new(0));
    let (g2, d2, rr) = (go.clone(), done.clone(), r1s.clone());
    let t = std::thread::spawn(move || {
        for round in 1..=n {
            spin_until(&g2, round);
            let r1 = second(X.0.as_ptr(), Y.0.as_ptr());
            rr.store(r1, Release);
            d2.store(round, Release);
        }
    });
    let mut forbidden = 0;
    for round in 1..=n {
        for c in [&X, &Y] {
            c.0.store(0, SeqCst);
            c.1.store(0, SeqCst);
        }
        go.store(round, Release);
        let r0 = first(X.0.as_ptr(), Y.0.as_ptr());
        spin_until(&done, round);
        if is_forbidden(r0, r1s.load(Acquire)) {
            forbidden += 1;
        }
    }
    t.join().unwrap();
    forbidden
}

fn main() {
    let n: u32 = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(100_000);
    let mut h = Harness::new();
    h.group("ordering");
    let cases: [(&str, Side); 15] = [
        ("swpal -> ldr", swpal_ldr),
        ("casal -> ldr", casal_ldr),
        ("caspal -> ldr", caspal_ldr),
        ("str, ldaddal -> ldr", str_ldaddal_ldr),
        ("stlr -> ldar", stlr_ldar),
        ("stlur -> ldar", stlur_ldar),
        ("stlxr -> ldaxr", stlxr_ldaxr),
        ("stlr -> ldadda", stlr_ldadda),
        ("stlr -> casa", stlr_casa),
        ("stlr -> swpa", stlr_swpa),
        ("ldaddl -> ldar", ldaddl_ldar),
        ("stlxp -> ldaxp", stlxp_ldaxp),
        ("stlr -> unaligned ldar", stlr_ldar_unaligned),
        ("unaligned stlr -> ldar", unaligned_stlr_ldar),
        ("stlr -> unaligned ldaxr", stlr_ldaxr_unaligned),
    ];
    for (name, f) in cases {
        let bad = litmus(f, n);
        println!("{name}: rounds={n} forbidden={bad}");
        check!(h, bad == 0, "{name}: {bad} of {n} rounds read both old values");
    }
    let messages: [(&str, Side, Side); 5] = [
        ("stlr, ldar", say_stlr, hear_ldar),
        ("stlr, ldapr", say_stlr, hear_ldapr),
        ("stlr, ldaxr", say_stlr, hear_ldaxr),
        ("swpl, ldar", say_swpl, hear_ldar),
        ("dmb ishst, dmb ishld", say_dmb, hear_dmb),
    ];
    for (name, say, hear) in messages {
        let bad = message(say, hear, n);
        println!("message by {name}: rounds={n} forbidden={bad}");
        check!(h, bad == 0, "{name}: {bad} of {n} messages came before what they were about");
    }
    let bad = litmus(stlr_ldapr, n);
    println!("control stlr -> ldapr (RCpc, allowed): rounds={n} both-old={bad}");
    std::process::exit(h.finish());
}
