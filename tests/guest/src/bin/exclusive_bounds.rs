//! What a load-exclusive touches is its own bytes and no others.
//!
//! `LDXRB` of the last byte of a mapping is an ordinary thing to do -- a byte
//! lock at the end of a structure -- and the page after it may not be there.
//! The gadget checked for a page crossing as if every width were four bytes,
//! so the last three bytes of a page faulted when the next one was unmapped,
//! and an eight-byte load four bytes from the end read past the page it had
//! translated.
//!
//! An exclusive that crosses a sixteen-byte granule is `SIGBUS`, at the address
//! it named, as it is for the `LSE` atomics (`xpage_probe`) and for `LDXP`. One
//! that is unaligned *inside* a granule is an ordinary access: that is what
//! `FEAT_LSE2` adds, and a Neoverse with `uscat` answers every line here the
//! same way (2026-12-26). A CPU without it gives `SIGBUS` for those as well.
//!
//! A sixteen-byte `CASP` that is not sixteen-byte aligned is `SIGBUS` too, and
//! was `SIGSEGV` at an address left over from some earlier fault.

use guest_tests::{Harness, check};
use std::arch::asm;
use std::sync::atomic::{AtomicI32, Ordering};

const PAGE: usize = 4096;

static REPORT: AtomicI32 = AtomicI32::new(-1);

fn report(kind: u64, value: u64) -> ! {
    let line = [kind, value];
    // SAFETY: sixteen bytes of this frame; both calls are async-signal-safe.
    unsafe {
        libc::write(REPORT.load(Ordering::SeqCst), line.as_ptr().cast(), 16);
        libc::_exit(0);
    }
}

extern "C" fn on_fault(sig: i32, info: *mut libc::siginfo_t, _c: *mut libc::c_void) {
    // SAFETY: the kernel's siginfo for this signal.
    report(sig as u64, unsafe { (*info).si_addr() } as u64);
}

/// Run `f` in a child: `(0, what it answered)`, or the signal and `si_addr`.
fn outcome(f: impl FnOnce() -> u64) -> (i32, u64) {
    let mut pipe = [0; 2];
    // SAFETY: a two-element array.
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
    // SAFETY: fork in a single-threaded test program.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: a handler that only writes and exits.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_fault as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO;
            libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
        }
        REPORT.store(pipe[1], Ordering::SeqCst);
        report(0, f());
    }
    let mut line = [u64::MAX; 2];
    let mut st = 0;
    // SAFETY: this process's descriptors and child, and sixteen writable bytes.
    unsafe {
        libc::close(pipe[1]);
        libc::read(pipe[0], line.as_mut_ptr().cast(), 16);
        libc::close(pipe[0]);
        libc::waitpid(pid, &mut st, 0);
    }
    (line[0] as i32, line[1])
}

macro_rules! load {
    ($insn:literal) => {
        |p: u64| -> u64 {
            let v: u64;
            // SAFETY: a load; a fault ends the child it runs in.
            unsafe { asm!($insn, p = in(reg) p, v = out(reg) v) };
            v
        }
    };
}

/// A name, the width in bytes, and the instruction.
type Load = (&'static str, usize, fn(u64) -> u64);

const LOADS: [Load; 8] = [
    ("ldxrb", 1, load!("ldxrb {v:w}, [{p}]")),
    ("ldxrh", 2, load!("ldxrh {v:w}, [{p}]")),
    ("ldxr w", 4, load!("ldxr {v:w}, [{p}]")),
    ("ldxr x", 8, load!("ldxr {v:x}, [{p}]")),
    ("ldaxrb", 1, load!("ldaxrb {v:w}, [{p}]")),
    ("ldaxrh", 2, load!("ldaxrh {v:w}, [{p}]")),
    ("ldaxr w", 4, load!("ldaxr {v:w}, [{p}]")),
    ("ldaxr x", 8, load!("ldaxr {v:x}, [{p}]")),
];

/// `LDXP`: the pair's width, and both halves in one word that depends on their order.
const PAIRS: [Load; 2] = [
    ("ldxp w", 8, |p| {
        let (a, b): (u64, u64);
        // SAFETY: a load; a fault ends the child it runs in.
        unsafe { asm!("ldxp {a:w}, {b:w}, [{p}]", p = in(reg) p, a = out(reg) a, b = out(reg) b) };
        a ^ b.rotate_left(1)
    }),
    ("ldxp x", 16, |p| {
        let (a, b): (u64, u64);
        // SAFETY: a load; a fault ends the child it runs in.
        unsafe { asm!("ldxp {a:x}, {b:x}, [{p}]", p = in(reg) p, a = out(reg) a, b = out(reg) b) };
        a ^ b.rotate_left(1)
    }),
];

macro_rules! store {
    ($load:literal, $store:literal) => {
        |p: u64, v: u64| {
            // SAFETY: a mapped, writable address; a fault ends the child.
            unsafe {
                asm!("2:", $load, $store, "cbnz {s:w}, 2b", p = in(reg) p, v = in(reg) v, h = in(reg) v >> 32,
                    o = out(reg) _, o2 = out(reg) _, s = out(reg) _);
            }
        }
    };
}

/// A name, the width in bytes, and a load and store that retries until it stores.
type Store = (&'static str, usize, fn(u64, u64));

const STORES: [Store; 5] = [
    ("stxrb", 1, store!("ldxrb {o:w}, [{p}]", "stxrb {s:w}, {v:w}, [{p}] // {o2} {h}")),
    ("stxrh", 2, store!("ldxrh {o:w}, [{p}]", "stxrh {s:w}, {v:w}, [{p}] // {o2} {h}")),
    ("stxr w", 4, store!("ldxr {o:w}, [{p}]", "stxr {s:w}, {v:w}, [{p}] // {o2} {h}")),
    ("stxr x", 8, store!("ldxr {o:x}, [{p}]", "stxr {s:w}, {v:x}, [{p}] // {o2} {h}")),
    ("stxp w", 8, store!("ldxp {o:w}, {o2:w}, [{p}]", "stxp {s:w}, {v:w}, {h:w}, [{p}]")),
];

fn main() {
    let mut h = Harness::new();
    // Two pages, the second PROT_NONE.
    // SAFETY: fresh anonymous memory.
    let base = unsafe {
        let p = libc::mmap(std::ptr::null_mut(), 2 * PAGE, libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0).cast::<u8>();
        assert!(p.cast() != libc::MAP_FAILED);
        for i in 0..PAGE {
            p.add(i).write((i * 7 + 1) as u8);
        }
        assert_eq!(libc::mprotect(p.add(PAGE).cast(), PAGE, libc::PROT_NONE), 0);
        p
    };
    let byte = |at: usize| (at * 7 + 1) as u8;

    h.group("at-the-end-of-a-page");
    for (name, width, f) in LOADS {
        // Every aligned position in the last eight bytes.
        for at in (PAGE - 8..PAGE).step_by(width) {
            let want = (0..width).fold(0, |v, i| v | u64::from(byte(at + i)) << (8 * i));
            let got = outcome(|| f(base as u64 + at as u64));
            check!(h, got == (0, want), "{name} at page end -{}: {got:x?} (want {want:#x})", PAGE - at);
        }
    }

    h.group("across-a-granule");
    for (name, width, f) in LOADS {
        if width == 1 {
            continue;
        }
        // Half on each side of a sixteen-byte boundary in the middle of a page.
        let at = base as u64 + 0x800 - width as u64 / 2;
        let got = outcome(|| f(at));
        check!(h, got == (libc::SIGBUS, at), "{name} across a granule: {got:x?} (want SIGBUS at {at:#x})");
    }

    // Every offset in one granule: the access works while its bytes stay
    // inside, and is SIGBUS at its own address once one does not.
    const GRANULE: usize = 0x800;
    let bytes_at = |at: usize, width: usize| (0..width).fold(0, |v, i| v | u64::from(byte(at + i)) << (8 * i));
    h.group("inside-a-granule");
    for (name, width, f) in LOADS {
        for off in 0..16 {
            let at = base as u64 + (GRANULE + off) as u64;
            let want = if off + width <= 16 { (0, bytes_at(GRANULE + off, width)) } else { (libc::SIGBUS, at) };
            let got = outcome(|| f(at));
            check!(h, got == want, "{name} at granule +{off}: {got:x?} (want {want:x?})");
        }
    }
    for (name, width, f) in PAIRS {
        for off in 0..16 {
            let at = base as u64 + (GRANULE + off) as u64;
            let half = width / 2;
            let want = if off + width <= 16 {
                (0, bytes_at(GRANULE + off, half) ^ bytes_at(GRANULE + off + half, half).rotate_left(1))
            } else {
                (libc::SIGBUS, at)
            };
            let got = outcome(|| f(at));
            check!(h, got == want, "{name} at granule +{off}: {got:x?} (want {want:x?})");
        }
    }

    // The store half: the bytes it named take the value and the ones around
    // them keep theirs. The child's copy of the page is private, so each case
    // starts from the pattern again.
    h.group("stores-inside-a-granule");
    for (name, width, f) in STORES {
        for off in 0..16 {
            let at = base as u64 + (GRANULE + off) as u64;
            let got = outcome(|| {
                f(at, 0x1122_3344_5566_7788);
                let wrong = (0..48).filter(|&i| {
                    let here = GRANULE - 16 + i;
                    let want = match here.checked_sub(GRANULE + off) {
                        Some(n) if n < width => 0x1122_3344_5566_7788u64.to_le_bytes()[n],
                        _ => byte(here),
                    };
                    // SAFETY: the mapped, readable first page.
                    unsafe { base.add(here).read_volatile() != want }
                });
                wrong.count() as u64
            });
            let want = if off + width <= 16 { (0, 0) } else { (libc::SIGBUS, at) };
            check!(h, got == want, "{name} at granule +{off}: {got:x?} (want {want:x?})");
        }
    }

    // An STXR with no LDXR before it stores nothing and says 1, but its address
    // is still checked.
    h.group("a-store-with-no-monitor");
    for off in [0u64, 2, 12, 13, 14] {
        let at = base as u64 + GRANULE as u64 + off;
        let got = outcome(|| {
            let s: u64;
            // SAFETY: mapped, writable memory; a fault ends the child.
            unsafe { asm!("clrex", "stxr {s:w}, wzr, [{p}]", p = in(reg) at, s = out(reg) s) };
            s
        });
        let want = if off <= 12 { (0, 1) } else { (libc::SIGBUS, at) };
        check!(h, got == want, "stxr w alone at granule +{off}: {got:x?} (want {want:x?})");
    }

    // Exercise the store-side alignment paths directly: armed `stxrh` across a
    // granule boundary (after `ldxrb` at +15) and `stxp` across a granule.
    h.group("store-alignment-paths");
    let at_15 = base as u64 + GRANULE as u64 + 15;
    let got = outcome(|| {
        let s: u64;
        // SAFETY: mapped, writable memory; a fault ends the child.
        unsafe { asm!("ldxrb wzr, [{p}]", "stxrh {s:w}, wzr, [{p}]", p = in(reg) at_15, s = out(reg) s) };
        s
    });
    check!(h, got == (libc::SIGBUS, at_15), "armed stxrh across granule at +15: {got:x?}");

    let at_9 = base as u64 + GRANULE as u64 + 9;
    let got = outcome(|| {
        let s: u64;
        // SAFETY: mapped, writable memory; a fault ends the child.
        unsafe { asm!("clrex", "stxp {s:w}, wzr, wzr, [{p}]", p = in(reg) at_9, s = out(reg) s) };
        s
    });
    check!(h, got == (libc::SIGBUS, at_9), "stxp w across granule at +9: {got:x?}");

    let at_8 = base as u64 + GRANULE as u64 + 8;
    let got = outcome(|| {
        let s: u64;
        // SAFETY: mapped, writable memory; a fault ends the child.
        unsafe { asm!("clrex", "stxp {s:w}, xzr, xzr, [{p}]", p = in(reg) at_8, s = out(reg) s) };
        s
    });
    check!(h, got == (libc::SIGBUS, at_8), "stxp x across granule at +8: {got:x?}");

    h.group("casp-unaligned");
    let at = base as u64 + 0x808;
    let got = outcome(|| {
        let mut old = 0u64;
        // SAFETY: mapped, writable memory; a fault ends the child.
        unsafe {
            asm!(".arch_extension lse", "casp x0, x1, x2, x3, [{p}]", p = in(reg) at,
                inout("x0") old, inout("x1") 0u64 => _, in("x2") 0u64, in("x3") 0u64);
        }
        old
    });
    check!(h, got == (libc::SIGBUS, at), "casp eight bytes off: {got:x?} (want SIGBUS at {at:#x})");

    h.group("a-byte-lock-in-the-last-byte");
    let last = base as u64 + PAGE as u64 - 1;
    let got = outcome(|| {
        let mut old: u64;
        let mut failed: u64;
        loop {
            // SAFETY: a mapped, writable byte.
            unsafe {
                asm!("ldaxrb {o:w}, [{p}]", "stxrb {s:w}, {n:w}, [{p}]",
                    p = in(reg) last, n = in(reg) 0x5au32, o = out(reg) old, s = out(reg) failed);
            }
            if failed == 0 {
                break;
            }
        }
        // SAFETY: the byte just written.
        old << 8 | u64::from(unsafe { (last as *const u8).read_volatile() })
    });
    let want = u64::from(byte(PAGE - 1)) << 8 | 0x5a;
    check!(h, got == (0, want), "ldaxrb/stxrb of the last byte: {got:x?} (want {want:#x})");

    std::process::exit(h.finish());
}
