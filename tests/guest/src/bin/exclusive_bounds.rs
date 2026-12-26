//! What a load-exclusive touches is its own bytes and no others.
//!
//! `LDXRB` of the last byte of a mapping is an ordinary thing to do -- a byte
//! lock at the end of a structure -- and the page after it may not be there.
//! The gadget checked for a page crossing as if every width were four bytes,
//! so the last three bytes of a page faulted when the next one was unmapped,
//! and an eight-byte load four bytes from the end read past the page it had
//! translated.
//!
//! Any unaligned exclusive (`addr % size != 0`, whether crossing a 16-byte
//! granule or unaligned inside one) is `SIGBUS` at the address it named:
//! ARMv8-A requires natural alignment for load/store-exclusive instructions
//! even with `FEAT_LSE2`. So is a sixteen-byte `CASP` that is not sixteen-byte
//! aligned, which was `SIGSEGV` at an address left over from some earlier fault.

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

    h.group("intra-granule-unaligned");
    for (name, width, f) in LOADS {
        if width == 1 {
            continue;
        }
        // Unaligned inside one 16-byte granule: +1 for 16-bit, +2 for 32-bit, +4 for 64-bit.
        let at = base as u64 + 0x800 + width as u64 / 2;
        let got = outcome(|| f(at));
        check!(h, got == (libc::SIGBUS, at), "{name} unaligned inside granule: {got:x?} (want SIGBUS at {at:#x})");
    }
    // Unaligned STXR without prior LDXR must also raise SIGBUS at `at`.
    let at_stxr = base as u64 + 0x802;
    let got_stxr = outcome(|| {
        let s: u64;
        // SAFETY: mapped writable memory; alignment fault ends the child.
        unsafe { asm!("stxr {s:w}, wzr, [{p}]", p = in(reg) at_stxr, s = out(reg) s) };
        s
    });
    check!(h, got_stxr == (libc::SIGBUS, at_stxr), "unaligned stxr probe: {got_stxr:x?} (want SIGBUS at {at_stxr:#x})");

    // Mixed-width LDXRB (arms monitor at odd address) followed by STXRH at the
    // same odd address must hit c_stxr_cas alignment check and raise SIGBUS.
    let at_odd = base as u64 + 0x801;
    let got_mixed = outcome(|| {
        let o: u64;
        let s: u64;
        // SAFETY: mapped writable memory; alignment fault ends the child.
        unsafe {
            asm!(
                "ldxrb {o:w}, [{p}]",
                "stxrh {s:w}, wzr, [{p}]",
                p = in(reg) at_odd,
                o = out(reg) o,
                s = out(reg) s,
            );
        }
        o | s
    });
    check!(h, got_mixed == (libc::SIGBUS, at_odd), "ldxrb+stxrh at odd addr: {got_mixed:x?} (want SIGBUS at {at_odd:#x})");

    // Intra-granule unaligned LDXP (32-bit pair at +4, 64-bit pair at +8) must raise SIGBUS.
    let at_ldxp32 = base as u64 + 0x804;
    let got_ldxp32 = outcome(|| {
        let (a, b): (u64, u64);
        // SAFETY: mapped writable memory; alignment fault ends the child.
        unsafe { asm!("ldxp {a:w}, {b:w}, [{p}]", p = in(reg) at_ldxp32, a = out(reg) a, b = out(reg) b) };
        a | b
    });
    check!(h, got_ldxp32 == (libc::SIGBUS, at_ldxp32), "unaligned ldxp32 at +4: {got_ldxp32:x?} (want SIGBUS at {at_ldxp32:#x})");

    let at_ldxp64 = base as u64 + 0x808;
    let got_ldxp64 = outcome(|| {
        let (a, b): (u64, u64);
        // SAFETY: mapped writable memory; alignment fault ends the child.
        unsafe { asm!("ldxp {a:x}, {b:x}, [{p}]", p = in(reg) at_ldxp64, a = out(reg) a, b = out(reg) b) };
        a | b
    });
    check!(h, got_ldxp64 == (libc::SIGBUS, at_ldxp64), "unaligned ldxp64 at +8: {got_ldxp64:x?} (want SIGBUS at {at_ldxp64:#x})");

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
