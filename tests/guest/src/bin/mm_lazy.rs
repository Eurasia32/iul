//! Reservations: an anonymous mapping large enough that this kernel records it
//! instead of mapping it is still a mapping.
//!
//! `MAP_NORESERVE` above 256 MB and `PROT_NONE` from 128 MB up are recorded as
//! a range and committed on the first touch. Everything a program can ask of a
//! mapping it can ask of one of those, and each check here is one that the
//! recording answered differently from Linux:
//!
//! - `MAP_FIXED` over existing pages replaces them, and over an earlier
//!   reservation takes its place;
//! - the address given with `MAP_FIXED`, or a free hint, is the address used;
//! - `mprotect` applies to pages nothing has touched;
//! - `MAP_SHARED` is shared across `fork`.
//!
//! And two that are about the page behind the guest's: a `PROT_NONE` page made
//! execute-only is a page a system call may be handed, and a store to the vDSO
//! is this process's own.
//!
//! Every answer is Linux's and the program passes on a real kernel.

use guest_tests::{Harness, check, sys};

const PAGE: usize = 4096;
const MB: usize = 1 << 20;
const RW: i32 = libc::PROT_READ | libc::PROT_WRITE;
const ANON: i32 = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
const LAZY: i32 = ANON | libc::MAP_NORESERVE;

fn map(at: usize, len: usize, prot: i32, flags: i32) -> usize {
    let p = unsafe { libc::mmap(at as *mut libc::c_void, len, prot, flags, -1, 0) };
    assert_ne!(p, libc::MAP_FAILED, "mmap({at:#x}, {len:#x}, {prot:#x}, {flags:#x}): {}", sys::errno());
    p as usize
}

fn unmap(at: usize, len: usize) {
    unsafe { libc::munmap(at as *mut libc::c_void, len) };
}

fn protect(at: usize, len: usize, prot: i32) -> i32 {
    unsafe { libc::mprotect(at as *mut libc::c_void, len, prot) }
}

fn load(at: usize) -> u8 {
    unsafe { std::ptr::read_volatile(at as *const u8) }
}

fn store(at: usize, v: u8) {
    unsafe { std::ptr::write_volatile(at as *mut u8, v) };
}

/// How a child that runs `f` ends: the signal that killed it, or 0.
fn ends(f: impl FnOnce()) -> i32 {
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed: {}", sys::errno());
    if pid == 0 {
        f();
        unsafe { libc::_exit(0) };
    }
    let mut st = 0;
    let got = unsafe { libc::waitpid(pid, &mut st, 0) };
    assert_eq!(got, pid, "waitpid({pid}): {}", sys::errno());
    if libc::WIFSIGNALED(st) {
        libc::WTERMSIG(st)
    } else if libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0 {
        0
    } else {
        -1
    }
}

/// A free range of `len` bytes, nothing mapped in it.
fn free_range(len: usize) -> usize {
    let at = map(0, len, libc::PROT_NONE, LAZY);
    unmap(at, len);
    at
}

fn replaces(h: &mut Harness) {
    h.group("map-fixed-replaces");
    for (name, len, flags) in [("PROT_NONE", 128 * MB, ANON), ("PROT_NONE|NORESERVE", 300 * MB, LAZY)] {
        let at = free_range(len);
        let old = at + 5 * PAGE;
        map(old, PAGE, RW, ANON | libc::MAP_FIXED);
        store(old, 0x5a);
        let got = map(at, len, libc::PROT_NONE, flags | libc::MAP_FIXED);
        check!(h, got == at, "{name}: placed at {got:#x}, asked for {at:#x}");
        let sig = ends(|| {
            load(old);
        });
        check!(h, sig == libc::SIGSEGV, "{name}: a load from the page it replaced ends with signal {sig}");
        check!(h, protect(old, PAGE, RW) == 0, "{name}: mprotect(RW) of that page");
        check!(h, load(old) == 0, "{name}: which then reads {:#x}, not what was there before", load(old));
        unmap(at, len);
    }

    let len = 300 * MB;
    let at = free_range(len);
    map(at, PAGE, RW, ANON | libc::MAP_FIXED);
    store(at, 0x5a);
    map(at, len, RW, LAZY | libc::MAP_FIXED);
    check!(h, load(at) == 0, "a writable reservation over a written page reads {:#x}", load(at));
    unmap(at, len);

    let at = map(0, 600 * MB, libc::PROT_NONE, LAZY);
    map(at, 300 * MB, RW, LAZY | libc::MAP_FIXED);
    let sig = ends(|| store(at + PAGE, 1));
    check!(h, sig == 0, "a store to the half of a PROT_NONE reservation mapped again RW: signal {sig}");
    let sig = ends(|| store(at + 300 * MB, 1));
    check!(h, sig == libc::SIGSEGV, "and to the half that was not: signal {sig}");
    unmap(at, 600 * MB);
}

fn placement(h: &mut Harness) {
    h.group("placement");
    // Aligned to nothing larger than a page.
    let len = 512 * MB;
    let want = 0x1000_1234_5000usize;
    for (name, extra) in [("MAP_FIXED", libc::MAP_FIXED), ("MAP_FIXED_NOREPLACE", libc::MAP_FIXED_NOREPLACE), ("a free hint", 0)] {
        let got = map(want, len, libc::PROT_NONE, LAZY | extra);
        check!(h, got == want, "{name} at {want:#x} is placed at {got:#x}");
        unmap(got, len);
    }
}

fn protection(h: &mut Harness) {
    h.group("mprotect-of-untouched-pages");
    let len = 300 * MB;
    let at = map(0, len, RW, LAZY);
    let guard = at + 8 * PAGE;
    check!(h, protect(guard, PAGE, libc::PROT_NONE) == 0, "mprotect(PROT_NONE): {}", sys::errno());
    let sig = ends(|| store(guard, 1));
    check!(h, sig == libc::SIGSEGV, "a store to the guard page ends with signal {sig}");
    let sig = ends(|| {
        load(guard);
    });
    check!(h, sig == libc::SIGSEGV, "a load from it with signal {sig}");
    store(guard - PAGE, 2);
    store(guard + PAGE, 3);
    check!(h, load(guard - PAGE) == 2 && load(guard + PAGE) == 3, "the pages either side take a store");
    check!(h, protect(guard, PAGE, RW) == 0, "mprotect back to RW");
    store(guard, 4);
    check!(h, load(guard) == 4, "and then it takes one too");
    unmap(at, len);
}

fn sharing(h: &mut Harness) {
    h.group("map-shared-across-fork");
    let shared = libc::MAP_SHARED | libc::MAP_ANONYMOUS;
    let len = 300 * MB;
    let at = map(0, len, RW, shared | libc::MAP_NORESERVE);
    let far = at + len - PAGE;
    ends(|| {
        store(at, 0x77);
        store(far, 0x78);
    });
    check!(h, load(at) == 0x77 && load(far) == 0x78,
        "a child's stores to pages the parent never touched: {:#x} {:#x}", load(at), load(far));
    unmap(at, len);

    // Reserved before the fork and opened after it, by each side for itself.
    let len = 128 * MB;
    let at = map(0, len, libc::PROT_NONE, shared);
    ends(|| {
        protect(at, PAGE, RW);
        store(at, 0x79);
    });
    protect(at, PAGE, RW);
    check!(h, load(at) == 0x79, "a PROT_NONE shared mapping opened on each side of a fork: {:#x}", load(at));
    unmap(at, len);
}

/// What the page's *contents* answer is the architecture's: an execute-only
/// page is readable to the kernel or it is not. That the call answers at all
/// is what is asked.
fn execute_only(h: &mut Harness) {
    h.group("prot-none-made-execute-only");
    let at = map(0, PAGE, libc::PROT_NONE, ANON);
    check!(h, protect(at, PAGE, libc::PROT_EXEC) == 0, "mprotect(PROT_EXEC): {}", sys::errno());
    let mut ends = [0i32; 2];
    unsafe { libc::pipe(ends.as_mut_ptr()) };
    let r = unsafe { libc::write(ends[1], at as *const libc::c_void, 1) };
    check!(h, r == 1 || (r == -1 && sys::errno() == libc::EFAULT), "write(2) from the page: {r} {}", sys::errno());
    unsafe { libc::close(ends[0]) };
    unsafe { libc::close(ends[1]) };
    unmap(at, PAGE);
}

/// `MADV_REMOVE` on private anonymous reservations is `EINVAL`, zero-length
/// `madvise` inside a reservation is a no-op, and a `MAP_SHARED | MAP_ANONYMOUS`
/// page overlaid with `MAP_FIXED` shadows the underlying reservation.
fn madv_remove_on_reservation(h: &mut Harness) {
    h.group("madv-remove-on-reservation");

    // 1. PROT_NONE reservation (>= 128 MB)
    let len_none = 256 * MB;
    let res = map(0, len_none, libc::PROT_NONE, LAZY);
    let rc = unsafe { libc::madvise(res as *mut libc::c_void, PAGE, libc::MADV_REMOVE) };
    check!(
        h,
        rc == -1 && sys::errno() == libc::EINVAL,
        "MADV_REMOVE on PROT_NONE private reservation: rc={rc} errno={}",
        sys::errno()
    );
    let rc_zero = unsafe { libc::madvise((res + PAGE) as *mut libc::c_void, 0, libc::MADV_REMOVE) };
    check!(
        h,
        rc_zero == 0,
        "zero-length MADV_REMOVE inside reservation: rc={rc_zero} errno={}",
        sys::errno()
    );
    // Overlaying a shared anonymous page with MAP_FIXED shadows the reservation.
    let overlay = map(
        res + PAGE,
        PAGE,
        RW,
        libc::MAP_SHARED | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
    );
    store(overlay, 0x5a);
    let rc_shared = unsafe { libc::madvise(overlay as *mut libc::c_void, PAGE, libc::MADV_REMOVE) };
    check!(
        h,
        rc_shared == 0 && load(overlay) == 0,
        "MADV_REMOVE on MAP_SHARED overlay over private reservation: rc={rc_shared} errno={} byte={:#x}",
        sys::errno(),
        load(overlay)
    );
    unmap(res, len_none);

    // 2. RW | MAP_NORESERVE reservation (> 256 MB)
    let len_rw = 300 * MB;
    let res_rw = map(0, len_rw, RW, LAZY);
    let rc_rw = unsafe { libc::madvise(res_rw as *mut libc::c_void, PAGE, libc::MADV_REMOVE) };
    check!(
        h,
        rc_rw == -1 && sys::errno() == libc::EINVAL,
        "MADV_REMOVE on RW MAP_NORESERVE private reservation: rc={rc_rw} errno={}",
        sys::errno()
    );
    unmap(res_rw, len_rw);
}

/// The vDSO's mapping, whose last byte is padding. The whole of it: Linux will
/// not split a special mapping, so an `mprotect` of part of it is `EINVAL`.
fn vdso_range() -> (usize, usize) {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let line = maps.lines().find(|l| l.ends_with("[vdso]")).expect("a [vdso] line in /proc/self/maps");
    let (lo, hi) = line.split_whitespace().next().unwrap().split_once('-').unwrap();
    (usize::from_str_radix(lo, 16).unwrap(), usize::from_str_radix(hi, 16).unwrap())
}

/// Every process maps one image. `mprotect(PROT_WRITE)` of it is allowed (a
/// kernel that seals its system mappings answers `EPERM`), and then a store
/// is a private copy: a program started afterwards has the image as it was.
fn vdso(h: &mut Harness) {
    h.group("a-store-to-the-vdso");
    let (start, end) = vdso_range();
    let tail = end - 1;
    let was = load(tail);
    if protect(start, end - start, RW) != 0 {
        check!(h, sys::errno() == libc::EPERM, "mprotect(RW) of the vdso: {}", sys::errno());
        return;
    }
    store(tail, !was);
    check!(h, load(tail) == !was, "the store is seen here: {:#x}", load(tail));
    let out = std::process::Command::new("/proc/self/exe").arg("vdso-tail").output();
    let theirs = out.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    check!(h, theirs.as_ref().is_ok_and(|t| *t == was.to_string()), "and not by a new program: {theirs:?}, {was}");
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("vdso-tail") {
        println!("{}", load(vdso_range().1 - 1));
        return;
    }
    let mut h = Harness::new();
    replaces(&mut h);
    placement(&mut h);
    protection(&mut h);
    sharing(&mut h);
    execute_only(&mut h);
    madv_remove_on_reservation(&mut h);
    vdso(&mut h);
    std::process::exit(h.finish());
}
