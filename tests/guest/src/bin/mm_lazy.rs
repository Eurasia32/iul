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
//! - `MAP_SHARED` is shared across `fork`;
//! - `madvise`, `mlock`, `mseal`, `mremap`, `msync`, `mincore` and a shared futex reach
//!   pages nothing has touched, and `/proc/self/maps` and `statm` count them.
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

fn advise(at: usize, len: usize, advice: i32) -> i32 {
    unsafe { libc::madvise(at as *mut libc::c_void, len, advice) }
}

/// The permissions of the line of `/proc/self/maps` that `at` is in.
fn listed(at: usize) -> Option<String> {
    listed_in(&std::fs::read_to_string("/proc/self/maps").unwrap_or_default(), at)
}

fn listed_in(maps: &str, at: usize) -> Option<String> {
    maps.lines().find_map(|line| {
        let (range, rest) = line.split_once(' ')?;
        let (lo, hi) = range.split_once('-')?;
        let range = usize::from_str_radix(lo, 16).ok()?..usize::from_str_radix(hi, 16).ok()?;
        range.contains(&at).then(|| rest[..4].to_string())
    })
}

/// The first field of `/proc/self/statm`, in pages.
fn total() -> usize {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    statm.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// Every call, of pages in the middle of a large mapping that nothing has touched.
fn untouched(h: &mut Harness) {
    h.group("calls-about-untouched-pages");
    const LEN: usize = 256 * MB + 2 * MB;
    const GUARD_INSTALL: i32 = 102;
    const GUARD_REMOVE: i32 = 103;
    for name in ["MAP_NORESERVE", "PROT_NONE, then opened"] {
        let was = total();
        let at = if name == "MAP_NORESERVE" {
            map(0, LEN, RW, LAZY)
        } else {
            let at = map(0, LEN, libc::PROT_NONE, ANON);
            check!(h, listed(at + LEN / 2).as_deref() == Some("---p"), "{name}: {:?} before that", listed(at + LEN / 2));
            check!(h, protect(at, LEN, RW) == 0, "{name}: mprotect of all of it");
            at
        };
        // A few pages of its own for each, none of them next to another's.
        let mut next = at + 5 * PAGE;
        let mut pages = || {
            next += MB;
            next
        };

        let p = pages();
        check!(h, listed(p).as_deref() == Some("rw-p"), "{name}: {:?} in /proc/self/maps", listed(p));
        let grown = total().wrapping_sub(was);
        check!(h, (LEN / PAGE..LEN / PAGE + 1024).contains(&grown), "{name}: statm's size is {grown} pages more");

        let p = pages();
        check!(h, advise(p, PAGE, libc::MADV_WIPEONFORK) == 0, "{name}: MADV_WIPEONFORK: {}", sys::errno());
        store(p, 0x5a);
        let sig = ends(|| {
            if load(p) != 0 {
                unsafe { libc::abort() }
            }
        });
        check!(h, sig == 0, "{name}: a child reads zero there: signal {sig}");

        let p = pages();
        check!(h, advise(p, PAGE, libc::MADV_DONTFORK) == 0, "{name}: MADV_DONTFORK: {}", sys::errno());
        store(p, 0x5a);
        let sig = ends(|| {
            load(p);
        });
        check!(h, sig == libc::SIGSEGV, "{name}: a child has nothing there: signal {sig}");

        let p = pages();
        // Linux 6.13.
        if advise(p, PAGE, GUARD_INSTALL) == 0 {
            let sig = ends(|| {
                load(p);
            });
            check!(h, sig == libc::SIGSEGV, "{name}: a load from a guard: signal {sig}");
            check!(h, load(p + PAGE) == 0, "{name}: and from the page behind it");
            check!(h, advise(p, PAGE, GUARD_REMOVE) == 0 && load(p) == 0, "{name}: and from it, removed");
        } else {
            check!(h, sys::errno() == libc::EINVAL, "{name}: MADV_GUARD_INSTALL: {}", sys::errno());
        }

        let p = pages();
        check!(h, unsafe { libc::mlock(p as *const libc::c_void, 2 * PAGE) } == 0, "{name}: mlock: {}", sys::errno());
        let r = advise(p, PAGE, libc::MADV_DONTNEED);
        check!(h, r == -1 && sys::errno() == libc::EINVAL, "{name}: MADV_DONTNEED of locked pages: {r} {}", sys::errno());
        check!(h, unsafe { libc::munlock(p as *const libc::c_void, 2 * PAGE) } == 0, "{name}: munlock: {}", sys::errno());
        check!(h, advise(p, PAGE, libc::MADV_DONTNEED) == 0, "{name}: and unlocked: {}", sys::errno());

        let p = pages();
        let r = unsafe { libc::msync(p as *mut libc::c_void, 2 * PAGE, libc::MS_SYNC) };
        check!(h, r == 0, "{name}: msync: {r} {}", sys::errno());

        let p = pages();
        let mut there = [0xffu8; 2];
        let r = unsafe { libc::mincore(p as *mut libc::c_void, 2 * PAGE, there.as_mut_ptr().cast()) };
        check!(
            h,
            r == 0 && there[0] & 1 == 0 && there[1] & 1 == 0,
            "{name}: mincore: {r} {there:?} {}",
            sys::errno()
        );

        let p = pages();
        let r = unsafe { libc::syscall(libc::SYS_futex, p, libc::FUTEX_WAKE, 1) };
        check!(h, r == 0, "{name}: a wake of a futex that is not FUTEX_PRIVATE: {r} {}", sys::errno());

        // One page of them written, and moved with the rest.
        let p = pages();
        store(p + 70 * PAGE, 0x5a);
        let to = free_range(MB);
        let how = libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED;
        let r = unsafe { libc::mremap(p as *mut libc::c_void, 200 * PAGE, 200 * PAGE, how, to) };
        check!(h, r as usize == to, "{name}: mremap to {to:#x}: {r:?} {}", sys::errno());
        if r as usize == to {
            check!(h, load(to + 70 * PAGE) == 0x5a, "{name}: what was written is where it went");
            let sig = ends(|| store(to + 199 * PAGE, 1));
            check!(h, sig == 0, "{name}: and so is a page that was not: signal {sig}");
            let sig = ends(|| {
                load(p + 199 * PAGE);
            });
            check!(h, sig == libc::SIGSEGV, "{name}: which is not where it was: signal {sig}");
            // Into the space behind it, and a page that was never there to move.
            let r = unsafe { libc::mremap(to as *mut libc::c_void, 200 * PAGE, 220 * PAGE, 0) };
            check!(h, r as usize == to, "{name}: and grown there: {r:?} {}", sys::errno());
            let sig = ends(|| store(to + 219 * PAGE, 1));
            check!(h, sig == 0, "{name}: a store to the last of it: signal {sig}");
            unmap(to, 220 * PAGE);
        }

        // PR_SET_MDWE, Linux 6.3, which is for good.
        let p = pages();
        let sig = ends(|| {
            let set = unsafe { libc::prctl(65, 1, 0, 0, 0) };
            let set_err = sys::errno();
            if set == 0 {
                let refused = protect(p, PAGE, RW | libc::PROT_EXEC) == -1 && sys::errno() == libc::EACCES;
                if !refused {
                    unsafe { libc::abort() }
                }
            } else if set_err != libc::EINVAL {
                unsafe { libc::abort() }
            }
        });
        check!(h, sig == 0, "{name}: made executable under MDWE: signal {sig}");

        // For good, so it is the last: Linux 6.10.
        let p = pages();
        if unsafe { libc::syscall(462, p, PAGE, 0) } == 0 {
            let r = unsafe { libc::munmap(p as *mut libc::c_void, PAGE) };
            check!(h, r == -1 && sys::errno() == libc::EPERM, "{name}: munmap of a sealed page: {r} {}", sys::errno());
            unmap(at, p - at);
            unmap(p + PAGE, at + LEN - p - PAGE);
        } else {
            check!(h, sys::errno() == libc::ENOSYS, "{name}: mseal: {}", sys::errno());
            unmap(at, LEN);
        }
    }
}

/// Room is found beside a reservation that `mprotect` has cut into pieces, however often.
fn room(h: &mut Harness) {
    h.group("room-beside-a-reservation-in-pieces");
    let at = map(0, 512 * MB, RW, LAZY);
    for i in 0..64 {
        check!(h, protect(at + 2 * i * MB, MB, libc::PROT_READ) == 0, "mprotect of piece {i}");
    }
    let mut refused = 0;
    for _ in 0..1000 {
        let p = unsafe { libc::mmap(std::ptr::null_mut(), PAGE, RW, ANON, -1, 0) };
        if p == libc::MAP_FAILED {
            refused += 1;
        } else {
            unmap(p as usize, PAGE);
        }
    }
    check!(h, refused == 0, "{refused} of 1000 one-page mappings were refused: {}", sys::errno());
    unmap(at, 512 * MB);

    // And for something large, one after another.
    let mut refused = 0;
    for _ in 0..1000 {
        let p = unsafe { libc::mmap(std::ptr::null_mut(), 128 * MB, libc::PROT_NONE, ANON, -1, 0) };
        if p == libc::MAP_FAILED {
            refused += 1;
        } else {
            protect(p as usize, PAGE, RW);
            store(p as usize, 1);
            unmap(p as usize, 128 * MB);
        }
    }
    check!(h, refused == 0, "{refused} of 1000 mappings of 128 MB were refused: {}", sys::errno());

    // A move of what is not there leaves the destination as it was.
    // In this order, or the destination is where the other was.
    let to = map(0, MB, RW, ANON);
    let gone = free_range(MB);
    store(to, 0x5a);
    let r = unsafe { libc::mremap(gone as *mut libc::c_void, MB, MB, libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED, to) };
    check!(h, r == libc::MAP_FAILED && sys::errno() == libc::EFAULT, "mremap of nothing: {r:?} {}", sys::errno());
    let sig = ends(|| {
        load(to);
    });
    check!(h, sig == 0 && load(to) == 0x5a, "where it would have gone: signal {sig}");
    unmap(to, MB);
}

/// A stack grows into what is free below it, and not into another mapping.
fn below_the_stack(h: &mut Harness) {
    h.group("a-reservation-below-the-stack");
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let line = maps.lines().find(|l| l.ends_with("[stack]")).expect("a [stack] line in /proc/self/maps");
    let bottom = usize::from_str_radix(line.split_once('-').unwrap().0, 16).unwrap();
    // Within RLIMIT_STACK of the top, and behind the gap Linux keeps.
    let len = 132 * MB;
    let at = bottom - 2 * MB - len;
    let got = map(at, len, libc::PROT_NONE, ANON | libc::MAP_FIXED_NOREPLACE);
    check!(h, got == at, "placed at {got:#x}, asked for {at:#x}");
    let last = at + len - PAGE;
    let sig = ends(|| {
        load(last);
    });
    check!(h, sig == libc::SIGSEGV, "a load from the last page of it ends with signal {sig}");
    check!(h, protect(last, PAGE, libc::PROT_READ) == 0 && load(last) == 0, "and is answered once it may be read");
    let sig = ends(|| store(last, 1));
    check!(h, sig == libc::SIGSEGV, "a store with signal {sig}");
    unmap(at, len);
}

/// `/proc/self/maps` says where nothing is mapped, also between two mappings alike.
fn holes(h: &mut Harness) {
    h.group("a-hole-is-not-listed");
    // From here to where the rest is unmapped nothing is allocated: the hole is as good a
    // place for that as any, and it was the kernel's choice under one of two layouts.
    let mut buf = vec![0; 1 << 16];
    let at = map(0, 16 * MB, RW, ANON);
    let hole = at.next_multiple_of(4 * MB) + 4 * MB;
    unmap(hole, 4 * MB);
    let fd = unsafe { libc::open(c"/proc/self/maps".as_ptr(), libc::O_RDONLY) };
    let mut len = 0;
    while let n @ 1.. = sys::read(fd, &mut buf[len..]) {
        len += n as usize;
    }
    sys::close(fd);
    unmap(at, hole - at);
    unmap(hole + 4 * MB, at + 16 * MB - (hole + 4 * MB));
    let maps = String::from_utf8_lossy(&buf[..len]);
    let said = [hole - PAGE, hole, hole + 4 * MB - PAGE, hole + 4 * MB].map(|at| listed_in(&maps, at));
    let said = said.each_ref().map(|s| s.as_deref());
    check!(h, said == [Some("rw-p"), None, None, Some("rw-p")], "before it, in it twice, and after it: {said:?}");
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
    untouched(&mut h);
    holes(&mut h);
    below_the_stack(&mut h);
    room(&mut h);
    execute_only(&mut h);
    madv_remove_on_reservation(&mut h);
    vdso(&mut h);
    std::process::exit(h.finish());
}
