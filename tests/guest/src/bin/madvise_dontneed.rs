//! What `MADV_DONTNEED` leaves behind.
//!
//! - A private anonymous page reads zero afterwards **whatever its protection
//!   is**: allocators take a block's permissions away and then discard it, or
//!   discard it while it is read-only, and give it out again as fresh memory.
//! - A range with a hole in it is `ENOMEM`, and every mapped page of it has
//!   been discarded all the same; a VMA that refuses (a locked one, `EINVAL`)
//!   stops the walk there.
//! - After a `fork`, one side's discard is its own, and it is a discard
//!   whatever the other side is doing with the pages.
//! - The pages beside the range keep their bytes, including those a larger
//!   host page puts in the same page, and including while another thread is
//!   writing them.
//!
//! Every answer is Linux's and the program passes on a real kernel.

use guest_tests::{Harness, check, check_fails, sys};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const PAGE: usize = 4096;
const RW: i32 = libc::PROT_READ | libc::PROT_WRITE;

fn map(pages: usize) -> usize {
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
    let p = unsafe { libc::mmap(std::ptr::null_mut(), pages * PAGE, RW, flags, -1, 0) };
    assert_ne!(p, libc::MAP_FAILED, "mmap: {}", sys::errno());
    p as usize
}

/// `pages` pages, page `i` filled with `i + 1`.
fn filled(pages: usize) -> usize {
    let p = map(pages);
    for i in 0..pages {
        unsafe { std::ptr::write_bytes((p + i * PAGE) as *mut u8, i as u8 + 1, PAGE) };
    }
    p
}

fn unmap(p: usize, pages: usize) {
    unsafe { libc::munmap(p as *mut libc::c_void, pages * PAGE) };
}

fn protect(p: usize, pages: usize, prot: i32) {
    assert_eq!(unsafe { libc::mprotect(p as *mut libc::c_void, pages * PAGE, prot) }, 0);
}

fn dontneed(p: usize, pages: usize) -> i32 {
    unsafe { libc::madvise(p as *mut libc::c_void, pages * PAGE, libc::MADV_DONTNEED) }
}

/// Every byte of page `i` is `v`.
fn holds(p: usize, i: usize, v: u8) -> bool {
    let page = unsafe { std::slice::from_raw_parts((p + i * PAGE) as *const u8, PAGE) };
    page.iter().all(|&b| b == v)
}

fn first(p: usize, i: usize) -> u8 {
    unsafe { std::ptr::read_volatile((p + i * PAGE) as *const u8) }
}

fn protections(h: &mut Harness) {
    h.group("whatever-the-protection");
    for (name, prot) in [("PROT_NONE", libc::PROT_NONE), ("PROT_READ", libc::PROT_READ), ("RW", RW)] {
        let p = filled(8);
        protect(p, 8, prot);
        let r = dontneed(p + PAGE, 6);
        check!(h, r == 0, "{name}: madvise answers {r} {}", sys::errno());
        protect(p, 8, RW);
        check!(h, (1..7).all(|i| holds(p, i, 0)), "{name}: the discarded pages read {:#x}", first(p, 1));
        check!(h, holds(p, 0, 1) && holds(p, 7, 8), "{name}: the page either side keeps its bytes");
        unsafe { std::ptr::write_volatile((p + 2 * PAGE) as *mut u8, 0x42) };
        check!(h, first(p, 2) == 0x42, "{name}: and a discarded page takes a store");
        unmap(p, 8);
    }
}

fn holes(h: &mut Harness) {
    h.group("a-range-with-a-hole");
    let p = filled(3);
    unmap(p + PAGE, 1);
    check_fails!(h, dontneed(p, 3), libc::ENOMEM, "DONTNEED across an unmapped page");
    check!(h, holds(p, 0, 0), "the page before the hole was discarded: {:#x}", first(p, 0));
    check!(h, holds(p, 2, 0), "and the one after it: {:#x}", first(p, 2));
    unmap(p, 3);

    h.group("a-range-with-a-locked-page");
    let p = filled(3);
    if unsafe { libc::mlock((p + PAGE) as *const libc::c_void, PAGE) } == 0 {
        check_fails!(h, dontneed(p, 3), libc::EINVAL, "DONTNEED across a locked page");
        check!(h, holds(p, 0, 0), "the page before it was discarded: {:#x}", first(p, 0));
        check!(h, holds(p, 1, 2) && holds(p, 2, 3), "the locked one and the one after it were not");
    }
    unmap(p, 3);
}

/// A child that checks `f` and says so with its exit status.
fn child(f: impl FnOnce() -> bool) -> libc::pid_t {
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed: {}", sys::errno());
    if pid == 0 {
        let ok = f();
        unsafe { libc::_exit(i32::from(!ok)) };
    }
    pid
}

fn passed(pid: libc::pid_t) -> bool {
    let mut st = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
    libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0
}

fn after_fork(h: &mut Harness) {
    h.group("after-a-fork");
    let mut go = [0i32; 2];
    unsafe { libc::pipe(go.as_mut_ptr()) };
    let p = filled(8);
    let pid = child(|| {
        // The parent has discarded its copy by the time this is written.
        let mut b = 0u8;
        unsafe { libc::read(go[0], (&raw mut b).cast(), 1) };
        (0..8).all(|i| holds(p, i, i as u8 + 1))
    });
    dontneed(p, 8);
    check!(h, (0..8).all(|i| holds(p, i, 0)), "the parent's discard reads zero in the parent");
    unsafe { libc::write(go[1], c"x".as_ptr().cast(), 1) };
    check!(h, passed(pid), "and nothing of it is seen in the child");
    unmap(p, 8);

    let p = filled(8);
    let pid = child(|| dontneed(p, 8) == 0 && (0..8).all(|i| holds(p, i, 0)));
    check!(h, passed(pid), "the child's discard reads zero in the child");
    check!(h, (0..8).all(|i| holds(p, i, i as u8 + 1)), "and nothing of it is seen in the parent");
    // The child is gone, so these pages are the parent's alone again.
    dontneed(p, 4);
    check!(h, (0..4).all(|i| holds(p, i, 0)) && (4..8).all(|i| holds(p, i, i as u8 + 1)),
        "a discard once the child has gone takes its range and no more");
    unmap(p, 8);
    unsafe { libc::close(go[0]) };
    unsafe { libc::close(go[1]) };
}

/// A discard while a child that shares the pages is on its way out, which is
/// what a shell's `$(...)` or a `make` is to an allocator in another thread.
/// The child lets go of them one after another while the parent goes over the
/// same pages, so for each there is a moment that it is shared before and the
/// parent's alone after.
fn beside_an_exiting_child(h: &mut Harness) {
    h.group("beside-an-exiting-child");
    const PAGES: usize = 1024;
    let shared = unsafe { libc::mmap(std::ptr::null_mut(), PAGE, RW, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0) };
    assert_ne!(shared, libc::MAP_FAILED, "mmap: {}", sys::errno());
    let gone = unsafe { &*shared.cast::<AtomicU64>() };
    let p = map(PAGES);
    let until = Instant::now() + Duration::from_secs(2);
    let (mut rounds, mut kept) = (0u32, 0);
    while kept == 0 && Instant::now() < until {
        (0..PAGES).for_each(|i| unsafe { std::ptr::write_volatile((p + i * PAGE) as *mut u8, 0xdd) });
        gone.store(0, Ordering::Relaxed);
        let pid = child(|| {
            gone.store(1, Ordering::Release);
            true
        });
        while gone.load(Ordering::Acquire) == 0 {
            std::hint::spin_loop();
        }
        // From the store to the pages being let go of is the child's way out,
        // which is not the same length twice.
        (0..rounds % 16 * 500).for_each(|_| std::hint::spin_loop());
        dontneed(p, PAGES);
        kept = (0..PAGES).filter(|&i| first(p, i) != 0).count();
        passed(pid);
        rounds += 1;
    }
    check!(h, kept == 0, "round {rounds}: {kept} of {PAGES} discarded pages kept what they held");
    unmap(p, PAGES);
    unmap(shared as usize, 1);
}

/// The line of `/proc/self/maps` that `at` is in, into `out`. Allocates
/// nothing; see [`heap`].
fn region(at: usize, out: &mut [u8]) {
    let mut text = [0u8; 1 << 16];
    let mut len = 0;
    unsafe {
        let fd = libc::open(c"/proc/self/maps".as_ptr(), libc::O_RDONLY);
        while len < text.len() {
            let n = libc::read(fd, text[len..].as_mut_ptr().cast(), text.len() - len);
            if n <= 0 {
                break;
            }
            len += n as usize;
        }
        libc::close(fd);
    }
    let holds_it = |line: &str| -> Option<bool> {
        let (lo, hi) = line.split(' ').next()?.split_once('-')?;
        let addr = |s| usize::from_str_radix(s, 16).ok();
        Some((addr(lo)?..addr(hi)?).contains(&at))
    };
    let lines = std::str::from_utf8(&text[..len]).unwrap_or("").lines();
    let line = lines.rev().find(|l| holds_it(l) == Some(true)).unwrap_or("no line");
    let n = line.len().min(out.len());
    out[..n].copy_from_slice(&line.as_bytes()[..n]);
}

/// The program break's first page, copied by a store while a child shares it
/// and then discarded while another does: still the heap, and still named.
///
/// In a process of its own, which allocates nothing. The break is malloc's to
/// move: musl's takes a page of it at the first allocation, wherever in this
/// program that happens to be, and putting the break back where it was took
/// that page away again. The program then died in the next `malloc`, which was
/// the one that printed the result.
fn heap(h: &mut Harness) {
    h.group("the-heaps-first-page");
    const STEPS: [&str; 3] = ["a new page of it", "one stored to with a child sharing it", "one discarded with a child sharing it"];
    const LINE: usize = 256;
    let flags = libc::MAP_SHARED | libc::MAP_ANONYMOUS;
    let seen = unsafe { libc::mmap(std::ptr::null_mut(), PAGE, RW, flags, -1, 0) }.cast::<[u8; LINE]>();
    assert_ne!(seen.cast(), libc::MAP_FAILED, "mmap: {}", sys::errno());
    let note = |step: usize, at: usize| region(at, unsafe { &mut *seen.add(step) });
    let pid = child(|| {
        let brk = |to: usize| unsafe { libc::syscall(libc::SYS_brk, to) } as usize;
        let start = brk(0).next_multiple_of(PAGE);
        if brk(start + 8 * PAGE) != start + 8 * PAGE {
            return false;
        }
        unsafe { std::ptr::write_bytes(start as *mut u8, 1, 8 * PAGE) };
        note(0, start);
        let mut discarded = false;
        for step in 1..STEPS.len() {
            let other = child(|| {
                unsafe { libc::pause() };
                true
            });
            match step {
                1 => unsafe { std::ptr::write_volatile(start as *mut u8, 2) },
                _ => discarded = dontneed(start, 8) == 0,
            }
            note(step, start);
            unsafe { libc::kill(other, libc::SIGKILL) };
            passed(other);
        }
        discarded && (0..8).all(|i| holds(start, i, 0))
    });
    check!(h, passed(pid), "the break grows, and what is discarded of it reads zero");
    for (step, what) in STEPS.iter().enumerate() {
        let line = unsafe { &*seen.add(step) };
        let line = String::from_utf8_lossy(line);
        let line = line.trim_end_matches('\0');
        check!(h, line.ends_with("[heap]"), "{what} is in [heap]: {line}");
    }
    unmap(seen as usize, 1);
}

/// A counter in the page before the range, stepped by another thread for as
/// long as the discards run: it must never go back.
fn neighbours(h: &mut Harness) {
    h.group("beside-a-writer");
    let p = map(4);
    let counter = unsafe { &*(p as *const AtomicU64) };
    let stop = AtomicBool::new(false);
    let lost = AtomicU64::new(0);
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                if counter.load(Ordering::Relaxed) != n {
                    lost.fetch_add(1, Ordering::Relaxed);
                }
                n += 1;
                counter.store(n, Ordering::Relaxed);
            }
        });
        for _ in 0..20_000 {
            dontneed(p + PAGE, 3);
        }
        stop.store(true, Ordering::Relaxed);
    });
    let lost = lost.load(Ordering::Relaxed);
    check!(h, lost == 0, "{lost} stores beside the discarded range were lost");
    unmap(p, 4);
}

fn populate(h: &mut Harness) {
    h.group("populate-a-reservation");
    let len = 300 << 20;
    let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
    let p = unsafe { libc::mmap(std::ptr::null_mut(), len, RW, flags, -1, 0) };
    const POPULATE_WRITE: i32 = 23;
    let r = unsafe { libc::madvise(p, 4 * PAGE, POPULATE_WRITE) };
    check!(h, r == 0, "MADV_POPULATE_WRITE of a writable MAP_NORESERVE mapping: {r} {}", sys::errno());
    unsafe { libc::munmap(p, len) };
}

fn main() {
    let mut h = Harness::new();
    protections(&mut h);
    holes(&mut h);
    after_fork(&mut h);
    beside_an_exiting_child(&mut h);
    heap(&mut h);
    neighbours(&mut h);
    populate(&mut h);
    std::process::exit(h.finish());
}
