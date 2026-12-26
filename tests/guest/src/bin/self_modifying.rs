//! Code that rewrites itself, which is what the W^X machinery exists for.
//!
//! The interpreter compiles a guest page into an array of gadget pointers and
//! marks the page `P_CODE`. A later store to that page has to invalidate what
//! was compiled from it and clear the mark, or the next call runs the old
//! code. The mark lives in `pt_entry->flags`, which is set and cleared by
//! threads holding only the address-space *read* lock — so it is the field a
//! lost read-modify-write costs the most.
//!
//! Each round writes a different constant-returning function into the same
//! page and calls it. The compiled block from the previous round is still in
//! the cache, so a round that returns the previous round's value is the
//! failure: the invalidation did not happen.
//!
//! Also runs it from several threads at once on separate pages, because the
//! mark is per page and cleared while other threads are reading and setting
//! marks of their own.
//!
//! A store is not the only thing that has to invalidate. The groups after those
//! two reach the patched word without a call in between, or write it where the
//! interpreter cannot see the store:
//!
//! - `patch-*`: the code that patches is on the same page as what it patches
//!   and runs into it -- by falling through, by a branch, by returning from a
//!   call. Both were compiled, and the branch chained, before the patch.
//! - `alias`: the store goes through a second mapping of the same memory, as a
//!   runtime that keeps its code W^X does, so `IC IVAU` on the executable
//!   address is the only notice there is.
//! - `neighbours`: another thread keeps compiling code from the page while it
//!   is being patched.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use guest_tests::{Harness, check};

const PAGE: usize = 4096;

/// `mov w0, #imm; ret`, aarch64, little-endian.
///
/// MOVZ w0, #imm16 is 0x52800000 | (imm << 5); RET is 0xd65f03c0.
fn returns(imm: u16) -> [u32; 2] {
    [0x5280_0000 | ((imm as u32) << 5), 0xd65f_03c0]
}

/// One page, mapped rwx, that can be rewritten and called.
struct CodePage(*mut libc::c_void);

impl CodePage {
    fn new() -> Option<CodePage> {
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                PAGE,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            None
        } else {
            Some(CodePage(p))
        }
    }

    fn write(&self, code: [u32; 2]) {
        unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), self.0.cast::<u32>(), 2) };
        // The instruction cache has to be told, on any real aarch64 and here
        // too: this is the barrier a JIT emits, and leaving it out would be
        // testing the emulator against a program that is already wrong.
        unsafe {
            std::arch::asm!(
                "dc cvau, {p}",
                "dsb ish",
                "ic ivau, {p}",
                "dsb ish",
                "isb",
                p = in(reg) self.0,
            );
        }
    }

    fn call(&self) -> u32 {
        let f: extern "C" fn() -> u32 = unsafe { std::mem::transmute(self.0) };
        f()
    }
}

impl Drop for CodePage {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.0, PAGE) };
    }
}

// SAFETY: each thread gets its own page; nothing is shared.
unsafe impl Send for CodePage {}

fn main() {
    let rounds: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let mut h = Harness::new();

    h.group("rewrite");
    match CodePage::new() {
        None => check!(h, false, "mapping a page rwx"),
        Some(page) => {
            let mut wrong = 0;
            for i in 1..=rounds {
                page.write(returns(i));
                let got = page.call();
                if got != i as u32 {
                    wrong += 1;
                    if wrong <= 3 {
                        println!("  round {i}: called it and got {got}");
                    }
                }
            }
            check!(
                h,
                wrong == 0,
                "{rounds} rewrites of one page each ran the code just written ({wrong} did not)"
            );
        }
    }

    h.group("rewrite-threaded");
    let wrong = Arc::new(AtomicU64::new(0));
    let made = Arc::new(AtomicU64::new(0));
    let threads: Vec<_> = (0..4u16)
        .map(|t| {
            let wrong = wrong.clone();
            let made = made.clone();
            std::thread::spawn(move || {
                let Some(page) = CodePage::new() else { return };
                made.fetch_add(1, Ordering::Relaxed);
                for i in 1..=rounds {
                    // A value each thread can be told apart by, so a page that
                    // ran another thread's code would show as its number.
                    let v = i.wrapping_mul(4).wrapping_add(t);
                    page.write(returns(v));
                    if page.call() != v as u32 {
                        wrong.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();
    for t in threads {
        let _ = t.join();
    }
    check!(
        h,
        made.load(Ordering::Relaxed) == 4,
        "four threads each got a page"
    );
    check!(
        h,
        wrong.load(Ordering::Relaxed) == 0,
        "and every rewrite ran what was written ({} did not)",
        wrong.load(Ordering::Relaxed)
    );

    patch_in_place(&mut h);
    patch_through_an_alias(&mut h);
    patch_beside_a_running_neighbour(&mut h, u32::from(rounds) * 16);

    std::process::exit(h.finish());
}

/// `str w1, [x0]` and what publishes it: clean, invalidate, synchronise. The
/// word at `x0` is the new instruction from here on, on this thread.
const PATCH: [u32; 6] = [
    0xb900_0001, // str w1, [x0]
    0xd50b_7b20, // dc cvau, x0
    0xd503_3b9f, // dsb ish
    0xd50b_7520, // ic ivau, x0
    0xd503_3b9f, // dsb ish
    0xd503_3fdf, // isb
];
const NOP: u32 = 0xd503_201f;
const RET: u32 = 0xd65f_03c0;

/// `mov w0, #imm`.
fn movz(imm: u32) -> u32 {
    0x5280_0000 | (imm << 5)
}

/// `n` pages, readable, writable and executable.
fn rwx(n: usize) -> *mut u32 {
    // SAFETY: fresh anonymous memory.
    let p = unsafe {
        libc::mmap(std::ptr::null_mut(), n * PAGE,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
    };
    assert!(p != libc::MAP_FAILED, "mapping {n} pages rwx");
    p.cast()
}

/// Clean `len` bytes at `data` and invalidate them where they are executed.
///
/// # Safety
/// Both ranges are mapped.
unsafe fn publish(data: *const u32, exec: *const u32, len: usize) {
    for off in (0..len).step_by(64) {
        // SAFETY: the caller's contract; neither instruction writes memory.
        unsafe {
            std::arch::asm!("dc cvau, {d}", "dsb ish", "ic ivau, {x}",
                d = in(reg) data.byte_add(off), x = in(reg) exec.byte_add(off));
        }
    }
    // SAFETY: barriers.
    unsafe { std::arch::asm!("dsb ish", "isb") };
}

/// Write `words` at `at` and make them executable.
///
/// # Safety
/// `at` is writable, executable memory with room for them.
unsafe fn emit(at: *mut u32, words: &[u32]) {
    // SAFETY: the caller's contract.
    unsafe {
        std::ptr::copy_nonoverlapping(words.as_ptr(), at, words.len());
        publish(at, at, size_of_val(words) + 63);
    }
}

type Patcher = extern "C" fn(*mut u32, u32, u64) -> u32;

/// Call `code` with a harmless target first, so that everything it runs is
/// compiled and chained, then have it patch `target`; answer how many of four
/// rounds ran something other than what had just been written.
fn stale_rounds(code: *mut u32, target: *mut u32) -> u32 {
    let mut elsewhere = 0u32;
    // SAFETY: the code `patch_in_place` emitted.
    let f: Patcher = unsafe { std::mem::transmute(code) };
    let mut wrong = 0;
    for k in 2..6 {
        f(&mut elsewhere, 0, 0);
        wrong += u32::from(f(target, movz(k), 0) != k);
    }
    wrong
}

/// The word that patches and the word patched, in one page and in one path.
fn patch_in_place(h: &mut Harness) {
    /// How many copies of each shape: which of two blocks is retired first
    /// depended on where the allocator put them.
    const COPIES: usize = 16;

    h.group("patch-then-fall-through");
    let page = rwx(1);
    let mut wrong = 0;
    for i in 0..COPIES {
        // SAFETY: 64 words a copy, sixteen copies to the page.
        unsafe {
            let code = page.add(i * 64);
            emit(code, &[&PATCH[..], &[movz(1), RET]].concat());
            wrong += stale_rounds(code, code.add(6));
        }
    }
    check!(h, wrong == 0, "the instruction after the ISB is the new one ({wrong} rounds were not)");

    h.group("patch-then-branch");
    for target_first in [false, true] {
        let page = rwx(1);
        let mut wrong = 0;
        for i in 0..COPIES {
            // The patched block padded to different lengths, so that the two
            // blocks are not always allocated the same way round.
            let pad = vec![NOP; i % 8 * 3];
            // SAFETY: as above.
            unsafe {
                let code = page.add(i * 64);
                // cbz x2, +8; brk #0; <target>
                emit(code, &[&PATCH[..], &[0xb400_0042, 0xd420_0000, movz(1)], &pad, &[RET]].concat());
                let target = code.add(8);
                if target_first {
                    let f: extern "C" fn() -> u32 = std::mem::transmute(target);
                    f();
                }
                wrong += stale_rounds(code, target);
            }
        }
        check!(h, wrong == 0,
            "a branch to the patched block runs the new code, target compiled first: {target_first} ({wrong} rounds did not)");
    }

    h.group("patch-the-return-site");
    // `f` calls a leaf on another page, which patches the instruction `f`
    // returns to.
    let (page, leaf) = (rwx(1), rwx(1));
    let mut wrong = 0;
    // SAFETY: as above; the pages are within a `BL` of each other or the
    // assertion says so.
    unsafe {
        emit(leaf, &[&PATCH[..], &[RET]].concat());
        for i in 0..COPIES {
            let code = page.add(i * 64);
            let offset = leaf.offset_from(code.add(1));
            assert!(offset.abs() < 1 << 25, "the leaf is out of a BL's range");
            // mov x5, x30; bl leaf; <target>; mov x30, x5; ret
            let bl = 0x9400_0000 | (offset as u32 & 0x03ff_ffff);
            emit(code, &[0xaa1e_03e5, bl, movz(1), 0xaa05_03fe, RET]);
            wrong += stale_rounds(code, code.add(2));
        }
    }
    check!(h, wrong == 0, "a return to the patched instruction runs the new one ({wrong} rounds did not)");
}

/// The store goes through a writable mapping and the code runs from an
/// executable one: `IC IVAU` names the second, and nothing else does.
fn patch_through_an_alias(h: &mut Harness) {
    h.group("alias");
    // SAFETY: a fresh memfd and two shared mappings of it.
    let (rw, rx) = unsafe {
        let fd = libc::syscall(libc::SYS_memfd_create, c"code".as_ptr(), 0) as i32;
        assert!(fd >= 0 && libc::ftruncate(fd, PAGE as i64) == 0, "a one-page memfd");
        let map = |prot| libc::mmap(std::ptr::null_mut(), PAGE, prot, libc::MAP_SHARED, fd, 0);
        let (rw, rx) = (map(libc::PROT_READ | libc::PROT_WRITE), map(libc::PROT_READ | libc::PROT_EXEC));
        libc::close(fd);
        (rw, rx)
    };
    if rw == libc::MAP_FAILED || rx == libc::MAP_FAILED {
        check!(h, false, "two mappings of one memfd, one of them executable");
        return;
    }
    let (rw, rx) = (rw.cast::<u32>(), rx.cast::<u32>());
    // SAFETY: the executable mapping, which holds a function from round one on.
    let f: extern "C" fn() -> u32 = unsafe { std::mem::transmute(rx) };
    let mut wrong = 0;
    for k in 1..=64 {
        // SAFETY: two words of the page, through its writable mapping.
        unsafe {
            std::ptr::copy_nonoverlapping([movz(k), RET].as_ptr(), rw, 2);
            publish(rw, rx, 8);
        }
        wrong += u32::from(f() != k);
    }
    check!(h, wrong == 0, "code written through a second mapping runs after IC IVAU ({wrong} of 64 rounds ran the old)");
}

/// One thread patches a function and calls it while another runs the page's
/// other functions, which every patch throws away: the page is being compiled
/// from whenever it is written.
fn patch_beside_a_running_neighbour(h: &mut Harness, rounds: u32) {
    use std::sync::atomic::{AtomicBool, AtomicU64};
    h.group("neighbours");
    const NEIGHBOURS: usize = 32;
    let page = rwx(1);
    for i in 0..NEIGHBOURS {
        // SAFETY: a line each, after the first.
        unsafe { emit(page.add((i + 1) * 16), &[movz(100 + i as u32), RET]) };
    }
    let started = AtomicBool::new(false);
    let done = AtomicBool::new(false);
    let sweeps = AtomicU64::new(0);
    let at = page as usize;
    let (wrong, strays) = std::thread::scope(|s| {
        let neighbour = s.spawn(|| {
            started.store(true, Ordering::Release);
            let mut strays = 0;
            while !done.load(Ordering::Acquire) {
                for i in 0..NEIGHBOURS {
                    // SAFETY: a function emitted above, which nothing rewrites.
                    let f: extern "C" fn() -> u32 = unsafe { std::mem::transmute(at + (i + 1) * 64) };
                    strays += u32::from(f() != 100 + i as u32);
                }
                sweeps.fetch_add(1, Ordering::Release);
            }
            strays
        });
        while !started.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        let mut wrong = 0;
        for k in 0..rounds {
            let want = k & 0x7fff;
            // SAFETY: the first line, which only this thread runs.
            unsafe { emit(page, &[movz(want), RET]) };
            // SAFETY: the function just emitted.
            let f: extern "C" fn() -> u32 = unsafe { std::mem::transmute(page) };
            wrong += u32::from(f() != want);
        }
        while sweeps.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        done.store(true, Ordering::Release);
        (wrong, neighbour.join().unwrap())
    });
    check!(h, wrong == 0, "a function patched while its page is compiled from is the new one ({wrong} of {rounds} were not)");
    check!(h, strays == 0, "and its neighbours are themselves ({strays} calls were not)");
    check!(h, sweeps.load(Ordering::Acquire) > 0, "neighbour executed at least one sweep during rewrites");
}
