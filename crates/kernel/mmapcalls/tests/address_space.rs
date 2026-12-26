//! `mmap`, `mprotect` and `madvise` on an address space of the test's own,
//! read and written the way a system call reads and writes guest memory.
//!
//! The rules are `tests/guest/src/bin/mm_lazy.rs` and `madvise_dontneed.rs`,
//! which ask them of the whole emulator and of a real kernel; this is the half
//! `cargo test` runs. A `tests/` binary because the task it binds is
//! `crates/kernel/taskcalls`', above this crate.

use asbestos_gadgets as _;
use iul as _;

use std::sync::Arc;

use mmapcalls::{mm, sys_madvise, sys_mmap64, sys_mprotect, sys_mremap, sys_munmap};
use pagetable::memlock::{Held, ReadGuard};
use taskview::ffi;

const PAGE: u64 = 4096;
const MB: u64 = 1 << 20;
const NONE: u32 = 0;
const READ: u32 = ffi::P_READ;
const RW: u32 = ffi::P_READ | ffi::P_WRITE;
const FIXED: u32 = 0x10;
const PRIVATE: u32 = ffi::MMAP_PRIVATE | ffi::MMAP_ANONYMOUS;
const SHARED: u32 = ffi::MMAP_SHARED | ffi::MMAP_ANONYMOUS;
const LAZY: u32 = ffi::MMAP_NORESERVE;
const DONTNEED: u32 = 4;
const DONTNEED_LOCKED: u32 = 24;
const REMOVE: u32 = 9;
const MAYMOVE: u32 = 1;

/// Bind this thread to a task whose address space is `mm`. Leaked: a test's
/// task lives as long as its thread.
fn run_in(mm: Arc<ffi::mm>) {
    let task = Box::into_raw(Box::new(taskcalls::blank_task()));
    unsafe { (*task).mm.set(Some(mm)) };
    // SAFETY: just made, and never freed.
    unsafe { taskview::bind_current(task) };
}

fn fresh() {
    run_in(mm::mm_new_from(None));
}

/// Run `f` as a child of a fork made now.
fn in_a_child(f: impl FnOnce() + Send) {
    let child = taskview::with_current_mm(mm::mm_copy).unwrap();
    std::thread::scope(|s| {
        s.spawn(|| {
            run_in(child);
            f();
        });
    });
}

fn map(at: u64, len: u64, prot: u32, flags: u32) -> u64 {
    sys_mmap64(at, len, prot, flags, -1, 0).expect("mmap") as u64
}

/// The byte at `at`, or `None` where a guest gets a fault.
fn load(at: u64) -> Option<u8> {
    let mut b = [0u8];
    (usercopy::usermem::read_current(at, &mut b) == 0).then_some(b[0])
}

fn store(at: u64, v: u8) -> bool {
    usercopy::usermem::write_current(at, &[v]) == 0
}

/// `pages` pages, page `i` starting with `i + 1`.
fn filled(pages: u64) -> u64 {
    let p = map(0, pages * PAGE, RW, PRIVATE);
    for i in 0..pages {
        assert!(store(p + i * PAGE, i as u8 + 1));
    }
    p
}

#[test]
fn map_fixed_replaces_what_a_reservation_covers() {
    fresh();
    for (len, prot, flags) in [(128 * MB, NONE, 0), (300 * MB, NONE, LAZY), (300 * MB, RW, LAZY)] {
        let at = map(0, len, NONE, PRIVATE | LAZY);
        let old = at + 5 * PAGE;
        map(old, PAGE, RW, PRIVATE | FIXED);
        assert!(store(old, 0x5a));
        assert_eq!(map(at, len, prot, PRIVATE | FIXED | flags), at);
        assert_eq!(load(old), (prot != NONE).then_some(0), "{len:#x} {prot} {flags:#x}: the page it replaced");
        sys_mprotect(old, PAGE, RW as i32).unwrap();
        assert_eq!(load(old), Some(0), "{len:#x} {prot} {flags:#x}: opened again, it is a new page");
        sys_munmap(at, len).unwrap();
        assert_eq!(load(old), None);
    }

    // One reservation over part of another: each half answers for itself.
    let at = map(0, 600 * MB, NONE, PRIVATE | LAZY);
    map(at, 300 * MB, RW, PRIVATE | FIXED | LAZY);
    assert!(store(at + PAGE, 1), "the half mapped again");
    assert!(!store(at + 300 * MB, 1), "the half that was not");
}

#[test]
fn an_address_asked_for_is_the_address_used() {
    fresh();
    let want = 0x1000_1234_5000;
    assert_eq!(map(want, 512 * MB, NONE, PRIVATE | FIXED | LAZY), want, "MAP_FIXED");
    sys_munmap(want, 512 * MB).unwrap();
    assert_eq!(map(want, 512 * MB, NONE, PRIVATE | LAZY), want, "a free hint");
}

#[test]
fn mprotect_holds_on_pages_nothing_has_touched() {
    fresh();
    let at = map(0, 300 * MB, RW, PRIVATE | LAZY);
    let guard = at + 8 * PAGE;
    sys_mprotect(guard, PAGE, 0).unwrap();
    assert!(!store(guard, 1), "a store to the guard page");
    assert_eq!(load(guard), None, "a load from it");
    assert!(store(guard - PAGE, 1) && store(guard + PAGE, 1), "the pages either side");
    sys_mprotect(guard, PAGE, RW as i32).unwrap();
    assert!(store(guard, 2));
    assert_eq!(load(guard), Some(2));
    // The V8 cage's order: reserved, opened a chunk at a time, closed again.
    let cage = map(0, 128 * MB, NONE, PRIVATE);
    assert_eq!(load(cage), None);
    sys_mprotect(cage + MB, MB, RW as i32).unwrap();
    assert!(store(cage + MB, 3) && store(cage + 2 * MB - 1, 3));
    assert_eq!(load(cage + 2 * MB), None);
    sys_mprotect(cage + MB, MB, 0).unwrap();
    assert_eq!(load(cage + MB), None);
}

#[test]
fn a_shared_reservation_is_shared_across_a_fork() {
    fresh();
    let at = map(0, 300 * MB, RW, SHARED | LAZY);
    in_a_child(move || assert!(store(at, 0x77) && store(at + 300 * MB - PAGE, 0x78)));
    assert_eq!((load(at), load(at + 300 * MB - PAGE)), (Some(0x77), Some(0x78)));

    let at = map(0, 128 * MB, NONE, SHARED);
    in_a_child(move || {
        sys_mprotect(at, PAGE, RW as i32).unwrap();
        assert!(store(at, 0x79));
    });
    sys_mprotect(at, PAGE, RW as i32).unwrap();
    assert_eq!(load(at), Some(0x79), "opened on each side of the fork");
}

/// The host page behind a `PROT_NONE` page is `PROT_NONE` too, and has to
/// follow whatever opens the guest's: a system call copies through it, and a
/// refusal there is the emulator's fault and not the guest's.
#[test]
fn the_host_page_follows_a_prot_none_page_made_executable() {
    use pagetable::memlock::{Held, ReadGuard};
    fresh();
    let at = map(0, PAGE, NONE, PRIVATE);
    sys_mprotect(at, PAGE, ffi::P_EXEC as i32).unwrap();
    let host = {
        let held = ReadGuard::current().unwrap();
        held.pt(at / PAGE).unwrap().host().unwrap()
    };
    // Asked of the host kernel, which answers `EFAULT` where a load would end
    // this process.
    let mut ends = [0; 2];
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    // SAFETY: a mapped page of this address space; the kernel checks it.
    let r = unsafe { libc::write(ends[1], host.cast(), 1) };
    assert_eq!(r, 1, "the host page is unreadable: {}", std::io::Error::last_os_error());
    unsafe { libc::close(ends[0]) };
    unsafe { libc::close(ends[1]) };
}

/// `PTRACE_POKEDATA` writes what the process itself may not (`FOLL_FORCE`),
/// and a page the guest cannot reach is one the host may not have opened
/// either. A shared mapping has no private copy to write, and is refused.
#[test]
fn a_debuggers_write_lands_or_is_refused() {
    use pagetable::memlock::ReadGuard;
    fresh();
    let poke = |at: u64, v: u8| usercopy::usermem::write_held_ptrace(&mut ReadGuard::current().unwrap(), at, &[v]) == 0;
    let at = map(0, 2 * PAGE, NONE, PRIVATE);
    assert!(poke(at, 7), "a PROT_NONE page nothing has opened");
    assert_eq!(load(at), None, "which stays closed to the process");
    sys_mprotect(at, PAGE, READ as i32).unwrap();
    assert_eq!(load(at), Some(7));

    let shared = map(0, PAGE, READ, SHARED);
    assert!(!poke(shared, 7), "a shared mapping that is not writable");
    let shared = map(0, PAGE, NONE, SHARED);
    assert!(!poke(shared, 7), "nor one that is PROT_NONE");
}

#[test]
fn dontneed_discards_whatever_the_protection() {
    fresh();
    for prot in [NONE, READ, RW] {
        let p = filled(8);
        sys_mprotect(p, 8 * PAGE, prot as i32).unwrap();
        assert_eq!(sys_madvise(p + PAGE, 6 * PAGE, DONTNEED), Ok(()));
        sys_mprotect(p, 8 * PAGE, RW as i32).unwrap();
        let now: Vec<_> = (0..8).map(|i| load(p + i * PAGE).unwrap()).collect();
        assert_eq!(now, [1, 0, 0, 0, 0, 0, 0, 8], "prot {prot}");
        assert!(store(p + 2 * PAGE, 0x42));
        assert_eq!(load(p + 2 * PAGE), Some(0x42));
        sys_munmap(p, 8 * PAGE).unwrap();
    }
}

#[test]
fn dontneed_reaches_both_sides_of_a_hole_and_stops_at_a_refusal() {
    use guest_errno::Errno;
    fresh();
    let p = filled(3);
    sys_munmap(p + PAGE, PAGE).unwrap();
    assert_eq!(sys_madvise(p, 3 * PAGE, DONTNEED), Err(Errno::ENOMEM));
    assert_eq!((load(p), load(p + 2 * PAGE)), (Some(0), Some(0)));

    let p = filled(3);
    mmapcalls::sys_mlock(p + PAGE, PAGE).unwrap();
    assert_eq!(sys_madvise(p, 3 * PAGE, DONTNEED), Err(Errno::EINVAL));
    let now: Vec<_> = (0..3).map(|i| load(p + i * PAGE).unwrap()).collect();
    assert_eq!(now, [0, 2, 3], "the page before the locked one, and no other");
    assert_eq!(sys_madvise(p, 3 * PAGE, DONTNEED_LOCKED), Ok(()));
    assert_eq!(load(p + PAGE), Some(0));
}

#[test]
fn dontneed_after_a_fork_is_one_sides_own() {
    fresh();
    let p = filled(8);
    in_a_child(move || {
        assert_eq!(sys_madvise(p, 4 * PAGE, DONTNEED), Ok(()));
        let now: Vec<_> = (0..8).map(|i| load(p + i * PAGE).unwrap()).collect();
        assert_eq!(now, [0, 0, 0, 0, 5, 6, 7, 8], "in the child");
    });
    let now: Vec<_> = (0..8).map(|i| load(p + i * PAGE).unwrap()).collect();
    assert_eq!(now, [1, 2, 3, 4, 5, 6, 7, 8], "in the parent");
}

/// Shared memory keeps its bytes across `MADV_DONTNEED`, and loses them to
/// `MADV_REMOVE` for everybody, whatever this side may do with it.
#[test]
fn shared_memory_is_the_objects() {
    fresh();
    let p = map(0, 4 * PAGE, RW, SHARED);
    assert!((0..4).all(|i| store(p + i * PAGE, i as u8 + 1)));
    assert_eq!(sys_madvise(p, 4 * PAGE, DONTNEED), Ok(()));
    assert_eq!(load(p), Some(1));
    in_a_child(move || {
        sys_mprotect(p, 4 * PAGE, READ as i32).unwrap();
        assert_eq!(sys_madvise(p + PAGE, 2 * PAGE, REMOVE), Ok(()));
    });
    let now: Vec<_> = (0..4).map(|i| load(p + i * PAGE).unwrap()).collect();
    assert_eq!(now, [1, 0, 0, 4]);
}

/// What a range grows by is made as the range is: in leaves of the page table, and a host
/// page at a time for memory that the guest said it would use little of.
#[test]
fn a_range_grows_by_memory_of_its_own_kind() {
    fresh();
    for (flags, step) in [(0, 64), (LAZY, 4)] {
        let p = map(0, 300 * MB, RW, PRIVATE | flags);
        let p = sys_mremap(p, 300 * MB, 400 * MB, MAYMOVE, 0).unwrap() as u64;
        let at = p + 350 * MB;
        assert!(store(at, 1));
        let around = at / PAGE - 128..at / PAGE + 128;
        let held = ReadGuard::current().unwrap();
        assert_eq!(around.filter(|page| held.pt(*page).is_some()).count(), step, "{flags:#x}");
        drop(held);
        sys_munmap(p, 400 * MB).unwrap();
    }
}

/// The budget is asked when memory is promised: a page fault has nobody to refuse to.
#[test]
fn memory_is_refused_when_it_is_mapped() {
    use guest_errno::Errno;
    fresh();
    let quarter = u64::from(ffi::ANON_MMAP_LIMIT_PAGES) / 4 * PAGE;
    for _ in 0..2 {
        let p = map(0, 3 * quarter, RW, PRIVATE);
        assert_eq!(sys_mmap64(0, 2 * quarter, RW, PRIVATE, -1, 0), Err(Errno::ENOMEM));
        assert_eq!(sys_mremap(p, 3 * quarter, 5 * quarter, MAYMOVE, 0), Err(Errno::ENOMEM));
        // Given back by the `munmap`, or the second round has nothing to map.
        sys_munmap(p, 3 * quarter).unwrap();
    }
}
