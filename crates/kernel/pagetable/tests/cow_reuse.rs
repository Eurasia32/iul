//! A copy-on-write page with one owner is that owner's page.
//!
//! `fork` marks every private page of both sides copy-on-write, and the first
//! store to one copies it. Once the other side has let go -- it exited, or
//! called `execve`, which is what nearly every fork is followed by -- there is
//! nobody left to copy it from, and the store can have the page itself.
//! Copying it anyway cost a host page, a lock upgrade and every thread's
//! cached translations, per page, after every fork.
//!
//! The other direction is the one that matters: a page the other side can still
//! read must be copied, whichever side stores first and however the two race.

use std::ffi::c_int;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use pagetable::memlock::{Held, ReadGuard, WriteGuard};
use taskview::ffi;

const RW: u32 = ffi::P_READ | ffi::P_WRITE;

/// An address space, torn down when dropped.
struct Mem(*mut ffi::mem);

// SAFETY: what an address space's own threads share; every access below is
// under its lock.
unsafe impl Send for Mem {}
unsafe impl Sync for Mem {}

impl Mem {
    fn new() -> Mem {
        let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
        unsafe { pagetable::mem_init(mem) };
        Mem(mem)
    }

    fn read(&self) -> ReadGuard<'_> {
        // SAFETY: live until `self` drops.
        unsafe { ReadGuard::new(self.0) }
    }

    fn write(&self) -> WriteGuard<'_> {
        // SAFETY: as above.
        unsafe { WriteGuard::new(self.0) }
    }

    fn fork(&self, start: u64, pages: u64) -> Mem {
        let child = Mem::new();
        self.write().copy_on_write_into(&mut child.write(), start, pages);
        child
    }

    /// Store `v` in the first word of `page`, as a guest store that misses the
    /// TLB does.
    fn store(&self, page: u64, v: u64) {
        let mut held = self.read();
        let host = held.resolve(page << 12, ffi::MEM_WRITE as c_int);
        assert!(!host.is_null(), "a store to page {page:#x} was refused");
        // SAFETY: a mapped page, under the lock.
        unsafe { AtomicU64::from_ptr(host.cast()) }.store(v, Ordering::Relaxed);
    }

    fn load(&self, page: u64) -> u64 {
        let mut held = self.read();
        let host = held.resolve(page << 12, ffi::MEM_READ as c_int);
        // SAFETY: as `store`.
        unsafe { AtomicU64::from_ptr(host.cast()) }.load(Ordering::Relaxed)
    }

    fn host(&self, page: u64) -> usize {
        self.read().pt(page).unwrap().host().unwrap() as usize
    }

    fn cow(&self, page: u64) -> bool {
        self.read().pt(page).unwrap().flags() & ffi::P_COW != 0
    }

    fn changes(&self) -> u64 {
        // SAFETY: as `read`; one atomic.
        unsafe { (*self.0).mmu.changes.load(Ordering::Acquire) }
    }
}

impl Drop for Mem {
    fn drop(&mut self) {
        // SAFETY: made by `new`, and nothing holds its lock now.
        unsafe {
            pagetable::mem_destroy(self.0);
            drop(Box::from_raw(self.0));
        }
    }
}

#[test]
fn the_last_owner_of_a_page_stores_in_place() {
    let parent = Mem::new();
    parent.write().map_nothing(0x1000, 8, RW).unwrap();
    (0..8).for_each(|i| parent.store(0x1000 + i, 100 + i));
    let before: Vec<_> = (0..8).map(|i| parent.host(0x1000 + i)).collect();

    let child = parent.fork(0x1000, 8);
    // Shared: whoever stores first gets the copy.
    parent.store(0x1000, 1);
    assert_ne!(parent.host(0x1000), before[0], "the parent's store to a shared page copies it");
    child.store(0x1001, 2);
    assert_ne!(child.host(0x1001), before[1], "and so does the child's");
    assert_eq!((child.load(0x1000), parent.load(0x1001)), (100, 101), "each still reads what it had");
    // And what is left behind is the other's alone, with the child alive.
    child.store(0x1000, 3);
    assert_eq!(child.host(0x1000), before[0], "the child has the original of the page the parent copied");
    parent.store(0x1001, 4);
    assert_eq!(parent.host(0x1001), before[1], "and the parent of the one the child copied");
    assert_eq!((parent.load(0x1000), child.load(0x1001)), (1, 2));

    drop(child);
    let changes = parent.changes();
    for i in 2..8 {
        assert!(parent.cow(0x1000 + i));
        parent.store(0x1000 + i, 200 + i);
        assert_eq!(parent.host(0x1000 + i), before[i as usize], "page {i}, with the child gone");
        assert!(!parent.cow(0x1000 + i));
        assert_eq!(parent.load(0x1000 + i), 200 + i);
    }
    assert_eq!(parent.changes(), changes, "nothing moved, so no cached translation is stale");

    // A copy is a page like any other: the next fork finds it single too.
    drop(parent.fork(0x1000, 8));
    let copy = parent.host(0x1000);
    parent.store(0x1000, 5);
    assert_eq!(parent.host(0x1000), copy, "a page that was a copy itself");
}

/// Two children, a moved mapping and a partial unmap: each changes how many
/// name a page, and none may leave a page that is still shared looking single.
#[test]
fn a_page_anybody_else_can_read_is_copied() {
    let parent = Mem::new();
    parent.write().map_nothing(0x1000, 4, RW).unwrap();
    (0..4).for_each(|i| parent.store(0x1000 + i, 100 + i));
    let first = parent.fork(0x1000, 4);
    let second = parent.fork(0x1000, 4);
    let grandchild = second.fork(0x1000, 4);
    drop(first);
    drop(second);
    parent.store(0x1000, 1);
    assert_eq!(grandchild.load(0x1000), 100, "a grandchild still reads it");

    grandchild.write().move_pages(0x1001, 0x2001, 3).unwrap();
    parent.store(0x1001, 1);
    assert_eq!(grandchild.load(0x2001), 101, "at another address");
    grandchild.write().unmap_always(0x2002, 1);
    let host = parent.host(0x1002);
    parent.store(0x1002, 1);
    assert_eq!(parent.host(0x1002), host, "the page it unmapped is the parent's alone");
    parent.store(0x1003, 1);
    assert_eq!(grandchild.load(0x2003), 103, "and the one after it is not");

    // `PROT_NONE` when it was forked, opened afterwards: the host page has to
    // be writable by the time the store is let have it.
    let parent = Mem::new();
    parent.write().map_nothing(0x1000, 1, ffi::P_NOACCESS).unwrap();
    let child = parent.fork(0x1000, 1);
    parent.write().set_flags(0x1000, 1, RW as c_int).unwrap();
    drop(child);
    parent.store(0x1000, 7);
    assert_eq!(parent.load(0x1000), 7);
}

/// A file's page is the file's: a private mapping of one is copied on the
/// first store however few map it.
#[test]
fn a_file_page_is_never_stored_to_in_place() {
    use std::os::fd::AsRawFd;
    let path = std::env::temp_dir().join(format!("pagetable-cow-reuse-{}", std::process::id()));
    std::fs::write(&path, vec![b'f'; 65536]).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let len = pagetable::memlock::host_page_size();
    // SAFETY: a fresh mapping, handed to the page table.
    let host = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ, libc::MAP_SHARED, file.as_raw_fd(), 0) };
    assert_ne!(host, libc::MAP_FAILED);
    let mem = Mem::new();
    // As realfs maps a private file: shared, read-only, copy-on-write.
    // SAFETY: `host` is `len` bytes.
    unsafe { mem.write().map(0x1000, 1, host, 0, RW | ffi::P_COW) }.unwrap();
    mem.store(0x1000, 1);
    assert_ne!(mem.host(0x1000), host as usize);
    assert_eq!(std::fs::read(&path).unwrap()[0], b'f');
    let _ = std::fs::remove_file(&path);
}

/// Forks taken while other threads store: a child is a snapshot, so what it
/// reads once it reads always, and the parent loses none of its own stores.
#[test]
fn a_fork_racing_stores_is_still_a_snapshot() {
    const PAGES: u64 = 16;
    let parent = Mem::new();
    parent.write().map_nothing(0x1000, PAGES, RW).unwrap();
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _stop_guard = StopOnDrop(&stop);
        for t in 0..2 {
            let (parent, stop) = (&parent, &stop);
            s.spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::Acquire) {
                    n += 1;
                    for page in (t..PAGES).step_by(2) {
                        assert_eq!(parent.load(0x1000 + page), n - 1, "a store of this thread's was lost");
                        parent.store(0x1000 + page, n);
                    }
                }
            });
        }
        for round in 0..300 {
            let child = parent.fork(0x1000, PAGES);
            let seen: Vec<_> = (0..PAGES).map(|i| child.load(0x1000 + i)).collect();
            if round % 2 == 0 {
                (0..PAGES).step_by(3).for_each(|i| child.store(0x1000 + i, u64::MAX));
            }
            std::thread::sleep(std::time::Duration::from_micros(200));
            for i in (0..PAGES).filter(|i| round % 2 != 0 || i % 3 != 0) {
                assert_eq!(child.load(0x1000 + i), seen[i as usize], "page {i} changed under the child");
            }
        }
    });
}

/// `MADV_DONTNEED` while the other side of a fork is on its way out: it exits,
/// or calls `execve`, or copies the pages by storing to them, and each lets go
/// of them one at a time under its own lock. Whatever the discard finds of that,
/// the pages read zero in the end.
///
/// What this side has alone was zeroed first and what is shared replaced after,
/// with the question asked again in between, so a page let go of in that moment
/// was neither. `crate::discard`'s own test makes the moment; this looks for
/// any other, for a second.
#[test]
fn a_discard_racing_the_other_side_letting_go_leaves_nothing() {
    const FIRST: u64 = 0x1000;
    const PAGES: u64 = 1024;
    let parent = Mem::new();
    parent.write().map_nothing(FIRST, PAGES, RW).unwrap();
    let until = Instant::now() + Duration::from_secs(1);
    let mut round = 0;
    while Instant::now() < until {
        (0..PAGES).for_each(|i| parent.store(FIRST + i, 0xdead));
        let child = parent.fork(FIRST, PAGES);
        let go = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !go.load(Ordering::Acquire) {
                    std::hint::spin_loop();
                }
                for page in FIRST..FIRST + PAGES {
                    if round % 2 == 0 {
                        child.write().unmap_always(page, 1);
                    } else {
                        child.store(page, 1);
                    }
                }
            });
            go.store(true, Ordering::Release);
            let (mut at, end) = (FIRST, FIRST + PAGES);
            while at < end {
                let next = parent.read().discard(at, end - at).unwrap();
                at = next.unwrap_or(end);
            }
        });
        let kept = (0..PAGES).filter(|&i| parent.load(FIRST + i) != 0).count();
        assert_eq!(kept, 0, "round {round}: {kept} of {PAGES} pages kept what they held");
        round += 1;
    }
}
