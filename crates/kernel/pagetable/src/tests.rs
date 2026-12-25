//! Unit tests for page-table accounting and mapping behavior.

use super::*;
use crate::mapping::charged;
use crate::tree::{L0, L1, L2, L3, Leaf, below, index};

/// The anonymous-page budget counts a page the guest can reach, and the
/// same test decides the charge and the refund.
///
/// The two were different questions before 2026-09-04: the charge asked
/// whether the protection was `PROT_NONE` and the refund asked only whether
/// the page was anonymous, so glibc's per-thread malloc arena — a
/// `mmap(64 MB, PROT_NONE)` — gave back 16384 pages it had never taken. Two
/// of those and the total is negative, which makes `sysinfo` and
/// `/proc/meminfo` report half the machine and **raises** the budget,
/// because `anon_pages_try_add` compares against a number below zero.
#[test]
fn the_budget_counts_a_page_the_guest_can_reach() {
    let anon = ffi::P_ANONYMOUS;
    assert!(charged(anon | ffi::P_READ));
    assert!(charged(anon | ffi::P_WRITE));
    assert!(charged(anon | ffi::P_READ | ffi::P_WRITE | ffi::P_EXEC));
    // A guard region: address space and nothing else, which is what Linux
    // maps VM_NORESERVE.
    assert!(!charged(anon | ffi::P_NOACCESS));
    // File-backed is never counted, reachable or not.
    assert!(!charged(ffi::P_READ | ffi::P_WRITE));
    assert!(!charged(ffi::P_NOACCESS));
    assert!(!charged(0));
    // The bits that say nothing about either question do not change it.
    assert!(charged(anon | ffi::P_WRITE | ffi::P_COW | ffi::P_GROWSDOWN));
}

/// `mprotect` is a transition, and the difference of the two answers is
/// what `pt_set_flags` adds up — so an `mmap(PROT_NONE)` followed by an
/// `mprotect(PROT_READ|PROT_WRITE)` and a `munmap` nets to zero.
#[test]
fn an_mprotect_charges_the_difference() {
    let anon = ffi::P_ANONYMOUS;
    let delta = |old: u32, new: u32| i64::from(charged(new)) - i64::from(charged(old));
    let none = anon | ffi::P_NOACCESS;
    let rw = anon | ffi::P_READ | ffi::P_WRITE;
    assert_eq!(delta(none, rw), 1, "committing a guard page charges");
    assert_eq!(delta(rw, none), -1, "revoking it gives the page back");
    assert_eq!(delta(rw, anon | ffi::P_READ), 0, "still reachable");
    assert_eq!(delta(none, none), 0);
    // The whole life of a glibc arena: reserve, commit, unmap.
    let mut total = 0i64;
    total += 0; // mmap(PROT_NONE) charges nothing
    total += delta(none, rw); // mprotect the piece it wants
    total -= i64::from(charged(rw)); // munmap
    assert_eq!(total, 0);
}

#[test]
fn each_level_indexes_its_own_bits() {
    // A 36-bit page number, most significant bits first. Getting a shift wrong
    // makes the tree work and the walk skip the wrong subtree, which
    // `next_page` turns into a lost mapping.
    let page = 0b1_1111_1111 << 27 | 1 << 18 | 2 << 12 | 3 << 6 | 4;
    let at: [usize; 5] = std::array::from_fn(|level| index(page, level));
    assert_eq!(at, [0b111111111, 1, 2, 3, 4]);
    // What a child of each level covers, in pages.
    assert_eq!([0, 1, 2, 3, 4].map(below), [27, 18, 12, 6, 0]);
    for level in 0..5 {
        assert_eq!(index(0, level), 0);
        assert_eq!(index((1 << below(level)) - 1, level), 0);
        assert_eq!(index(1 << below(level), level), 1);
    }
}

#[test]
fn the_whole_low_four_gigabytes_is_one_l0_child_and_four_l1_children() {
    // Which is why the stack and mmap live there: a walk for a low address
    // touches one L0 node and one L1 node, and those stay hot.
    let pages_in_4gb = (4u64 << 30) >> 12;
    let children: std::collections::BTreeSet<_> = (0..pages_in_4gb).step_by(1 << 12).map(|page| (index(page, 0), index(page, 1))).collect();
    assert_eq!(children, (0..4).map(|i| (0, i)).collect());
    assert_eq!(index(pages_in_4gb, 1), 4, "and the first one past it");
}

/// What a program pays for having pages in many places. An empty child is a null pointer.
#[test]
fn the_nodes_near_the_leaves_are_small() {
    assert_eq!((size_of::<L0>(), size_of::<L1>()), (4096, 4096));
    assert_eq!((size_of::<L2>(), size_of::<L3>()), (512, 576));
    assert_eq!(size_of::<Leaf>(), 1024, "the allocator has nothing between this and 1536");
    assert_eq!(size_of::<Option<Box<Leaf>>>(), size_of::<*mut ()>());
}

/// Reservations never overlap, and a guard page closed and opened again does
/// not leave the list longer: a guest that does it for ever would otherwise
/// make every fault in a reservation a longer search.
#[test]
fn reservations_stay_disjoint_and_join_up_again() {
    use crate::memlock::{Held, WriteGuard};
    let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
    unsafe { mem_init(mem) };
    // SAFETY: just made, and this thread holds neither side of its lock.
    let mut held = unsafe { WriteGuard::new(mem) };
    let list = |held: &WriteGuard<'_>| {
        let mut all: Vec<_> = held.space().reservations.iter().map(|r| (r.start, r.pages, r.flags & ffi::P_RWX)).collect();
        all.sort_unstable();
        all
    };
    let rw = ffi::P_READ | ffi::P_WRITE;
    held.map_lazy(0x10_0000, 0x1000, rw).unwrap();
    held.set_flags(0x10_0800, 1, ffi::P_NOACCESS as i32).unwrap();
    assert_eq!(list(&held), [(0x10_0000, 0x800, rw), (0x10_0800, 1, 0), (0x10_0801, 0x7ff, rw)]);
    // Closed already: nothing changes.
    held.set_flags(0x10_0800, 1, ffi::P_NOACCESS as i32).unwrap();
    assert_eq!(list(&held).len(), 3);
    // Reserved again as it was, over the closed page and over pages either
    // side of it.
    held.map_lazy(0x10_07ff, 3, rw).unwrap();
    assert_eq!(list(&held), [(0x10_0000, 0x1000, rw)], "one range again");
    // Over the end of it, and over a page something has committed.
    held.map_nothing(0x10_0fff, 1, rw).unwrap();
    held.map_lazy(0x10_0f00, 0x1000, ffi::P_NOACCESS).unwrap();
    assert_eq!(list(&held), [(0x10_0000, 0xf00, rw), (0x10_0f00, 0x1000, 0)]);
    assert!(held.pt(0x10_0fff).is_none(), "the committed page went with what it was in");
    held.unmap_always(0, ffi::MEM_PAGES);
    assert_eq!(list(&held), []);
    drop(held);
    unsafe { mem_destroy(mem) };
}

/// The host is told of the first store to a page given back to it, and of
/// nothing else: what was given back stops counting against the process, and
/// only what is used again may count again.
#[test]
fn a_page_given_back_is_taken_back_by_the_store_that_uses_it() {
    use crate::memlock::{Held, ReadGuard, WriteGuard, host_page_size};
    let new = || {
        let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
        unsafe { mem_init(mem) };
        mem
    };
    let mem = new();
    // SAFETY: just made, live to the end, and this thread holds neither side.
    let (read, write) = (|| unsafe { ReadGuard::new(mem) }, || unsafe { WriteGuard::new(mem) });
    // Guest pages in a host page: 4 on Apple silicon.
    let per = (host_page_size() / ffi::PAGE_SIZE as usize) as u64;
    let first = 0x1000;
    let access = |page: u64, kind: u32| assert!(!read().resolve(page << 12, kind as c_int).is_null());
    let given = || (0..3).map(|i| read().pt(first + i * per).unwrap().is_given_back()).collect::<Vec<_>>();
    // SAFETY: as above; the read lock is what a translation is made under.
    let a_load_may_store = |page: u64| {
        let _held = read();
        !unsafe { (crate::fault::TRANSLATOR.translate_write_nofault)(&raw mut (*mem).mmu, page << 12) }.is_null()
    };

    write().map_nothing(first, 3 * per, ffi::P_READ | ffi::P_WRITE).unwrap();
    (0..3 * per).for_each(|i| access(first + i, ffi::MEM_WRITE));
    assert_eq!(given(), [false; 3]);
    let changes = || unsafe { (*mem).mmu.changes.load(std::sync::atomic::Ordering::Acquire) };
    let before = changes();
    assert_eq!(read().discard(first, 3 * per), Ok(None));
    assert_eq!(given(), [true; 3]);
    assert!(changes() > before, "a thread kept a translation it could store through");

    access(first, ffi::MEM_READ);
    assert!(!a_load_may_store(first), "a load handed out a way to store unnoticed");
    assert_eq!(given(), [true; 3], "a load uses nothing");
    access(first + per, ffi::MEM_WRITE);
    assert_eq!(given(), [true, false, true]);
    assert!(a_load_may_store(first + per));

    // Shared by a fork and then this space's alone again: the store goes to
    // the page as it stands, which is still a page given back.
    let child = new();
    // SAFETY: as `mem`'s.
    write().copy_on_write_into(&mut unsafe { WriteGuard::new(child) }, first, 3 * per);
    unsafe {
        mem_destroy(child);
        drop(Box::from_raw(child));
    }
    access(first, ffi::MEM_WRITE);
    assert_eq!(given(), [false, false, true]);

    // Less than a host page of it discarded: zeroed, which is a use of it.
    if per > 1 {
        assert_eq!(read().discard(first + 2 * per, 1), Ok(None));
        assert_eq!(given(), [false; 3]);
    }
    // SAFETY: nothing holds its lock.
    unsafe {
        mem_destroy(mem);
        drop(Box::from_raw(mem));
    }
}
