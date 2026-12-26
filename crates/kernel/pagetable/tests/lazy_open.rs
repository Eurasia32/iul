//! A reservation that is opened stays one, if it is large, and is made 256 KB at a time.

use pagetable::memlock::{self, Held};
use taskview::ffi;

const NONE: u32 = ffi::P_NOACCESS;
const RWX: u32 = ffi::P_READ | ffi::P_WRITE | ffi::P_EXEC;

/// The runs of pages with an entry, whichever mapping each is of.
fn made(held: &impl Held, start: u64, pages: u64) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for x in held.extents(start, pages).filter(|x| x.entry.is_some()) {
        match runs.last_mut() {
            Some((from, n)) if *from + *n == x.start => *n += x.pages,
            _ => runs.push((x.start, x.pages)),
        }
    }
    runs
}

#[test]
fn a_large_reservation_that_is_opened_is_made_as_it_is_touched() {
    let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
    // SAFETY: just made; destroyed at the end, when nothing else has it.
    unsafe { pagetable::mem_init(mem) };
    // SAFETY: this test's address space, of which one guard is held at a time.
    let (reading, writing) = (|| unsafe { memlock::ReadGuard::new(mem) }, || unsafe { memlock::WriteGuard::new(mem) });
    // What V8 does for code: 256 MB, all of it opened at once.
    let (start, pages) = (0x10_0000, 0x1_0000);
    writing().map_lazy(start, pages, NONE).unwrap();
    writing().set_flags(start, pages, RWX as i32).unwrap();
    assert_eq!(made(&reading(), start, pages), [], "nothing has touched it");
    assert!(reading().covered(start, pages));

    // A store makes the leaf of the page table around it, and it can be stored to.
    let touch = |page: u64, kind: u32| reading().resolve(page << ffi::PAGE_BITS, kind as i32);
    let at = touch(start + 1000, ffi::MEM_WRITE);
    assert!(!at.is_null());
    // SAFETY: a page of the guest's, made by the line above.
    unsafe { at.write(1) };
    assert_eq!(made(&reading(), start, pages), [(start + 960, 64)]);
    assert_eq!(reading().pt(start + 960).unwrap().flags() & (RWX | NONE), RWX);
    // Its pages are next to each other in the host's memory: four of them are one of its.
    assert_eq!(touch(start + 1001, ffi::MEM_READ), at.wrapping_add(ffi::PAGE_SIZE as usize));

    // Up to what is there already, and to where the reservation ends.
    writing().map_nothing(start + 130, 1, RWX).unwrap();
    writing().map_nothing(start + 140, 1, RWX).unwrap();
    assert!(!touch(start + 135, ffi::MEM_READ).is_null());
    assert!(!touch(start + pages - 1, ffi::MEM_READ).is_null());
    assert!(touch(start + pages, ffi::MEM_READ).is_null());
    assert_eq!(made(&reading(), start, pages), [(start + 130, 11), (start + 960, 64), (start + pages - 64, 64)]);

    // Taken back in part, over what was made and what was not.
    writing().set_flags(start + 1000, pages - 2000, NONE as i32).unwrap();
    assert!(touch(start + 1000, ffi::MEM_READ).is_null(), "it was there");
    assert!(touch(start + 5000, ffi::MEM_READ).is_null(), "it was not");
    assert!(!touch(start + 999, ffi::MEM_WRITE).is_null());
    assert!(!touch(start + pages - 500, ffi::MEM_WRITE).is_null());

    // Less than sixteen megabytes is about to be used.
    writing().set_flags(start + 0x2000, 4096, RWX as i32).unwrap();
    assert_eq!(made(&reading(), start + 0x2000, 4096), [(start + 0x2000, 4096)]);

    // SAFETY: nothing else has it.
    unsafe { pagetable::mem_destroy(mem) };
}

/// What glibc does for the heap of a thread: an `mprotect` for each 4 KB it grows by.
#[test]
fn a_reservation_that_is_opened_page_by_page_is_made_in_leaves() {
    let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
    // SAFETY: just made; destroyed at the end, when nothing else has it.
    unsafe { pagetable::mem_init(mem) };
    // SAFETY: this test's address space, of which one guard is held at a time.
    let (reading, writing) = (|| unsafe { memlock::ReadGuard::new(mem) }, || unsafe { memlock::WriteGuard::new(mem) });
    let (start, pages) = (0x10_0000 + 10, 0x8000);
    let rw = ffi::P_READ | ffi::P_WRITE;
    writing().map_lazy(start, pages, NONE).unwrap();
    for page in start..start + 1000 {
        writing().set_flags(page, 1, rw as i32).unwrap();
        let at = reading().resolve(page << ffi::PAGE_BITS, ffi::MEM_WRITE as i32);
        assert!(!at.is_null());
        // SAFETY: a page of the guest's, made and opened above.
        unsafe { at.write(1) };
    }
    let next = (start + 1000) << ffi::PAGE_BITS;
    assert!(reading().resolve(next, ffi::MEM_READ as i32).is_null(), "made and not opened");
    // To the end of the leaf the last one is in, and from where the reservation begins.
    assert_eq!(made(&reading(), start, pages), [(start, 1014)]);
    let held = reading();
    let mappings: std::collections::HashSet<_> =
        (start..start + 1000).map(|page| std::sync::Arc::as_ptr(held.pt(page).unwrap().data().unwrap())).collect();
    assert_eq!(mappings.len(), 1014_usize.div_ceil(64));
    drop(held);

    // SAFETY: nothing else has it.
    unsafe { pagetable::mem_destroy(mem) };
}

#[test]
fn mprotect_hole_and_map_fixed_and_budget_limits_hold() {
    let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
    // SAFETY: just made; destroyed at the end, when nothing else has it.
    unsafe { pagetable::mem_init(mem) };
    // SAFETY: this test's address space, of which one guard is held at a time.
    let (reading, writing) = (|| unsafe { memlock::ReadGuard::new(mem) }, || unsafe { memlock::WriteGuard::new(mem) });
    let rw = ffi::P_READ | ffi::P_WRITE;

    // 1. mprotect hitting a hole right after a reservation must not materialise pages before the hole.
    let base = 0x12_0000;
    writing().map_lazy(base, 10, NONE).unwrap();
    assert!(writing().set_flags(base + 10, 4, rw as i32).is_err());
    assert_eq!(made(&reading(), base, 14), [], "hole did not materialise earlier reservation");

    // 2. map_nothing (MAP_FIXED) over a MAP_NORESERVE reservation clears the underlying reservation.
    writing().map_lazy(base + 0x100, 16, rw).unwrap();
    writing().map_nothing(base + 0x104, 4, rw).unwrap();
    assert!(reading().find_reservation(base + 0x104).is_none(), "no ghost reservation under MAP_FIXED");
    assert!(reading().find_reservation(base + 0x103).is_some());
    assert!(reading().find_reservation(base + 0x108).is_some());

    // 3. mprotect opening a PROT_NONE reservation beyond the anonymous budget returns ENOMEM.
    let over = ffi::ANON_MMAP_LIMIT_PAGES as u64 + 64;
    writing().map_lazy(0x20_0000, over, NONE).unwrap();
    assert_eq!(writing().set_flags(0x20_0000, over, rw as i32), Err(guest_errno::Errno::ENOMEM));

    // SAFETY: nothing else has it.
    unsafe { pagetable::mem_destroy(mem) };
}
