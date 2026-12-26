//! Where the next `mmap(NULL)` starts looking.
//!
//! The search runs down from `mmap_hint`, which is where the last one ended:
//! above it there is no room that size, and looking again costs a visit to
//! every mapped page on the way. An unmap below 4 GB moves the hint up to what
//! it freed. An unmap *above* 4 GB frees nothing this search could use, and
//! moved it to the top all the same -- so in a process with a Go arena or a V8
//! cage up there, each of their unmaps bought the next `mmap` a walk over the
//! whole low address space. A fork's child started from the top too.
//!
//! The hint itself is not visible, and what it skips is: a hole left above it
//! that was too small for the last request and would do for the next.

use pagetable::memlock::{Held, WriteGuard};
use taskview::ffi;

const RW: u32 = ffi::P_READ | ffi::P_WRITE;

fn fresh_mem() -> *mut ffi::mem {
    let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
    unsafe { pagetable::mem_init(mem) };
    mem
}

/// Map `pages` wherever the search puts them.
fn place(held: &mut WriteGuard<'_>, pages: u64) -> u64 {
    let at = held.find_hole(pages);
    assert_ne!(at, ffi::BAD_PAGE);
    held.map_nothing(at, pages, RW).unwrap();
    at
}

/// A one-page hole at the first answer and the search four pages below the
/// second: `(the hole, where the search is)`.
fn hole_above_the_hint(held: &mut WriteGuard<'_>) -> (u64, u64) {
    let hole = place(held, 1);
    place(held, 4);
    held.unmap_always(hole, 1);
    // Too big for the hole, so the search goes past it.
    let last = place(held, 4);
    (hole, last - 1)
}

#[test]
fn an_unmap_above_four_gigabytes_does_not_restart_the_search() {
    let mem = fresh_mem();
    // SAFETY: `fresh_mem` just made it and this thread holds neither side.
    let mut held = unsafe { WriteGuard::new(mem) };
    let (hole, next) = hole_above_the_hint(&mut held);
    let far = 1 << 26;
    held.map_nothing(far, 64, RW).unwrap();
    held.unmap_always(far, 64);
    assert_eq!(held.find_hole(1), next, "the search restarted and found the hole at {hole:#x}");
    // An unmap below 4 GB does move it: that room is worth finding.
    held.unmap_always(next + 1, 1);
    assert_eq!(held.find_hole(1), next + 1);
    drop(held);
    unsafe { pagetable::mem_destroy(mem) };
}

#[test]
fn a_fork_starts_where_its_parent_had_got_to() {
    let (parent, child) = (fresh_mem(), fresh_mem());
    // SAFETY: as above.
    let (mut from, mut to) = unsafe { (WriteGuard::new(parent), WriteGuard::new(child)) };
    // The stack, which every process has and which is above where it looks.
    from.map_nothing(ffi::STACK_TOP_PAGE as u64, 1, RW).unwrap();
    let (hole, next) = hole_above_the_hint(&mut from);
    from.copy_on_write_into(&mut to, 0, ffi::MEM_PAGES);
    assert_eq!(to.find_hole(1), next, "the child searched from the top and found {hole:#x}");
    drop(from);
    drop(to);
    unsafe { pagetable::mem_destroy(parent) };
    unsafe { pagetable::mem_destroy(child) };
}

/// A reservation in many pieces does not keep the search from the room below it. It gave up
/// after ten and went above 4 GB, where each answer used 512 GB for good, and after 511 of
/// them there was no room for one page.
#[test]
fn a_reservation_in_pieces_is_searched_past() {
    let mem = fresh_mem();
    // SAFETY: as above.
    let mut held = unsafe { WriteGuard::new(mem) };
    let megabyte = 256;
    // Up to where the search begins.
    let pages = 0x20000;
    let first = ffi::MMAP_HOLE_START as u64 + 1 - pages;
    held.map_lazy(first, pages, RW).unwrap();
    for i in 0..60 {
        held.set_flags(first + 2 * i * megabyte, megabyte, ffi::P_READ as i32).unwrap();
    }
    for _ in 0..600 {
        let at = place(&mut held, 1);
        assert!(at < 0x10_0000, "{at:#x} is above 4 GB");
        held.unmap_always(at, 1);
    }
    // And room between two pieces is found, though the lower one is in the way as well.
    held.unmap_always(first + 0x1000, 8);
    held.unmap_always(first + 0x1010, 8);
    let found = [place(&mut held, 8), place(&mut held, 8)];
    assert_eq!(found, [first + 0x1010, first + 0x1000]);
    drop(held);
    unsafe { pagetable::mem_destroy(mem) };
}

/// Above 4 GB the first room that is large enough, also where something has been.
#[test]
fn room_above_four_gigabytes_is_used_again() {
    let mem = fresh_mem();
    // SAFETY: as above.
    let mut held = unsafe { WriteGuard::new(mem) };
    let cage = 0x8000;
    let at = |held: &mut WriteGuard<'_>, pages| {
        let at = held.find_hole_for_reservation(pages);
        assert_ne!(at, ffi::BAD_PAGE);
        at
    };
    let first = at(&mut held, cage);
    for _ in 0..600 {
        assert_eq!(at(&mut held, cage), first);
        held.map_lazy(first, cage, RW).unwrap();
        held.set_flags(first, 16, RW as i32).unwrap();
        held.unmap_always(first, cage);
    }
    // Next to each other, and each at a multiple of its size.
    held.map_lazy(first, cage, RW).unwrap();
    assert_eq!(at(&mut held, cage), first + cage);
    held.map_nothing(first + cage + 1, 1, RW).unwrap();
    assert_eq!(at(&mut held, cage), first + 2 * cage);
    assert_eq!(at(&mut held, cage + 1), first + 2 * cage);
    let huge = 1 << 28;
    assert_eq!(at(&mut held, huge) % 0x40000, 0);
    // Everything but the last of it: that is found, and nothing larger is.
    let (last, room) = (ffi::USER_ADDR_MAX_PAGE - 2 * cage, 2 * cage);
    held.map_lazy(0x10_0000, last - 0x10_0000, RW).unwrap();
    assert_eq!(at(&mut held, cage / 2) / cage, last.next_multiple_of(cage / 2) / cage);
    assert!(held.find_hole_for_reservation(room + 1) < 0x10_0000, "below, as the last resort");
    drop(held);
    unsafe { pagetable::mem_destroy(mem) };
}

/// The search skips what it has counted as full, so the count has to be right
/// whichever way a page came and went. Every hole of one page is found, and
/// nothing mapped is handed out.
#[test]
fn every_hole_is_still_found() {
    let mem = fresh_mem();
    // SAFETY: as above.
    let mut held = unsafe { WriteGuard::new(mem) };
    let top = place(&mut held, 3 * 512) + 3 * 512;
    let base = top - 3 * 512;
    // Mapped over, moved in and out, and copied: none changes what is mapped.
    held.map_nothing(base + 100, 700, RW).unwrap();
    held.move_pages(base + 200, base - 4096, 64).unwrap();
    held.move_pages(base - 4096, base + 200, 64).unwrap();
    let holes = [base, base + 1, base + 63, base + 64, base + 65, base + 511, base + 512, base + 513, base + 1000, top - 1];
    for &hole in &holes {
        assert!(held.pt(hole).is_some());
        held.unmap_always(hole, 1);
    }
    let mut found: Vec<u64> = holes.iter().map(|_| place(&mut held, 1)).collect();
    found.sort_unstable();
    assert_eq!(found, holes, "each hole once, before anything below the block");
    assert!(place(&mut held, 1) < base);
    drop(held);
    unsafe { pagetable::mem_destroy(mem) };
}
