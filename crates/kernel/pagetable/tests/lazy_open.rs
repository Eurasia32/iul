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
