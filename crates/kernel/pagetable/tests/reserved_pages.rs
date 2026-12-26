//! What is reserved and has not been touched is mapped, whatever is asked of it: it is
//! marked, moved, inherited and listed as pages with an entry are.

use guest_errno::Errno;
use pagetable::memlock::{Held, ReadGuard, WriteGuard};
use taskview::ffi;

const RW: u32 = ffi::P_READ | ffi::P_WRITE;
const START: u64 = 0x10_0000;
const PAGES: u64 = 0x1_0000;

struct Space(*mut ffi::mem);

impl Space {
    fn new() -> Space {
        let mem = Box::into_raw(Box::new(ffi::mem::default()));
        // SAFETY: just made; destroyed by `drop`.
        unsafe { pagetable::mem_init(mem) };
        Space(mem)
    }

    /// One of 256 MB that nothing has touched, opened by the `mprotect` of all of it.
    fn opened() -> Space {
        let space = Space::new();
        space.write().map_lazy(START, PAGES, ffi::P_NOACCESS).unwrap();
        space.write().set_flags(START, PAGES, RW as i32).unwrap();
        space
    }

    fn read(&self) -> ReadGuard<'_> {
        // SAFETY: live until `drop`, and each test holds one guard at a time.
        unsafe { ReadGuard::new(self.0) }
    }

    fn write(&self) -> WriteGuard<'_> {
        // SAFETY: as above.
        unsafe { WriteGuard::new(self.0) }
    }

    fn touch(&self, page: u64, kind: u32) -> bool {
        !self.read().resolve(page << ffi::PAGE_BITS, kind as i32).is_null()
    }

    /// The extents: where from, how many pages, the flags, and whether they have been made.
    fn list(&self) -> Vec<(u64, u64, u32, bool)> {
        let kept = !(ffi::P_ANONYMOUS | ffi::P_COW);
        self.read().extents(0, ffi::MEM_PAGES).map(|x| (x.start, x.pages, x.flags & kept, x.entry.is_some())).collect()
    }

    fn fork(&self) -> Space {
        let child = Space::new();
        self.write().copy_on_write_into(&mut child.write(), 0, ffi::MEM_PAGES);
        child
    }
}

impl Drop for Space {
    fn drop(&mut self) {
        // SAFETY: made by `new`, and no guard of it is left.
        unsafe {
            pagetable::mem_destroy(self.0);
            drop(Box::from_raw(self.0));
        }
    }
}

#[test]
fn a_walk_finds_what_is_reserved_around_what_is_made() {
    let space = Space::opened();
    assert!(space.touch(START + 130, ffi::MEM_READ));
    assert_eq!(
        space.list(),
        [(START, 128, RW, false), (START + 128, 64, RW, true), (START + 192, PAGES - 192, RW, false)]
    );
    let held = space.read();
    // A range that begins and ends inside of them.
    let part: Vec<_> = held.extents(START + 100, 50).map(|x| (x.start, x.pages)).collect();
    assert_eq!(part, [(START + 100, 28), (START + 128, 22)]);
    assert!(held.covered(START, PAGES));
    assert!(!held.covered(START, PAGES + 1) && !held.covered(START - 1, 2));
    assert!(!held.is_hole(START + PAGES - 1, 2) && held.is_hole(START + PAGES, 1) && held.is_hole(START - 1, 1));
}

#[test]
fn a_mark_is_kept_for_the_pages_when_they_are_made() {
    let space = Space::opened();
    assert!(space.touch(START + 64, ffi::MEM_READ));
    let marks = [ffi::P_SEALED, ffi::P_LOCKED, ffi::P_DONTFORK, ffi::P_WIPEONFORK];
    for (i, &mark) in marks.iter().enumerate() {
        let at = START + 0x100 * (i as u64 + 1);
        space.write().change_meta(at, 0x100, mark, 0).unwrap();
        assert_eq!(space.read().space().first_with_flags(START, PAGES, mark), Some(at));
        assert!(space.touch(at + 1, ffi::MEM_WRITE));
        assert_eq!(space.read().pt(at + 1).unwrap().flags() & mark, mark, "of what was made");
        // And over a change of the protection, made or not.
        space.write().set_flags(at, 0x100, ffi::P_READ as i32).unwrap();
        assert!(space.touch(at + 0x80, ffi::MEM_READ));
        for page in [at + 1, at + 0x80] {
            assert_eq!(space.read().pt(page).unwrap().flags() & (RW | mark), ffi::P_READ | mark);
        }
        assert!(!space.touch(at + 0x80, ffi::MEM_WRITE));
    }
    // Taken away again from all there is, as `munlockall` does.
    space.write().change_meta(0, ffi::USER_ADDR_MAX_PAGE + 1, 0, ffi::P_LOCKED).unwrap();
    assert_eq!(space.read().space().first_with_flags(START, PAGES, ffi::P_LOCKED), None);
}

#[test]
fn a_guard_over_what_is_reserved_refuses_until_it_is_removed() {
    let space = Space::opened();
    space.write().change_meta(START + 65, 1, ffi::P_GUARD, 0).unwrap();
    assert!(!space.touch(START + 65, ffi::MEM_READ) && !space.touch(START + 65, ffi::MEM_WRITE));
    assert!(space.touch(START + 66, ffi::MEM_READ) && space.touch(START + 64, ffi::MEM_READ));
    space.write().change_meta(START + 65, 1, 0, ffi::P_GUARD).unwrap();
    assert!(space.touch(START + 65, ffi::MEM_WRITE));
}

#[test]
fn a_child_has_of_a_reservation_what_the_parent_said_it_may() {
    let space = Space::opened();
    assert!(space.touch(START + 0x100, ffi::MEM_WRITE));
    space.write().change_meta(START, 0x200, ffi::P_DONTFORK, 0).unwrap();
    space.write().change_meta(START + 0x200, 0x100, ffi::P_LOCKED, 0).unwrap();
    space.write().change_meta(START + 0x300, 0x100, ffi::P_WIPEONFORK, 0).unwrap();
    let child = space.fork();
    assert_eq!(
        child.list(),
        [
            (START + 0x200, 0x100, RW, false),
            (START + 0x300, 0x100, RW | ffi::P_WIPEONFORK, false),
            (START + 0x400, PAGES - 0x400, RW, false)
        ]
    );
    assert!(!child.touch(START + 0x101, ffi::MEM_READ), "neither what was made");
    assert!(!child.touch(START + 0x1ff, ffi::MEM_READ), "nor what was not");
    // And their pages are their own.
    assert!(child.touch(START + 0x200, ffi::MEM_WRITE) && space.touch(START + 0x200, ffi::MEM_WRITE));
    let host = |s: &Space| s.read().pt(START + 0x200).unwrap().host().unwrap();
    assert_ne!(host(&child), host(&space));
}

#[test]
fn what_is_moved_takes_with_it_what_is_reserved() {
    let space = Space::opened();
    assert!(space.touch(START + 0x140, ffi::MEM_WRITE));
    space.write().set_flags(START + 0x200, 0x10, ffi::P_READ as i32).unwrap();
    let to = START + 2 * PAGES;
    space.write().move_pages(START + 0x120, to, 0x100).unwrap();
    let moved: Vec<_> = space.list().into_iter().filter(|x| x.0 >= to).collect();
    assert_eq!(
        moved,
        [
            (to, 0x20, RW, false),
            (to + 0x20, 0x40, RW, true),
            (to + 0x60, 0x80, RW, false),
            (to + 0xe0, 0x10, ffi::P_READ, true),
            // The rest of the leaf that the 16 pages before it are in.
            (to + 0xf0, 0x10, RW, true)
        ]
    );
    assert!(space.read().is_hole(START + 0x120, 0x100), "and it is not where it was");
    assert!(space.touch(to + 0xff, ffi::MEM_WRITE) && !space.touch(START + 0x120, ffi::MEM_READ));
    // All of it is there, so all of it can be unmapped, and one page more cannot.
    assert!(space.write().unmap(to, 0x101).is_err());
    space.write().unmap(to, 0x100).unwrap();
    assert!(space.read().is_hole(to, 0x100));
}

/// What is made counts against the budget, so memory that a guest said it would use
/// little of is made a host page at a time.
#[test]
fn a_touch_makes_as_much_as_was_said_would_be_used() {
    let space = Space::new();
    space.write().map_lazy(START, PAGES, RW).unwrap();
    assert!(space.touch(START + 1001, ffi::MEM_READ));
    let made = |s: &Space| s.list().into_iter().filter(|x| x.3).map(|x| (x.0, x.1)).collect::<Vec<_>>();
    assert_eq!(made(&space), [(START + 1000, 4)]);
    // Opened by an `mprotect`, it is to be used.
    space.write().set_flags(START + 0x1000, PAGES - 0x1000, (RW | ffi::P_EXEC) as i32).unwrap();
    assert!(space.touch(START + 0x1001, ffi::MEM_READ));
    assert_eq!(made(&space), [(START + 1000, 4), (START + 0x1000, 64)]);
    // And what a mapping of more than four megabytes is, which is not said to be little.
    let other = START + 2 * PAGES;
    space.write().map_private(other, 0x401, RW).unwrap();
    space.write().map_private(other + PAGES, 0x400, RW).unwrap();
    assert!(space.touch(other, ffi::MEM_READ));
    assert_eq!(made(&space)[2..], [(other, 64), (other + PAGES, 0x400)]);
}

/// A program that fills a range has it in a few steps, whichever way it goes, and never
/// more than twice what it has used, or a leaf of the page table.
#[test]
fn what_is_filled_is_made_in_larger_and_larger_steps() {
    let last = START + PAGES - 1;
    for (name, page) in [("up", &(|i| START + i) as &dyn Fn(u64) -> u64), ("down", &|i| last - i)] {
        let space = Space::opened();
        let mut steps = Vec::new();
        for i in 0..0x4000 {
            if space.read().pt(page(i)).is_none() {
                assert!(space.touch(page(i), ffi::MEM_WRITE), "{name} {i}");
                steps.push((i, space.list().into_iter().filter(|x| x.3).map(|x| x.1).sum::<u64>()));
            }
        }
        for &(used, made) in &steps {
            assert!(made <= (2 * used).max(64) + 64, "{name}: {made} made with {used} used");
        }
        assert!(steps.len() < 14, "{name}: {steps:?}");
    }
    // Not over the end of the reservation, nor over what is there already.
    let space = Space::opened();
    space.write().map_nothing(START + 0x108, 1, ffi::P_READ).unwrap();
    for page in [START, START + 0x40, START + 0x80] {
        assert!(space.touch(page, ffi::MEM_READ));
    }
    let all: Vec<_> = space.list().into_iter().map(|x| (x.0 - START, x.1, x.3)).collect();
    assert_eq!(all[..5], [(0, 0x40, true), (0x40, 0x80, true), (0xc0, 0x48, false), (0x108, 1, true), (0x109, PAGES - 0x109, false)]);
}

#[test]
fn an_mprotect_stops_at_the_first_page_that_is_not_there() {
    let space = Space::opened();
    let none = ffi::P_NOACCESS;
    assert_eq!(space.write().set_flags(START + PAGES - 0x10, 0x20, none as i32), Err(Errno::ENOMEM));
    assert_eq!(space.list(), [(START, PAGES - 0x10, RW, false), (START + PAGES - 0x10, 0x10, none, false)]);
    // One that starts at such a page changes nothing.
    assert_eq!(space.write().set_flags(START - 1, 0x20, none as i32), Err(Errno::ENOMEM));
    assert_eq!(space.list().len(), 2);
}
