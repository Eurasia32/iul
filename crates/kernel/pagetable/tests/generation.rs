//! What moves the change generation, which is what every thread's cached translations
//! are refused by: a change to a page that a thread may have one of, or one to store
//! through. Everything else that moves it is a miss for each page in use afterwards.

use std::sync::atomic::Ordering;

use pagetable::memlock;
use taskview::ffi;

/// Whether `f` moved it.
fn moves(mmu: *mut ffi::mmu, f: impl FnOnce()) -> bool {
    // SAFETY: the address space of the test, which outlives this.
    let now = || unsafe { (*mmu).changes.load(Ordering::Acquire) };
    let before = now();
    f();
    now() != before
}

#[test]
fn only_what_a_tlb_could_have_moves_the_generation() {
    let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
    unsafe { pagetable::mem_init(mem) };
    let mmu = unsafe { &raw mut (*mem).mmu };
    let with = |f: &mut dyn FnMut(&mut memlock::WriteGuard)| {
        // SAFETY: just made, and this thread holds neither side of its lock.
        let mut held = unsafe { memlock::WriteGuard::new(mem) };
        moves(mmu, || f(&mut held))
    };

    assert!(!with(&mut |held| held.unmap_always(0x1000, 16)), "nothing was there");
    assert!(!with(&mut |held| held.map_lazy(0x4000, 64, ffi::P_READ).unwrap()), "a promise");
    assert!(!with(&mut |held| held.unmap_always(0x4000, 64)), "and taken back");
    let code = ffi::P_READ | ffi::P_EXEC;
    with(&mut |held| {
        held.map_nothing(0x1000, 1, code).unwrap();
        held.map_nothing(0x1001, 1, code | ffi::P_WRITE).unwrap();
    });

    // A block is compiled from each. A store to the second would be seen by the block's
    // being thrown away, so nobody may have a translation that lets it by.
    let mark = |page| {
        // SAFETY: the read lock, which a guest thread holds while it runs.
        let _held = unsafe { memlock::ReadGuard::new(mem) };
        let mut answer = 0;
        let moved = moves(mmu, || answer = unsafe { pagetable::mmu_mark_code_page(mmu, page) });
        (answer, moved)
    };
    assert_eq!(mark(0x1000), (1, false), "no thread can have one to store through");
    assert_eq!(mark(0x1001), (1, true), "one can");
    assert_eq!(mark(0x1001), (0, false), "marked already");
    assert_eq!(mark(0x1002), (-1, false), "not mapped");
    assert!({
        let _held = unsafe { memlock::ReadGuard::new(mem) };
        unsafe { pagetable::mmu_code_page_intact(mmu, 0x1000) }
    });

    assert!(with(&mut |held| held.unmap_always(0x1000, 2)), "these were there");
    unsafe {
        pagetable::mem_destroy(mem);
        drop(Box::from_raw(mem));
    }
}
