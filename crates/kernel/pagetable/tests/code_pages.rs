//! A page that a compiled block was read from is marked, for as long as the block can be
//! found: what is stored to it and what unmaps it ask for blocks only if it is.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pagetable::memlock;
use taskview::ffi;

const PAGE: u64 = 0x6000;
const AT: u64 = PAGE << ffi::PAGE_BITS;

/// A store to a page that another thread is compiling from, after the compiler has looked
/// at the page for the last time and before its block is in the index.
///
/// It did not wait until 2026-12-26. It found no block, took the mark off, and the block
/// went in behind it; the page was then unmapped without a look for blocks, and the old
/// block ran in place of what was mapped there next.
#[test]
fn a_store_waits_for_the_block_that_is_being_compiled() {
    let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
    // SAFETY: just made; destroyed at the end, when nothing else has it.
    unsafe { pagetable::mem_init(mem) };
    let (mmu, asbestos) = unsafe { (&raw mut (*mem).mmu, asbestos_blockcache::Asbestos::of((*mem).mmu.asbestos).unwrap()) };
    // SAFETY: this test's address space, of which each thread takes the lock once.
    let reading = || unsafe { memlock::ReadGuard::new(mem) };
    let writing = || unsafe { memlock::WriteGuard::new(mem) };
    writing().map_nothing(PAGE, 1, ffi::P_READ | ffi::P_WRITE | ffi::P_EXEC).unwrap();

    let stored = AtomicBool::new(false);
    let shared = mem.expose_provenance();
    std::thread::scope(|s| {
        // As `block_for` does it.
        let _held = reading();
        let mut cache = asbestos.cache();
        // SAFETY: the read lock is held.
        assert_eq!(unsafe { pagetable::mmu_mark_code_page(mmu, PAGE) }, 1);
        s.spawn(|| {
            // SAFETY: as `reading`; a pointer may not go to another thread as one.
            let mut held = unsafe { memlock::ReadGuard::new(std::ptr::with_exposed_provenance_mut(shared)) };
            assert!(!held.resolve(AT + 0x800, ffi::MEM_WRITE as i32).is_null());
            stored.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!stored.load(Ordering::SeqCst), "the store has gone ahead of the block");
        let header = ffi::fiber_block { addr: AT, end_addr: AT + 7, ..Default::default() };
        let block = ffi::fiber_block::alloc(header, &[0; 4]).unwrap();
        // SAFETY: just made, and nothing else has it.
        unsafe { cache.insert(block.as_ptr()) };
    });
    assert!(asbestos.cache().lookup(AT).is_null(), "and has thrown it away");
    // SAFETY: the read lock is held, for the statement.
    assert!(!unsafe { let _held = reading(); pagetable::mmu_code_page_intact(mmu, PAGE) });

    writing().unmap_always(PAGE, 1);
    unsafe {
        pagetable::mem_destroy(mem);
        drop(Box::from_raw(mem));
    }
}
