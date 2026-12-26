//! Process-wide anonymous memory budget enforcement at `mmap`/`mremap` time.
//!
//! Kept in its own integration-test binary so reserving three quarters of the
//! global budget never races parallel `address_space` tests.

use asbestos_gadgets as _;
use iul as _;

use guest_errno::Errno;
use mmapcalls::{mm, sys_mmap64, sys_mremap, sys_munmap};
use taskview::ffi;

const PAGE: u64 = 4096;
const RW: u32 = ffi::P_READ | ffi::P_WRITE;
const PRIVATE: u32 = ffi::MMAP_PRIVATE | ffi::MMAP_ANONYMOUS;
const MAYMOVE: u32 = 1;

fn fresh() {
    let task = Box::into_raw(Box::new(taskcalls::blank_task()));
    // SAFETY: `task` was just allocated and is never freed; `mm` is live.
    unsafe {
        (*task).mm.set(Some(mm::mm_new_from(None)));
        taskview::bind_current(task);
    }
}

/// The budget is asked when memory is promised: a page fault has nobody to refuse to.
#[test]
fn memory_is_refused_when_it_is_mapped() {
    fresh();
    let quarter = u64::from(ffi::ANON_MMAP_LIMIT_PAGES) / 4 * PAGE;
    for _ in 0..2 {
        let p = sys_mmap64(0, 3 * quarter, RW, PRIVATE, -1, 0).expect("mmap") as u64;
        assert_eq!(sys_mmap64(0, 2 * quarter, RW, PRIVATE, -1, 0), Err(Errno::ENOMEM));
        assert_eq!(sys_mremap(p, 3 * quarter, 5 * quarter, MAYMOVE, 0), Err(Errno::ENOMEM));
        // Given back by the `munmap`, or the second round has nothing to map.
        sys_munmap(p, 3 * quarter).unwrap();
    }
}
