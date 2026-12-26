//! A page counts against the budget once, from when it is mapped or opened, and until it
//! is gone, however it was made. The budget is the whole process's, so this is a test
//! binary of its own and one test.

use pagetable::anonbudget::anon_pages_used;
use pagetable::memlock::{Held, ReadGuard, WriteGuard};
use taskview::ffi;

const RW: u32 = ffi::P_READ | ffi::P_WRITE;
const NONE: u32 = ffi::P_NOACCESS;

fn space() -> *mut ffi::mem {
    let mem = Box::into_raw(Box::new(ffi::mem::default()));
    // SAFETY: just made.
    unsafe { pagetable::mem_init(mem) };
    mem
}

/// What should count: what may be used, and is private and anonymous. Of `MAP_NORESERVE`
/// memory what has been made.
fn should(mem: *mut ffi::mem) -> i64 {
    // SAFETY: live, and this thread holds neither side of its lock.
    let held = unsafe { ReadGuard::new(mem) };
    let counts = |x: &pagetable::Extent<'_>| {
        x.flags & ffi::P_ANONYMOUS != 0 && x.flags & NONE == 0 && (x.entry.is_some() || x.flags & ffi::P_NORESERVE == 0)
    };
    held.extents(0, ffi::MEM_PAGES).filter(counts).map(|x| x.pages as i64).sum()
}

#[test]
fn a_page_counts_once_and_until_it_is_gone() {
    let mut seed = 7u64;
    let mut below = |n: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % n
    };
    let start = 0x10_0000u64;
    let (mem, mut children) = (space(), Vec::new());
    // SAFETY: as in `should`; each guard is gone before the next.
    let (read, write) = (|| unsafe { ReadGuard::new(mem) }, || unsafe { WriteGuard::new(mem) });
    for step in 0..6000 {
        // Large ones, for those are reserved, and pieces of them.
        let at = start + 64 * below(1024) + below(3);
        let pages = if below(3) == 0 { 1 + below(0x6000) } else { 1 + below(200) };
        match below(12) {
            0 => write().map_private(at, 0x1001 + below(0x2000), RW).unwrap(),
            1 => write().map_lazy(at, pages, if below(2) == 0 { RW } else { NONE }).unwrap(),
            2 => write().map_nothing(at, pages, if below(3) == 0 { NONE } else { RW }).unwrap(),
            3 => write().map_nothing(at, pages, RW | ffi::P_SHARED).unwrap(),
            4 => write().unmap_always(at, pages),
            5 | 6 => {
                let _ = write().set_flags(at, pages, [RW, NONE, ffi::P_READ][below(3) as usize] as i32);
            }
            7 => write().change_meta(at, pages, ffi::P_DONTFORK, 0).unwrap(),
            8 => {
                let to = start + 0x10_0000;
                write().unmap_always(to, pages);
                write().move_pages(at, to, pages).unwrap();
            }
            9 if children.len() < 3 => {
                let child = space();
                // SAFETY: a space of this test's.
                write().copy_on_write_into(&mut unsafe { WriteGuard::new(child) }, 0, ffi::MEM_PAGES);
                children.push(child);
            }
            9 => {
                // SAFETY: nothing has it any more.
                unsafe { pagetable::mem_destroy(children.remove(0)) };
            }
            _ => {
                for i in 0..1 + below(4) {
                    let _ = read().resolve((at + 100 * i) << ffi::PAGE_BITS, ffi::MEM_WRITE as i32);
                }
            }
        }
        if step % 16 == 0 {
            let want = should(mem) + children.iter().map(|&child| should(child)).sum::<i64>();
            assert_eq!(anon_pages_used(), want, "after step {step}");
        }
    }
    for mem in children.into_iter().chain([mem]) {
        // SAFETY: as above.
        unsafe { pagetable::mem_destroy(mem) };
    }
    assert_eq!(anon_pages_used(), 0, "and nothing is left");
}
