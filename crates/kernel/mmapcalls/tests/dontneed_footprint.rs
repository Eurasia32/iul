//! `MADV_DONTNEED` lowers the memory the host charges this process for.
//!
//! `phys_footprint` is what jetsam compares against an app's limit, so it is
//! the number the advice is for. Its own binary with one `#[test]`, because the
//! number is the whole process's.
//!
//! Until 2026-12 the advice zeroed every page in place, which *committed* the
//! ones nothing had touched: 256 MB of them went from nothing to 256 MB.

use asbestos_gadgets as _;
use iul as _;

use mmapcalls::{mm, sys_madvise, sys_mmap64};
use taskview::ffi;

const MB: u64 = 1 << 20;
const LEN: u64 = 64 * MB;
const DONTNEED: u32 = 4;

/// Bytes the host charges this process for.
fn footprint() -> u64 {
    let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    // SAFETY: flavour 2 fills a `rusage_info_v2`.
    let r = unsafe { libc::proc_pid_rusage(libc::getpid(), 2, (&raw mut info).cast()) };
    assert_eq!(r, 0, "proc_pid_rusage: {}", std::io::Error::last_os_error());
    info.ri_phys_footprint
}

#[test]
fn dontneed_gives_memory_back_and_takes_none() {
    let task = Box::into_raw(Box::new(taskcalls::blank_task()));
    unsafe { (*task).mm.set(Some(mm::mm_new_from(None))) };
    // SAFETY: just made, and never freed.
    unsafe { taskview::bind_current(task) };
    let map = || {
        sys_mmap64(0, LEN, ffi::P_READ | ffi::P_WRITE, ffi::MMAP_PRIVATE | ffi::MMAP_ANONYMOUS, -1, 0).unwrap() as u64
    };
    let slack = LEN / 8;

    let untouched = map();
    let before = footprint();
    sys_madvise(untouched, LEN, DONTNEED).unwrap();
    let after = footprint();
    assert!(after < before + slack, "pages nothing had touched were committed: {before} -> {after}");

    let used = map();
    let block = vec![0x5au8; MB as usize];
    for at in (used..used + LEN).step_by(MB as usize) {
        assert_eq!(usercopy::usermem::write_current(at, &block), 0);
    }
    let full = footprint();
    assert!(full > before + LEN - slack, "the pages were written: {before} -> {full}");
    sys_madvise(used, LEN, DONTNEED).unwrap();
    let after = footprint();
    assert!(after < before + slack, "written pages were kept: {before}, {full} -> {after}");

    // And they come back as memory, what is written of it charged for again:
    // a number that stayed low would have an embedder think there is room.
    let half = used + LEN / 2;
    for at in (used..half).step_by(MB as usize) {
        assert_eq!(usercopy::usermem::write_current(at, &block), 0);
    }
    let mut last = [0xffu8; 2];
    assert_eq!(usercopy::usermem::read_current(used + LEN - 2, &mut last), 0);
    assert_eq!(last, [0; 2]);
    let now = footprint();
    let expected = before + LEN / 2;
    assert!(now > expected - slack && now < expected + slack, "half written again: {before} -> {now}");
    for at in (half..used + LEN).step_by(MB as usize) {
        assert_eq!(usercopy::usermem::write_current(at, &block), 0);
    }
    assert_eq!(usercopy::usermem::read_current(used + LEN - 2, &mut last), 0);
    assert_eq!(last, [0x5a; 2]);
    let full = footprint();
    assert!(full > before + LEN - slack, "written again: {before} -> {full}");
}
