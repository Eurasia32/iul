//! `MADV_DONTNEED`: forgetting what a range holds and giving its memory back.
//!
//! What a page reads afterwards depends on what it is, and never on its
//! protection, which `madvise` does not look at:
//!
//! - **private anonymous memory** reads zero;
//! - **a private copy of a file's page** goes, and the file's page shows again
//!   ([`SpaceMut::revert_copy`]). Zeroing one instead corrupted bun's embedded
//!   bytecode cache, which it discards expecting the bytes to page back in;
//! - **a file's page nobody has written, and shared memory**, are left alone:
//!   the bytes are the file's or the object's.
//!
//! # Zeroed, and then given back
//!
//! The host offers no "discard this and read zero". `MADV_DONTNEED` is a hint
//! on Darwin that keeps the bytes, and mapping fresh memory over the range is
//! exact but splits the host mapping in three: an allocator that purges a
//! scattered heap would use up the 64k entries an iOS process may have. So a
//! page is zeroed where it is, and every *host* page wholly inside the range is
//! then marked `MADV_FREE_REUSABLE`. The host may take it back or may not, and
//! it reads zero either way; and from that moment it is not in the
//! `phys_footprint` jetsam compares against the app's limit.
//!
//! Zeroing on its own is what this did until 2026-12-25, which gave nothing
//! back and *committed* every page nothing had touched yet.
//!
//! # And taken back
//!
//! A reusable page that is written again is not counted again by itself: 64 MB
//! discarded and refilled left a footprint of 3 MB, so an embedder watching
//! that number was told of memory it did not have. The host wants to hear of
//! it first (`MADV_FREE_REUSE`). A mapping remembers which host pages it has
//! given back ([`Data::take_back`]), every translation of them goes, and the
//! first store to one comes through `mem_ptr`, which takes it back: one call to
//! the host for each 16 KB used again. A load takes nothing back, and may not
//! hand out a translation a store could use (`translate_write_nofault`).
//!
//! # Which lock
//!
//! Marking a page reusable says its contents do not matter from here on, which
//! has to be true of a store another thread makes: one that landed between the
//! two steps would be read back for as long as the host left the page alone,
//! and then turn to zero. So a range with a host page to give back is done
//! under the write lock, a [`CHUNK`] at a time. A smaller one is only zeroed,
//! under the read lock, where a racing store lands before the zero or after it
//! and stays that way.
//!
//! The write lock was taken once *per page* at first, for a discard bun makes
//! of 248 MB as it exits -- 60 000 of them, each waiting for every JIT thread
//! to leave its quantum, was a stall of seconds on a phone. That range is a
//! file nobody has written: it is looked at under the read lock and left.
//!
//! # Each page is asked once
//!
//! Whether a page is this space's alone is also up to the others who have it:
//! one that exits, calls `execve` or stores to its own copy lets go of the page
//! under *its* lock, whatever this space holds. So [`decide`] asks about each
//! page once, and what it answered is what is done. Asked again on the way, a
//! page could be shared when the ones to zero were picked and single when the
//! ones to replace were, and be neither: 9 in 2000 discards of 4 MB beside a
//! child that was exiting left pages as they were, until 2026-12-25.
//!
//! Either answer is right for a page that changes sides meanwhile. One that was
//! shared is replaced although nobody else has it any more, which costs a page;
//! one that was single stays so, because only this space could share it again.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering, fence};

use guest_errno::Errno;
use taskview::ffi;

use crate::mapping::protect_host_run;
use crate::memlock::host_page_size;
use crate::space::{ReadHeld, Space, SpaceMut};
use crate::{Data, PtEntry};

const PAGE: usize = ffi::PAGE_SIZE as usize;

/// How many pages are done in one hold of the lock: 4 MB, a fraction of a
/// millisecond of zeroing.
const CHUNK: u64 = 1024;

/// What a page needs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    /// Nothing: see the module comment, and a mapping no page of which has
    /// ever been open, whose memory nothing can have written.
    Nothing,
    /// This space's alone, so it is zeroed where it is.
    Zero,
    /// Another address space can still read it: a page of zeroes in its place.
    Fresh,
    /// A private copy of a file's page.
    Revert,
}

/// The answer can change under either side of this space's lock, from `Fresh` to
/// `Zero` and from `Nothing` to any other; see the module comment. [`decide`]
/// is the caller.
fn need(entry: &PtEntry) -> Need {
    let flags = entry.flags();
    let Some(data) = entry.data() else {
        return Need::Nothing;
    };
    if flags & ffi::P_SHARED != 0 {
        return Need::Nothing;
    }
    match entry.file_page() {
        Some((file, _)) if Arc::ptr_eq(file, data) => return Need::Nothing,
        Some(_) => return Need::Revert,
        None => {}
    }
    // Not anonymous and no file's: the vDSO.
    if flags & ffi::P_ANONYMOUS == 0 || !data.opened() {
        Need::Nothing
    } else if entry.only_owner() {
        Need::Zero
    } else {
        Need::Fresh
    }
}

/// What the pages of a range need, for those that need something. A range of a
/// file nobody has written allocates nothing.
fn decide(space: Space<'_>, start: u64, pages: u64) -> Vec<(u64, Need)> {
    space.mapped(start, pages).map(|(page, entry)| (page, need(entry))).filter(|&(_, need)| need != Need::Nothing).collect()
}

/// The pages of [`decide`]'s answer that need `what`.
fn those(decided: &[(u64, Need)], what: Need) -> impl Iterator<Item = u64> + Clone {
    decided.iter().filter(move |&&(_, need)| need == what).map(|&(page, _)| page)
}

/// Pages to zero, next to each other in one mapping.
struct Run<'a> {
    data: &'a Arc<Data>,
    offset: usize,
    len: usize,
    /// Some of them are closed to the guest, and may be to the host.
    closed: bool,
}

impl Run<'_> {
    /// The whole host pages of it, as an offset and a length: what can be given
    /// back without touching a neighbour. The last host page of the mapping
    /// counts as whole when the run reaches the mapping's end, since what is
    /// past that is nobody's.
    fn host_pages(&self) -> Option<(usize, usize)> {
        if self.data.in_shared_host_page() {
            return None;
        }
        let host_page = host_page_size();
        let from = self.offset.next_multiple_of(host_page);
        let end = self.offset + self.len;
        let to = if end == self.data.size() { end.next_multiple_of(host_page) } else { end / host_page * host_page };
        (to > from).then(|| (from, to - from))
    }
}

/// Tell the host the zeroes at `at` need not be kept, answering whether it
/// took them. A refusal leaves them, which is what the guest reads either way.
fn give_back_to_host(at: *mut u8, len: usize) -> bool {
    // SAFETY: whole host pages of a mapping this crate made, all zero.
    unsafe { libc::madvise(at.cast(), len, libc::MADV_FREE_REUSABLE) == 0 }
}

/// Tell the host that whole pages given back are in use again. It is only what
/// the pages are counted as: nothing in them changes, and a refusal leaves the
/// count short.
pub(crate) fn take_back_from_host(at: *mut u8, len: usize) {
    // SAFETY: whole host pages of a mapping this crate made; no contents change.
    unsafe { libc::madvise(at.cast(), len, libc::MADV_FREE_REUSE) };
}

/// Every [`Run`] of some pages, in order, until `f` fails.
fn runs<'a>(
    entries: impl Iterator<Item = &'a PtEntry>,
    mut f: impl FnMut(Run<'a>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut run: Option<Run<'a>> = None;
    for entry in entries {
        let data = entry.data().expect("a mapped page has a mapping");
        let closed = entry.flags() & ffi::P_RWX == 0;
        match &mut run {
            Some(r) if Arc::ptr_eq(r.data, data) && r.offset + r.len == entry.offset() => {
                r.len += PAGE;
                r.closed |= closed;
            }
            _ => {
                if let Some(done) = run.replace(Run { data, offset: entry.offset(), len: PAGE, closed }) {
                    f(done)?;
                }
            }
        }
    }
    run.map_or(Ok(()), f)
}

/// Which side of `mem->lock` the caller holds while zeroing pages.
///
/// Carried as a type rather than a `bool`: [`ZeroLock::Write`] is what makes
/// non-atomic `write_bytes` and `MADV_FREE_REUSABLE` sound (no other thread of
/// this space is running or compiling, and every page is verified to belong to
/// this space alone).
#[derive(Clone, Copy)]
enum ZeroLock<'a, 'b> {
    Read(&'a ReadHeld),
    Write(&'a SpaceMut<'b>),
}

impl<'a> ZeroLock<'a, '_> {
    fn space(self) -> Space<'a> {
        match self {
            ZeroLock::Read(held) => held.space(),
            ZeroLock::Write(space) => space.space(),
        }
    }

    fn give_back(self) -> bool {
        matches!(self, ZeroLock::Write(_))
    }

    fn unmark_code(self, page: u64, entry: &PtEntry) -> bool {
        match self {
            ZeroLock::Read(held) => {
                assert!(
                    entry.flags() & ffi::P_ANONYMOUS != 0 && entry.data().is_some_and(|d| d.opened()),
                    "read-side zero on a non-anonymous or unopened page {page:#x}"
                );
                unmark_read(held, page, entry)
            }
            ZeroLock::Write(space) => {
                // `ZeroLock::Write` uses non-atomic `write_bytes`, which is only
                // sound when no other address space maps the page and the mapping
                // is open to the host.
                assert!(
                    entry.only_owner() && entry.data().is_some_and(|d| d.opened()),
                    "exclusive zero on a shared or unopened page {page:#x}"
                );
                let had = entry.flags.fetch_and(!ffi::P_CODE, Ordering::AcqRel);
                space.invalidate(page, had);
                had & ffi::P_CODE != 0
            }
        }
    }

    fn changed(self) {
        match self {
            ZeroLock::Read(held) => held.changed(),
            ZeroLock::Write(space) => space.changed(),
        }
    }
}

/// Zero `pages`, under whichever side of `mem->lock` `lock` witnesses.
///
/// The pages and not a question about them, since it goes over them twice: one
/// that is zeroed is one whose blocks went.
///
/// Compiled blocks of a page go before its bytes do, in the order `mem_ptr`
/// has for a store and for its reason: a compile racing with this has either
/// inserted its block, which is invalidated, or will find the mark gone.
fn zero(lock: ZeroLock<'_, '_>, pages: impl Iterator<Item = u64> + Clone) -> Result<(), Errno> {
    let space = lock.space();
    let entries = pages.filter_map(move |page| Some((page, space.pt(page)?)));
    let mut code = false;
    for (page, entry) in entries.clone() {
        code |= lock.unmark_code(page, entry);
    }
    // A translation a store could use must not outlive the giving back either:
    // under the write lock, so no thread runs on one until it is let go.
    if code || lock.give_back() {
        lock.changed();
        fence(Ordering::SeqCst);
    }
    runs(entries.map(|(_, entry)| entry), |run| {
        let at = run.data.host().cast::<u8>().wrapping_add(run.offset);
        if run.closed
            && !run.data.in_shared_host_page()
            && protect_host_run(at as usize, run.len, libc::PROT_READ | libc::PROT_WRITE) < 0
        {
            return Err(Errno::EAGAIN);
        }
        // Written, so taken back -- but for what is to be given back below.
        let end = run.offset + run.len;
        let whole = run.host_pages().filter(|_| lock.give_back());
        // `whole` may run past the end, to that of the mapping's last host page.
        let (from, to) = whole.map_or((end, end), |(from, len)| (from, end.min(from + len)));
        for (at, len) in [(run.offset, from - run.offset), (to, end - to)] {
            if len > 0 {
                run.data.take_back(at, len);
            }
        }
        match lock {
            ZeroLock::Write(_) => {
                // SAFETY: mapped anonymous pages within `run.data` (`offset + len <= size`),
                // writable on the host (each page either has `P_RWX != 0`, lives in a RW
                // `copies::Slot`, or had `run.closed` and was just raised to RW above).
                // `ZeroLock::Write` proves `mem->lock` is held for writing -- excluding all
                // same-space readers, writers and block compilers -- and `unmark_code` above
                // asserted `only_owner()` on every page, so no other space maps these bytes.
                unsafe { at.write_bytes(0, run.len) };
            }
            ZeroLock::Read(_) => {
                // Another thread may be compiling from them, which reads them as
                // `&[AtomicU32]`, or another space may map them (`zero_shared`).
                // Only here: done so for every page, discarding 64 MB over and over
                // took 1.4 times the CPU time (macOS arm64, 2026-12-27).
                debug_assert!(run.len.is_multiple_of(size_of::<AtomicU32>()));
                debug_assert!(at.cast::<AtomicU32>().is_aligned());
                // SAFETY: mapped anonymous pages within `run.data`, kept mapped by
                // `mem->lock` (read side) and writable on the host (each page either has
                // `P_RWX != 0`, lives in a RW `copies::Slot`, or had `run.closed` and was
                // just raised to RW above); 4 KB page alignment and length satisfy
                // `AtomicU32` layout, and relaxed atomic stores avoid data races against
                // concurrent `&CodePage` and atomic accesses.
                let words = unsafe { std::slice::from_raw_parts(at.cast::<AtomicU32>(), run.len / size_of::<AtomicU32>()) };
                words.iter().for_each(|word| word.store(0, Ordering::Relaxed));
            }
        }
        if let Some((offset, len)) = whole
            && give_back_to_host(run.data.host().cast::<u8>().wrapping_add(offset), len)
        {
            run.data.gave_back(offset, len);
        }
        Ok(())
    })
}

/// Atomically retire any compiled blocks on `page` and clear `P_CODE` under the
/// block-cache lock (under `mem->lock` read side), maintaining the invariant that
/// any page with indexed blocks carries `P_CODE`.
fn unmark_read(held: &ReadHeld, page: u64, entry: &PtEntry) -> bool {
    if entry.flags.load(Ordering::Acquire) & ffi::P_CODE == 0 {
        return false;
    }
    let mut had_code = false;
    held.page_written(page, || {
        had_code = entry.flags.fetch_and(!ffi::P_CODE, Ordering::AcqRel) & ffi::P_CODE != 0;
    });
    had_code
}

/// [`zero`], beside threads that run and compile. One may have compiled a block from a
/// page between the mark's going and the zeroes, and the guest has no `IC IVAU` to do
/// for this, so what there is of each page goes once more when the zeroes are there --
/// those that got them, if not all did.
fn zero_while_read(held: &ReadHeld, pages: impl Iterator<Item = u64> + Clone) -> Result<(), Errno> {
    let done = zero(ZeroLock::Read(held), pages.clone());
    pages.for_each(|page| held.code_changed(page));
    done
}

/// `MADV_REMOVE` of shared anonymous memory: the pages of the object are
/// zeroed, for everybody who maps it. Not given back to the host: the other
/// processes go on storing to them, and no lock of this space stops that.
pub(crate) fn zero_shared(held: &ReadHeld, start: u64, pages: u64) -> Result<(), Errno> {
    let shared = |entry: &PtEntry| {
        entry.flags() & ffi::P_SHARED != 0
            && entry.flags() & ffi::P_ANONYMOUS != 0
            && entry.data().is_some_and(|data| data.opened())
    };
    let mut found = held.space().mapped(start, pages).filter(|(_, entry)| shared(entry)).map(|(page, _)| page);
    loop {
        // A piece at a time, so that the list of a large object is not one.
        let some: Vec<u64> = found.by_ref().take(CHUNK as usize).collect();
        if some.is_empty() {
            return Ok(());
        }
        zero_while_read(held, some.iter().copied())?;
    }
}

/// Discard the first [`CHUNK`] of what is mapped in the range, and answer where
/// to go on from; `None` when there is no more. `EAGAIN` when the host has no
/// memory for a page that has to be replaced.
pub(crate) fn chunk(held: &mut ReadHeld, start: u64, pages: u64) -> Result<Option<u64>, Errno> {
    let end = start + pages;
    let Some((start, _)) = held.space().mapped(start, pages).next() else {
        return Ok(None);
    };
    let pages = CHUNK.min(end - start);
    let decided = decide(held.space(), start, pages);
    let mut exclusive = decided.iter().any(|&(_, need)| need != Need::Zero);
    if !exclusive {
        let space = held.space();
        runs(those(&decided, Need::Zero).filter_map(|page| space.pt(page)), |run| {
            exclusive |= run.host_pages().is_some();
            Ok(())
        })?;
    }
    if exclusive {
        held.upgraded(|space| space.discard(start, pages))?;
    } else {
        // Decided under the lock that is still held.
        zero_while_read(held, those(&decided, Need::Zero))?;
    }
    Ok((start + pages < end).then_some(start + pages))
}

/// Pages next to each other to replace with zeroes, with one set of flags.
struct Fresh {
    start: u64,
    pages: u64,
    flags: u32,
}

impl SpaceMut<'_> {
    /// Discard a range, all of it, whatever its pages need. That is decided
    /// here, and not with the caller: the lock was down on the way.
    fn discard(&mut self, start: u64, pages: u64) -> Result<(), Errno> {
        let decided = decide(self.space(), start, pages);
        self.carry_out(&decided)
    }

    /// Do what [`decide`] said, under the write lock it was said under.
    fn carry_out(&mut self, decided: &[(u64, Need)]) -> Result<(), Errno> {
        let alone = those(decided, Need::Zero);
        zero(ZeroLock::Write(self), alone)?;
        for page in those(decided, Need::Revert) {
            self.revert_copy(page);
        }
        let mut fresh: Vec<Fresh> = Vec::new();
        for page in those(decided, Need::Fresh) {
            let Some(entry) = self.space().pt(page) else {
                continue;
            };
            let flags = entry.flags() & !(ffi::P_COW | ffi::P_CODE);
            match fresh.last_mut() {
                Some(f) if f.start + f.pages == page && f.flags == flags => f.pages += 1,
                _ => fresh.push(Fresh { start: page, pages: 1, flags }),
            }
        }
        for f in fresh {
            // Slots for less than a host page of them, which `map_nothing`
            // would make a host mapping for.
            if (f.pages as usize) * PAGE < host_page_size() {
                for page in f.start..f.start + f.pages {
                    let slot = crate::copies::alloc().ok_or(Errno::EAGAIN)?;
                    self.map_copy(page, slot, f.flags);
                }
            } else {
                self.map_nothing(f.start, f.pages, f.flags).map_err(|_| Errno::EAGAIN)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memlock::{Held, ReadGuard, WriteGuard};
    use std::ffi::c_int;

    const RW: u32 = ffi::P_READ | ffi::P_WRITE;

    fn space() -> *mut ffi::mem {
        let mem: *mut ffi::mem = Box::into_raw(Box::new(ffi::mem::default()));
        // SAFETY: just made.
        unsafe { crate::mem_init(mem) };
        mem
    }

    /// The other side of a fork lets go of its pages after they were found
    /// shared and before anything was done about it, which its own lock lets it
    /// do at any moment. They read zero all the same, and nothing compiled from
    /// them is left.
    #[test]
    fn a_page_found_shared_is_discarded_whoever_has_it_by_then() {
        const FIRST: u64 = 0x1000;
        const PAGES: u64 = 64;
        let (parent, child) = (space(), space());
        // SAFETY: both live until the end, and no guard is held across another
        // of the same space.
        let write = |mem| unsafe { WriteGuard::new(mem) };
        let word = |page: u64, kind: u32| {
            // SAFETY: as `write`.
            let host = unsafe { ReadGuard::new(parent) }.resolve(page << ffi::PAGE_BITS, kind as c_int);
            assert!(!host.is_null(), "page {page:#x}");
            host.cast::<u64>()
        };
        write(parent).map_nothing(FIRST, PAGES, RW).unwrap();
        for page in FIRST..FIRST + PAGES {
            // SAFETY: a mapped page, and this thread is the only one here.
            unsafe { word(page, ffi::MEM_WRITE).write(0xdead) };
        }
        // All but the last sixteen are shared.
        write(parent).copy_on_write_into(&mut write(child), FIRST, PAGES - 16);
        // SAFETY: the parent's, live as it is.
        let p = parent;
        let parent_mmu = unsafe { &raw mut (*p).mmu };
        let jit = unsafe { asbestos_blockcache::Asbestos::of((*parent_mmu).asbestos) }.unwrap();
        for page in [FIRST, FIRST + PAGES - 1] {
            let _read = unsafe { ReadGuard::new(parent) };
            assert!(unsafe { crate::mmu_mark_code_page(parent_mmu, page) } >= 0);
            let addr = page << ffi::PAGE_BITS;
            let header = ffi::fiber_block::new(addr, addr + 3);
            let block = ffi::fiber_block::alloc(header, &[0; 8]).unwrap();
            // SAFETY: a block nothing else has.
            unsafe { jit.cache().insert(block.as_ptr()) };
        }

        let mut held = write(parent);
        let decided = decide(held.space(), FIRST, PAGES);
        assert_eq!(those(&decided, Need::Fresh).count() as u64, PAGES - 16);
        write(child).unmap_always(FIRST, PAGES);
        assert!(held.pt(FIRST).unwrap().only_owner(), "the parent's alone now");
        held.space_mut().carry_out(&decided).unwrap();
        drop(held);

        for page in FIRST..FIRST + PAGES {
            // SAFETY: as above.
            assert_eq!(unsafe { word(page, ffi::MEM_READ).read() }, 0, "page {page:#x} kept what it held");
        }
        assert!(!jit.page_has_blocks(FIRST) && !jit.page_has_blocks(FIRST + PAGES - 1), "a block outlived its page");
        for mem in [child, parent] {
            // SAFETY: nothing holds either's lock.
            unsafe {
                crate::mem_destroy(mem);
                drop(Box::from_raw(mem));
            }
        }
    }
}
