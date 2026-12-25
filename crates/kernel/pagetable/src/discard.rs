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

use std::ffi::CStr;
use std::sync::Arc;
use std::sync::atomic::{Ordering, fence};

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

    fn zero(&self, give_back: bool) -> Result<(), Errno> {
        let at = self.data.host().cast::<u8>().wrapping_add(self.offset);
        if self.closed && protect_host_run(at as usize, self.len, libc::PROT_READ | libc::PROT_WRITE) < 0 {
            return Err(Errno::EAGAIN);
        }
        // Written, so taken back -- but for what is to be given back below.
        let end = self.offset + self.len;
        let whole = self.host_pages().filter(|_| give_back);
        // `whole` may run past the end, to that of the mapping's last host page.
        let (from, to) = whole.map_or((end, end), |(from, len)| (from, end.min(from + len)));
        for (at, len) in [(self.offset, from - self.offset), (to, end - to)] {
            if len > 0 {
                self.data.take_back(at, len);
            }
        }
        // SAFETY: mapped pages of memory this crate mapped, under the lock that
        // keeps them so, and open to the host: `opened`, or raised just above.
        unsafe { at.write_bytes(0, self.len) };
        if let Some((offset, len)) = whole
            && give_back_to_host(self.data.host().cast::<u8>().wrapping_add(offset), len)
        {
            self.data.gave_back(offset, len);
        }
        Ok(())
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

/// Every [`Run`] of the pages `pick` takes, in order, until `f` fails.
fn runs<'a>(
    space: Space<'a>,
    (start, pages): (u64, u64),
    pick: impl Fn(&PtEntry) -> bool,
    mut f: impl FnMut(Run<'a>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut run: Option<Run<'a>> = None;
    for (_, entry) in space.mapped(start, pages).filter(|(_, entry)| pick(entry)) {
        let data = entry.data().expect("a mapped page has a mapping");
        let closed = entry.flags() & ffi::P_RWX == 0;
        match &mut run {
            Some(r) if Arc::ptr_eq(r.data, data) && r.offset + r.len == entry.offset => {
                r.len += PAGE;
                r.closed |= closed;
            }
            _ => {
                if let Some(done) = run.replace(Run { data, offset: entry.offset, len: PAGE, closed }) {
                    f(done)?;
                }
            }
        }
    }
    run.map_or(Ok(()), f)
}

fn alone(entry: &PtEntry) -> bool {
    need(entry) == Need::Zero
}

/// Zero the pages of a range `pick` takes, under whichever side of the lock
/// `invalidate` and `changed` are methods of.
///
/// Compiled blocks of a page go before its bytes do, in the order `mem_ptr`
/// has for a store and for its reason: a compile racing with this has either
/// inserted its block, which is invalidated, or will find the mark gone.
fn zero(
    space: Space<'_>,
    range: (u64, u64),
    pick: impl Fn(&PtEntry) -> bool,
    give_back: bool,
    invalidate: impl Fn(u64),
    changed: impl Fn(),
) -> Result<(), Errno> {
    let mut code = false;
    for (page, entry) in space.mapped(range.0, range.1).filter(|(_, entry)| pick(entry)) {
        invalidate(page);
        code |= entry.flags.fetch_and(!ffi::P_CODE, Ordering::AcqRel) & ffi::P_CODE != 0;
    }
    // A translation a store could use must not outlive the giving back either:
    // under the write lock, so no thread runs on one until it is let go.
    if code || give_back {
        changed();
        fence(Ordering::SeqCst);
    }
    runs(space, range, pick, |run| run.zero(give_back))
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
    zero(held.space(), (start, pages), shared, false, |page| held.invalidate(page), || held.changed())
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
    let (mut in_place, mut exclusive) = (false, false);
    for (_, entry) in held.space().mapped(start, pages) {
        match need(entry) {
            Need::Nothing => {}
            Need::Zero => in_place = true,
            Need::Fresh | Need::Revert => exclusive = true,
        }
    }
    if in_place && !exclusive {
        runs(held.space(), (start, pages), alone, |run| {
            exclusive |= run.host_pages().is_some();
            Ok(())
        })?;
    }
    if exclusive {
        held.upgraded(|space| space.discard(start, pages))?;
    } else if in_place {
        zero(held.space(), (start, pages), alone, false, |page| held.invalidate(page), || held.changed())?;
    }
    Ok((start + pages < end).then_some(start + pages))
}

/// Pages next to each other to replace with zeroes, with one set of flags.
struct Fresh {
    start: u64,
    pages: u64,
    flags: u32,
    name: Option<&'static CStr>,
}

impl SpaceMut<'_> {
    /// Discard a range, all of it, whatever its pages need. What each needs is
    /// asked again here: the lock was down on the way.
    fn discard(&mut self, start: u64, pages: u64) -> Result<(), Errno> {
        zero(self.space(), (start, pages), alone, true, |page| self.invalidate(page), || self.changed())?;
        let mut copies = Vec::new();
        let mut fresh: Vec<Fresh> = Vec::new();
        for (page, entry) in self.space().mapped(start, pages) {
            match need(entry) {
                Need::Nothing | Need::Zero => {}
                Need::Revert => copies.push(page),
                Need::Fresh => {
                    let flags = entry.flags() & !(ffi::P_COW | ffi::P_CODE);
                    match fresh.last_mut() {
                        Some(f) if f.start + f.pages == page && f.flags == flags => f.pages += 1,
                        _ => {
                            let name = entry.data().and_then(|d| d.name());
                            fresh.push(Fresh { start: page, pages: 1, flags, name });
                        }
                    }
                }
            }
        }
        for page in copies {
            self.revert_copy(page);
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
                if let (Some(name), Some(data)) = (f.name, self.space().pt(f.start).and_then(|e| e.data())) {
                    data.set_name(name);
                }
            }
        }
        Ok(())
    }
}
