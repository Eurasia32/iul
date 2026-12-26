//! Lazy address-space reservations and hole finding.

use std::ffi::c_uint;

use guest_errno::Errno;
use taskview::ffi;

use crate::mapping::charged;
use crate::{P_META, anonbudget};
use crate::space::{Space, SpaceMut};
use crate::tree::{self, LEAF_PAGES, below};

// ---------------------------------------------------------------------------
// Reservations
// ---------------------------------------------------------------------------

/// Above how many pages private anonymous memory that is to be used is only promised, and
/// made as it is touched: 4 MB. Of less, most is about to be used. A thread's stack is 8 MB,
/// of which most threads use a few pages, and V8 opens the 256 MB it reserves for code. Each
/// page of both had an entry until 2026-12-26, copied for each `fork`.
///
/// Memory that is filled costs the same on either side of this, from 1 MB to 64
/// (`anon_bench`, macOS, 2026-12-26). Of 8 MB of which five pages are used, the `mmap`, the
/// use and the `munmap` took 52 us made at once and 7 as it is touched.
pub(crate) const MADE_AT_ONCE: u64 = 1024;

/// How many pages a touch makes at the most: 16 MB.
const LARGEST_STEP: u64 = 4096;

/// How many pages a touch makes: a leaf of the page table, 256 KB, for one fault and one
/// mapping of the host's.
const DENSE: u64 = LEAF_PAGES as u64;

/// And of `MAP_NORESERVE` memory: a page of the host's, which is what a touch costs
/// whatever is asked. JSC reserves 512 GB and touches a page here and there, and what is
/// made counts against the budget of anonymous pages.
const SPARSE: u64 = 4;

const NO_ROOM: fn(std::collections::TryReserveError) -> Errno = |_| Errno::ENOMEM;

/// Whether the pages of a reservation with these flags count against the budget before
/// they are made.
pub(crate) fn counts(flags: u32) -> bool {
    charged(flags) && flags & ffi::P_NORESERVE == 0
}

impl Space<'_> {
    /// How many pages of a range count and have not been made. A page counts once: by its
    /// entry if it has one, and otherwise by what is reserved there.
    pub(crate) fn promised(self, start: u64, pages: u64) -> u64 {
        let end = start.saturating_add(pages);
        let mut there = ffi::ending_after(self.reservations, start).iter().take_while(|r| r.start < end);
        // Most have none, and then nothing is walked.
        if !there.any(|r| counts(r.flags)) {
            return 0;
        }
        self.extents(start, pages).filter(|x| x.entry.is_none() && counts(x.flags)).map(|x| x.pages).sum()
    }

    /// How many pages in `[start, start + pages)` currently count against the
    /// anonymous-page budget (both mapped pages and promised reservations).
    pub(crate) fn charged_pages(self, start: u64, pages: u64) -> u64 {
        let mapped = self.mapped(start, pages).filter(|(_, e)| charged(e.flags())).count() as u64;
        mapped + self.promised(start, pages)
    }
}

/// No TLB has a translation of a page that is only reserved, so none of this moves the
/// change generation.
impl SpaceMut<'_> {
    /// An address range promised but not yet backed -- V8's heap cage,
    /// reserved `PROT_NONE` and committed a chunk at a time.
    ///
    /// **It replaces whatever the range held**, mapped or reserved, which is
    /// `MAP_FIXED`'s rule. Until 2026-12-25 it only recorded the range, so a mapped page
    /// under it kept its bytes and its protection, and an earlier reservation under it
    /// answered first.
    ///
    /// Private memory only: each address space commits pages of its own, so a
    /// reservation has no page for two of them to share.
    ///
    /// `MAP_NORESERVE` memory: it counts when it is touched, or opened by an `mprotect`.
    pub fn map_lazy(&mut self, start: u64, pages: u64, flags: c_uint) -> Result<(), Errno> {
        self.promise(start, pages, flags | ffi::P_NORESERVE)
    }

    /// Private anonymous memory for the guest to use: made now, or as it is touched if it
    /// is more than [`MADE_AT_ONCE`]. It counts from now on either way, as Linux commits
    /// to it: what stops a guest that maps more than there is, is the `mmap`.
    pub fn map_private(&mut self, start: u64, pages: u64, flags: c_uint) -> Result<(), Errno> {
        if pages <= MADE_AT_ONCE || flags & ffi::P_GROWSDOWN != 0 {
            return self.map_nothing(start, pages, flags);
        }
        self.promise(start, pages, flags)
    }

    fn promise(&mut self, start: u64, pages: u64, flags: c_uint) -> Result<(), Errno> {
        debug_assert_eq!(flags & ffi::P_SHARED, 0, "a shared reservation");
        // For this one and for the piece that replacing may split off another, before
        // anything is taken away.
        self.reservations.room(2).map_err(NO_ROOM)?;
        if !self.space().is_hole(start, pages) {
            self.clear_range(start, pages);
        }
        let flags = (flags | ffi::P_ANONYMOUS) & !ffi::P_GROWSDOWN;
        self.reservations.add([ffi::Reservation { start, pages, flags }].into_iter()).map_err(NO_ROOM)?;
        if counts(flags) {
            anonbudget::anon_pages_add(pages);
        }
        Ok(())
    }

    /// Remove or split reservations in `[start, start + pages)`, refunding
    /// any promised anonymous budget (including any split tail dropped on OOM).
    pub(crate) fn remove_reservations(&mut self, start: u64, pages: u64) {
        if pages == 0 {
            return;
        }
        anonbudget::anon_pages_sub(self.space().promised(start, pages));
        if let Some(dropped) = self.reservations.remove(start, pages)
            && counts(dropped.flags)
        {
            let mapped = self.space().mapped(dropped.start, dropped.pages).count() as u64;
            anonbudget::anon_pages_sub(dropped.pages.saturating_sub(mapped));
        }
    }

    /// The part of an `mprotect` that is about what is reserved. Also of what lies under
    /// pages that have been made: there it says nothing, and an edge at each such page
    /// would be one more range.
    pub(crate) fn protect_reserved(&mut self, start: u64, pages: u64, flags: c_uint) -> Result<(), Errno> {
        let before = self.space().promised(start, pages);
        self.change_reserved(start, pages, |r| r.flags = flags | (r.flags & P_META))?;
        let now = self.space().promised(start, pages);
        anonbudget::anon_pages_add(now.saturating_sub(before));
        anonbudget::anon_pages_sub(before.saturating_sub(now));
        Ok(())
    }

    pub(crate) fn change_reserved(&mut self, start: u64, pages: u64, f: impl Fn(&mut ffi::Reservation)) -> Result<(), Errno> {
        self.reservations.change(start, pages, f).map_err(NO_ROOM)
    }

    /// Make `[start, end)`, all of it reserved and none of it made, with the flags it has.
    /// Whether there is a page at `start` now: a refusal of the host's leaves what it is of
    /// reserved, to be made when it is touched.
    ///
    /// And the rest of the leaves of the page table that it begins and ends in, as far as
    /// they belong to the same non-NORESERVE reservation. A heap that grows into its
    /// reservation a page at a time, as one of glibc's does, was a host mapping for each
    /// page until 2026-12-26.
    pub(crate) fn make_reserved(&mut self, start: u64, end: u64) -> bool {
        if start >= end {
            return false;
        }
        let space = self.space();
        let can_coalesce = |f: u32| f & ffi::P_NORESERVE == 0 || f & ffi::P_NOACCESS != 0;
        let start_flags = space.find_reservation(start).map(|r| r.flags).filter(|&f| can_coalesce(f));
        let end_flags = space.find_reservation(end - 1).map(|r| r.flags).filter(|&f| can_coalesce(f));
        let at = match start_flags {
            Some(f) => (start - start % DENSE..start)
                .rev()
                .take_while(|p| space.pt(*p).is_none() && space.find_reservation(*p).is_some_and(|r| r.flags == f))
                .last()
                .unwrap_or(start),
            None => start,
        };
        let last = match end_flags {
            Some(f) => (end..end.next_multiple_of(DENSE))
                .take_while(|p| space.pt(*p).is_none() && space.find_reservation(*p).is_some_and(|r| r.flags == f))
                .last()
                .map_or(end, |p| p + 1),
            None => end,
        };
        let mut at = at;
        while let Some(r) = self.space().find_reservation(at).and_then(|r| r.within(at, last)) {
            if self.map_nothing_in_reservation(at, r.pages, r.flags & !ffi::P_NORESERVE).is_err() {
                break;
            }
            at = r.end();
        }
        self.space().pt(start).is_some()
    }

    /// Make the reserved page `page`, which something has touched, and with it as many of
    /// those around it as the reservation says, up to what has been made already.
    ///
    /// Nothing if the page is not reserved any more, has been made, or the access
    /// is forbidden by the reservation's flags.
    pub(crate) fn commit_reserved(&mut self, page: u64, kind: std::ffi::c_int) {
        let space = self.space();
        let free = |p: &u64| space.pt(*p).is_none();
        let Some(r) = space.find_reservation(page).filter(|_| free(&page)) else {
            return;
        };
        if !crate::fault::reservation_allows(r.flags, kind) {
            return;
        }
        let around = match r.flags {
            flags if flags & (ffi::P_NOACCESS | ffi::P_GUARD) != 0 => 1,
            flags if flags & ffi::P_NORESERVE != 0 => SPARSE,
            _ => DENSE,
        };
        let first = page - page % around;
        let (mut low, mut high) = (first.max(r.start), (first + around).min(r.end()));
        if around == DENSE {
            // And as much again as has been made next to that: a program that fills a range
            // has all of it in a few steps, where each took a leaf's worth, and one that
            // uses a little of it pays for no more than twice that.
            let made = |p: &u64| (r.start..r.end()).contains(p) && !free(p);
            let most = (LARGEST_STEP / around - 1) as usize;
            let below = (1..).map_while(|n| first.checked_sub(n * around)).take(most).take_while(made).count() as u64;
            let above = (1..).map(|n| first + n * around).take(most).take_while(made).count() as u64;
            let max_extra = LARGEST_STEP - around;
            let grow_low = (above * around).min(max_extra);
            let grow_high = (below * around).min(max_extra - grow_low);
            low = low.saturating_sub(grow_low).max(r.start);
            high = (high + grow_high).min(r.end());
        }
        let from = tree::last_mapped(space.root, low, page).map_or(low, |p| p + 1);
        let end = space.mapped(page, high - page).next().map_or(high, |(p, _)| p);
        let flags = r.flags & !ffi::P_NORESERVE;
        // A refusal of the host's leaves the page absent, which the caller's lookup
        // then reports; if a large batch fails under host memory pressure, fall back
        // to the single faulting page so the access can still make progress.
        if self.map_nothing_in_reservation(from, end - from, flags).is_err() && end - from > 1 {
            let _ = self.map_nothing_in_reservation(page, 1, flags);
        }
    }

    /// Somewhere to put `size` pages, or `BAD_PAGE`.
    ///
    /// **Here and not on the read view**, since 2026-09-30: the search moves
    /// `mmap_hint`, and it was reachable through a trait both guards
    /// implemented, so a caller holding only the read lock could have written
    /// the hint. None did; the type now says none can.
    pub fn find_hole(&mut self, size: u64) -> u64 {
        self.find_hole_and_hint(size, false)
    }

    /// As [`SpaceMut::find_hole`], for a lazy reservation, which prefers an
    /// address above 4 GB.
    pub fn find_hole_for_reservation(&mut self, size: u64) -> u64 {
        self.find_hole_and_hint(size, true)
    }

    fn find_hole_and_hint(&mut self, size: u64, prefer_high: bool) -> u64 {
        let (result, hint) = self.space().find_hole(size, prefer_high, *self.mmap_hint);
        if let Some(hint) = hint {
            *self.mmap_hint = hint;
        }
        result
    }
}

// ---------------------------------------------------------------------------
// Finding somewhere to put a mapping
// ---------------------------------------------------------------------------

/// The search reads the tree and the reservations and answers the new hint
/// rather than storing it; [`SpaceMut::find_hole`] stores it.
impl Space<'_> {
    /// The first room above 4 GB, for what is too large to fit below, or is not to be there.
    ///
    /// Above 512 GB first, which leaves alone the addresses that Go's arenas ask for. At a
    /// multiple of its own size, up to a gigabyte, so that a program that wants a cage
    /// aligned gives less of it back.
    ///
    /// It took a whole 512 GB for each until 2026-12-26, and one that had ever been used was
    /// not used again, as the tree keeps its nodes: after 511 the answer was `ENOMEM`.
    fn find_hole_high(&self, size: u64) -> u64 {
        const GIGABYTE: u64 = 0x40000;
        let align = size.min(GIGABYTE).next_power_of_two();
        let first_fit = |from: u64, to: u64| {
            let mut at = from;
            loop {
                at = at.next_multiple_of(align);
                let end = at.checked_add(size).filter(|&end| end <= to)?;
                match self.last_taken(at, end) {
                    None => return Some(at),
                    Some(last) => at = self.first_free(last + 1),
                }
            }
        };
        let (low, max) = (4 * GIGABYTE, ffi::USER_ADDR_MAX_PAGE);
        first_fit(1 << below(0), max).or_else(|| first_fit(low, max)).unwrap_or(ffi::BAD_PAGE)
    }

    /// The last page of `[from, to)` that is mapped or reserved; of a reservation the end,
    /// which may be further on.
    fn last_taken(&self, from: u64, to: u64) -> Option<u64> {
        tree::last_mapped(self.root, from, to).max(self.last_reservation(from, to).map(|r| r.end() - 1))
    }

    /// The first page from `page` on that is neither mapped nor reserved.
    fn first_free(&self, mut page: u64) -> u64 {
        loop {
            page = tree::first_free(self.root, page);
            match self.find_reservation(page) {
                Some(r) => page = r.end(),
                None => return page,
            }
        }
    }

    /// The last reservation that has a part in `[from, to)`.
    fn last_reservation(&self, from: u64, to: u64) -> Option<ffi::Reservation> {
        let before = self.reservations.partition_point(|r| r.start < to);
        self.reservations[..before].last().copied().filter(|r| r.end() > from)
    }

    /// Somewhere to put `size` pages, and the new `mmap_hint` when the low
    /// search found it.
    ///
    /// `prefer_high` asks for addresses above 4 GB, which is what a large V8
    /// heap-cage reservation wants: node's V8 without pointer compression
    /// stores full 64-bit tagged pointers, so a heap placed in the low 4 GB
    /// makes a garbage 24-bit slot value like `0x00c39b1b` indistinguishable
    /// from a real heap pointer, and V8's later dereference lands on an
    /// unmapped page. Above 4 GB such a value is obviously not canonical and
    /// V8's own null checks catch it.
    fn find_hole(&self, size: u64, prefer_high: bool, hint: u64) -> (u64, Option<u64>) {
        let bad = ffi::BAD_PAGE;
        if prefer_high {
            let result = self.find_hole_high(size);
            if result != bad {
                return (result, None);
            }
            // Fall through to the low search as a last resort.
        }

        let hole_start = ffi::MMAP_HOLE_START as u64;
        let hole_end = ffi::MMAP_HOLE_END as u64;
        let mut start = if hint == 0 || hint > hole_start || hint <= hole_end.saturating_add(size) {
            hole_start
        } else {
            hint
        };

        let from_top = start >= hole_start;
        // Twice: once from the hint, and once from the top if the hint was
        // below it. A candidate that overlaps a reservation is retried below
        // that reservation, which is lower each time. Ten times until 2026-12-26: a
        // reservation in more pieces than that, after a dozen `mprotect`s, sent every
        // `mmap` above 4 GB.
        for round in 0..2 {
            if round == 1 {
                if from_top {
                    break;
                }
                start = hole_start;
            }
            while let Some(result) = tree::find_hole_below(self.root, start, size, hole_end) {
                // Skip below the reservation that got in the way, or take it.
                match self.last_reservation(result, result + size) {
                    None => return (result, Some(result.saturating_sub(1))),
                    Some(r) => start = r.start.saturating_sub(1),
                }
            }
        }

        // The low 4 GB is exhausted; try above it.
        (if prefer_high { bad } else { self.find_hole_high(size) }, None)
    }
}
