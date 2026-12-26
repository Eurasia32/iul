//! What an address space has promised and not made yet.

use std::collections::TryReserveError;

use crate::{page_t, pages_t};

/// A range of private anonymous memory that nothing has touched: V8's heap cage, which is
/// reserved `PROT_NONE` and opened a chunk at a time. It is mapped as far as the guest can
/// tell, and has no entry in the page table and no memory of the host's.
///
/// A page that has been touched has an entry, and that is what says what the page is. The
/// range it was made in goes on covering it.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub start: page_t,
    pub pages: pages_t,
    /// The `P_*` flags its pages are made with, and `P_NORESERVE`.
    pub flags: std::ffi::c_uint,
}

impl Reservation {
    pub fn end(&self) -> page_t {
        self.start + self.pages
    }

    /// Whether any of `pages` pages from `start` falls in this range.
    pub fn overlaps(&self, start: page_t, pages: pages_t) -> bool {
        pages > 0
            && self.pages > 0
            && self.start < start.saturating_add(pages)
            && self.start.saturating_add(self.pages) > start
    }

    /// The part of this range in `[start, end)`, if there is one.
    pub fn within(self, start: page_t, end: page_t) -> Option<Reservation> {
        let (from, to) = (self.start.max(start), self.end().min(end));
        (from < to).then(|| Reservation { start: from, pages: to - from, ..self })
    }
}

/// The reservations of an address space: in the order of their addresses, none of them
/// over another, and two that touch differ in more than where they are.
#[derive(Debug, Default)]
pub struct Reservations(Vec<Reservation>);

impl std::ops::Deref for Reservations {
    type Target = [Reservation];

    fn deref(&self) -> &[Reservation] {
        &self.0
    }
}

/// The ranges that end after `page`, of a list such as [`Reservations`] keeps.
pub fn ending_after(list: &[Reservation], page: page_t) -> &[Reservation] {
    &list[list.partition_point(|r| r.end() <= page)..]
}

impl Reservations {
    /// Make room for `n` more, for a caller that has something to take away first and
    /// must not fail after that.
    pub fn room(&mut self, n: usize) -> Result<(), TryReserveError> {
        self.0.try_reserve(n)
    }

    /// Add ranges, in the order of their addresses, to a part of the address space that
    /// has none. All of them or, when there is no memory for the list, none.
    pub fn add(&mut self, new: impl Iterator<Item = Reservation> + Clone) -> Result<(), TryReserveError> {
        let non_empty = new.filter(|r| r.pages > 0);
        let count = non_empty.clone().count();
        if count == 0 {
            return Ok(());
        }
        self.0.try_reserve(count)?;
        let first = non_empty.clone().next().unwrap();
        let at = self.0.partition_point(|r| r.start < first.start);
        let old_len = self.0.len();
        self.0.extend(non_empty);
        let added = self.0.len() - old_len;
        self.0[at..].rotate_right(added);
        self.join();
        debug_assert!(self.0.windows(2).all(|two| two[0].end() <= two[1].start), "one over another");
        Ok(())
    }

    /// Change what is reserved of `[start, start + pages)`, leaving where it is.
    pub fn change(&mut self, start: page_t, pages: pages_t, f: impl Fn(&mut Reservation)) -> Result<(), TryReserveError> {
        if pages == 0 {
            return Ok(());
        }
        // The range may begin in the middle of one and end in the middle of one.
        self.0.try_reserve(2)?;
        let (from, to) = (self.cut(start), self.cut(start.saturating_add(pages)));
        self.0[from..to].iter_mut().for_each(f);
        self.join();
        Ok(())
    }

    /// Take `[start, start + pages)` out of what is reserved. Cannot fail;
    /// returns any split-off tail that had to be dropped on allocation failure
    /// so the caller can refund its promised anonymous budget.
    pub fn remove(&mut self, start: page_t, pages: pages_t) -> Option<Reservation> {
        if pages == 0 {
            return None;
        }
        let end = start.saturating_add(pages);
        let mut from = self.0.partition_point(|r| r.end() <= start);
        if let Some(r) = self.0.get_mut(from).filter(|r| r.start < start) {
            let whole = *r;
            r.pages = start - r.start;
            from += 1;
            if let Some(tail) = whole.within(end, whole.end()) {
                // The one allocation. A refusal loses the tail, which is a promise the
                // guest has not taken up.
                if self.0.try_reserve(1).is_ok() {
                    self.0.insert(from, tail);
                    return None;
                }
                return Some(tail);
            }
        }
        let to = from + self.0[from..].partition_point(|r| r.end() <= end);
        self.0.drain(from..to);
        if let Some(r) = self.0.get_mut(from).filter(|r| r.start < end) {
            *r = Reservation { start: end, pages: r.end() - end, ..*r };
        }
        None
    }

    /// Make a boundary at `at`, for which there is room, and answer what starts there or is
    /// the first to start after it.
    fn cut(&mut self, at: page_t) -> usize {
        let i = self.0.partition_point(|r| r.end() <= at);
        match self.0.get_mut(i) {
            Some(r) if r.start < at => {
                let tail = Reservation { start: at, pages: r.end() - at, ..*r };
                r.pages = at - r.start;
                self.0.insert(i + 1, tail);
                i + 1
            }
            _ => i,
        }
    }

    /// Make one of neighbours that do not differ. A guard page that is closed and opened
    /// again leaves the list as it was, and does not make every fault search a longer one.
    fn join(&mut self) {
        self.0.dedup_by(|r, before| {
            let same = before.end() == r.start && before.flags == r.flags;
            if same {
                before.pages += r.pages;
            }
            same
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(start: u64, pages: u64, flags: u32) -> Reservation {
        Reservation { start, pages, flags }
    }

    /// Against an address space of 24 pages that is written down page by page.
    #[test]
    fn any_change_leaves_what_a_table_of_pages_would_say() {
        let mut seed = 1u32;
        let mut below = |n: u32| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) % n
        };
        let (mut list, mut table) = (Reservations::default(), [None::<u32>; 24]);
        for _ in 0..20_000 {
            let start = below(24);
            let pages = below(25 - start);
            let flags = below(3);
            let (at, n) = (u64::from(start), u64::from(pages));
            let range = start as usize..(start + pages) as usize;
            match below(3) {
                0 => {
                    list.remove(at, n);
                    table[range].fill(None);
                }
                1 => {
                    list.change(at, n, |r| r.flags = flags).unwrap();
                    table[range].iter_mut().flatten().for_each(|f| *f = flags);
                }
                _ => {
                    list.remove(at, n);
                    list.add([one(at, n, flags)].into_iter().filter(|r| r.pages != 0)).unwrap();
                    table[range].fill(Some(flags));
                }
            }
            let mut said = [None; 24];
            for r in list.iter() {
                said[r.start as usize..r.end() as usize].fill(Some(r.flags));
            }
            assert_eq!(said, table);
            for two in list.windows(2) {
                assert!(two[0].end() < two[1].start || (two[0].end() == two[1].start && two[0].flags != two[1].flags), "{two:?}");
            }
        }
    }

    #[test]
    fn a_part_of_a_range_keeps_the_rest_of_what_it_says() {
        let r = one(10, 10, 7);
        assert_eq!(r.within(0, 12), Some(one(10, 2, 7)));
        assert_eq!(r.within(12, 100), Some(one(12, 8, 7)));
        assert_eq!((r.within(0, 10), r.within(20, 30)), (None, None));
        assert_eq!(ending_after(&[r, one(30, 1, 0)], 19).len(), 2);
        assert_eq!(ending_after(&[r, one(30, 1, 0)], 20), [one(30, 1, 0)]);
    }
}
