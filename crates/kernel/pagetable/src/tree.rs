//! The typed radix tree backing guest page mappings.

use std::ffi::c_int;
use std::sync::Arc;

use crate::PtEntry;
use taskview::ffi;

/// How many bits of the 36 of a page number each level takes, from the root down.
///
/// The two lowest nodes and the leaf are small, because a program has its pages in many
/// places and few in each: a leaf is 256 KB of addresses. It was 2 MB, 12.5 KB of entries,
/// until 2026-12-26. A shell had a hundred kilobytes of them, mostly empty, written for each
/// `fork` and each `execve`, and `node` 5 MB. A walk is one step longer for it, and is
/// what a TLB miss does.
const BITS: [u32; 5] = [9, 9, 6, 6, 6];
const _: () = {
    let mut bits = 0;
    let mut level = 0;
    while level < BITS.len() {
        bits += BITS[level];
        level += 1;
    }
    assert!(1 << bits == ffi::MEM_PAGES);
};

/// The level of the leaves.
const LEAF: usize = BITS.len() - 1;
pub(crate) const LEAF_PAGES: usize = 1 << BITS[LEAF];

/// How many bits are below the ones a level takes: a child of that level has as many
/// pages as they count.
pub(crate) const fn below(level: usize) -> u32 {
    let mut bits = 0;
    let mut l = level + 1;
    while l < BITS.len() {
        bits += BITS[l];
        l += 1;
    }
    bits
}

pub(crate) const fn index(page: u64, level: usize) -> usize {
    (page >> below(level)) as usize & ((1 << BITS[level]) - 1)
}

// ---------------------------------------------------------------------------
// The tree
// ---------------------------------------------------------------------------

/// An interior node: L0 to L2. An `Option<Box<_>>` that is `None` is a null pointer, so an
/// empty one is zeroes.
pub(crate) struct Interior<T, const N: usize> {
    pub(crate) children: [Option<Box<T>>; N],
}

impl<T, const N: usize> Interior<T, N> {
    pub(crate) fn new() -> Box<Interior<T, N>> {
        Box::new(Interior { children: [const { None }; N] })
    }
}

/// The entries of 64 pages, allocated together: a kilobyte, and nothing beside them, for
/// the host's allocator has the next size at one and a half.
pub(crate) type Leaf = [PtEntry; LEAF_PAGES];

/// The node that has the leaves.
pub(crate) struct L3 {
    leaves: [Option<Box<Leaf>>; 1 << BITS[3]],
    /// How many pages of each are mapped, so that a walk can pass over a leaf that
    /// is empty -- one stays allocated once its pages are unmapped -- and the
    /// search for a hole over one that is full. [`put`] and [`entry_del`] keep
    /// it, and are the only two that fill or empty an entry.
    mapped: [u8; 1 << BITS[3]],
}
const _: () = assert!(LEAF_PAGES <= u8::MAX as usize);

pub(crate) type L2 = Interior<L3, { 1 << BITS[2] }>;
pub(crate) type L1 = Interior<L2, { 1 << BITS[1] }>;
pub(crate) type L0 = Interior<L1, { 1 << BITS[0] }>;

/// The slot for `page` in an allocated leaf, mapped or not.
///
/// **`None` above the address space.** The index takes only its bits, so a page number of
/// 2^36 or more selects the slot its low 36 bits name: a guest
/// load from 0x0001_xxxx_xxxx_xxxx read the page at 0x0000_xxxx_xxxx_xxxx
/// rather than faulting, as it does on a real kernel, and a branch there was
/// judged fetchable. Until 2026-10-18 (`tests/guest` bad_pc_addr).
fn slot(l0: &L0, page: u64) -> Option<&PtEntry> {
    if page >= ffi::MEM_PAGES {
        return None;
    }
    let l1 = l0.children[index(page, 0)].as_deref()?;
    let l2 = l1.children[index(page, 1)].as_deref()?;
    let l3 = l2.children[index(page, 2)].as_deref()?;
    let leaf = l3.leaves[index(page, 3)].as_deref()?;
    Some(&leaf[index(page, LEAF)])
}

/// The node over the leaf `page` is in, for writing; `None` as [`slot`].
fn l3_mut(l0: &mut L0, page: u64) -> Option<&mut L3> {
    if page >= ffi::MEM_PAGES {
        return None;
    }
    let l1 = l0.children[index(page, 0)].as_deref_mut()?;
    let l2 = l1.children[index(page, 1)].as_deref_mut()?;
    l2.children[index(page, 2)].as_deref_mut()
}

/// The entry for `page`, or `None` when nothing is mapped there.
pub(crate) fn lookup(l0: &L0, page: u64) -> Option<&PtEntry> {
    // An entry with no `data` is a slot in an allocated leaf, not a mapping.
    slot(l0, page).filter(|entry| entry.data().is_some())
}

/// Map `page`: `data` from `offset` into it, with `flags`, creating the levels
/// above it. `pgdir_used` counts the L1 nodes, which is what `struct mem`
/// reports it as. Answers what the entry held, whose drop is the caller's to
/// place, as [`entry_del`]'s is.
#[must_use = "what was mapped there; dropping it is the unmap"]
pub(crate) fn put(
    l0: &mut L0,
    pgdir_used: &mut c_int,
    page: u64,
    data: Arc<crate::Data>,
    offset: usize,
    flags: u32,
) -> Option<Arc<crate::Data>> {
    // A mapping is made only after its range was checked against the address
    // space; one above it would alias a low page, as `slot` explains.
    debug_assert!(page < ffi::MEM_PAGES, "a mapping above the address space: page {page:#x}");
    let l1 = l0.children[index(page, 0)].get_or_insert_with(|| {
        *pgdir_used += 1;
        Interior::new()
    });
    let l2 = l1.children[index(page, 1)].get_or_insert_with(Interior::new);
    // `PtEntry::default()` is the unmapped state that the former C `calloc`
    // produced, while keeping the leaf allocation typed and safe. `from_fn`
    // rather than a repeated `Default`: an entry holds an atomic and so is not
    // `Copy`.
    let l3 = l2.children[index(page, 2)]
        .get_or_insert_with(|| Box::new(L3 { leaves: [const { None }; _], mapped: [0; _] }));
    let at = index(page, 3);
    let leaf = l3.leaves[at].get_or_insert_with(|| Box::new(std::array::from_fn(|_| PtEntry::default())));
    let was = leaf[index(page, LEAF)].put(data, offset, flags);
    l3.mapped[at] += u8::from(was.is_none());
    was
}

/// Forget the mapping at `page`, leaving the leaf allocated.
///
/// **Answers the reference the entry held**, rather than dropping it here: the
/// caller decides where the teardown runs, and for an unmap that is one line
/// later with a comment saying which lock is held. Dropping the result is what
/// can run [`crate::Data::drop`].
#[must_use = "this is the entry's reference; dropping it is the unmap"]
pub(crate) fn entry_del(l0: &mut L0, page: u64) -> Option<Arc<crate::Data>> {
    let l3 = l3_mut(l0, page)?;
    let at = index(page, 3);
    let was = l3.leaves[at].as_deref_mut()?[index(page, LEAF)].take_data();
    l3.mapped[at] -= u8::from(was.is_some());
    was
}

/// The leaf holding `page`, if there is one with anything mapped in it, or the
/// first page past the empty subtree it is in: 512 GB of addresses for a child of
/// the root, 1 GB, 16 MB, 256 KB.
fn leaf_of(l0: &L0, page: u64) -> Result<&Leaf, u64> {
    leaf_at(l0, page).map(|(leaf, _)| leaf).map_err(|level| ((page >> below(level)) + 1) << below(level))
}

/// [`leaf_of`] with how many pages of it are mapped, or the level the empty subtree hangs
/// from: 0 to 3.
fn leaf_at(l0: &L0, page: u64) -> Result<(&Leaf, usize), usize> {
    if page >= ffi::MEM_PAGES {
        return Err(0);
    }
    let l1 = l0.children[index(page, 0)].as_deref().ok_or(0usize)?;
    let l2 = l1.children[index(page, 1)].as_deref().ok_or(1usize)?;
    let l3 = l2.children[index(page, 2)].as_deref().ok_or(2usize)?;
    let at = index(page, 3);
    l3.leaves[at].as_deref().map(|leaf| (leaf, l3.mapped[at] as usize)).filter(|&(_, mapped)| mapped != 0).ok_or(3)
}

/// Scan **downward** from `start` for `size` free pages above `floor`,
/// stepping over an empty subtree or a full leaf at a time. The first page of
/// the hole.
///
/// It asked for every page from the root until 2026-12-25, twice, so a search
/// that began above a gigabyte of mappings made half a million walks, with
/// `mem->lock` held for writing.
pub(crate) fn find_hole_below(root: Option<&L0>, start: u64, size: u64, floor: u64) -> Option<u64> {
    // One past the hole being measured; `None` while what is above is mapped.
    let mut hole_end: Option<u64> = None;
    let mut page = start;
    while page > floor {
        // What is free from `page` down, or full: the lowest page of it.
        let (from, free) = match root.map_or(Err(0), |l0| leaf_at(l0, page)) {
            Err(level) => ((page >> below(level)) << below(level), true),
            Ok((leaf, pages)) => {
                let slots = &leaf[..=index(page, LEAF)];
                let base = page - (slots.len() as u64 - 1);
                let mapped = slots[slots.len() - 1].data().is_some();
                // The run of slots like this one, unless the leaf is full.
                let run = if pages == LEAF_PAGES {
                    slots.len()
                } else {
                    slots.iter().rev().take_while(|e| e.data().is_some() == mapped).count()
                };
                (base + (slots.len() - run) as u64, !mapped)
            }
        };
        if free {
            let end = *hole_end.get_or_insert(page + 1);
            if end.saturating_sub(from.max(floor + 1)) >= size {
                return Some(end - size);
            }
        } else {
            hole_end = None;
        }
        if from == 0 {
            break;
        }
        page = from - 1;
    }
    None
}

/// The last mapped page of `[from, to)`, an empty subtree or leaf at a time.
pub(crate) fn last_mapped(root: Option<&L0>, from: u64, to: u64) -> Option<u64> {
    let l0 = root?;
    let mut end = to;
    while end > from {
        let page = end - 1;
        end = match leaf_at(l0, page) {
            Err(level) => (page >> below(level)) << below(level),
            Ok((leaf, _)) => {
                let base = page - index(page, LEAF) as u64;
                if let Some(at) = leaf[..=index(page, LEAF)].iter().rposition(|entry| entry.data().is_some()) {
                    return Some(base + at as u64).filter(|&page| page >= from);
                }
                base
            }
        };
    }
    None
}

/// The first page from `page` on that is not mapped, a full leaf at a time.
pub(crate) fn first_free(root: Option<&L0>, mut page: u64) -> u64 {
    while page < ffi::MEM_PAGES {
        let Some(Ok((leaf, mapped))) = root.map(|l0| leaf_at(l0, page)) else {
            break;
        };
        let rest = &leaf[index(page, LEAF)..];
        if mapped != LEAF_PAGES
            && let Some(at) = rest.iter().position(|entry| entry.data().is_none())
        {
            return page + at as u64;
        }
        page += rest.len() as u64;
    }
    page
}

/// Step to the next page that could hold a mapping, skipping whole unallocated
/// subtrees.
pub(crate) fn next_page(root: Option<&L0>, page: &mut u64) {
    let mem_pages = ffi::MEM_PAGES;
    *page += 1;
    let Some(l0) = root else {
        *page = (*page).max(mem_pages);
        return;
    };
    while *page < mem_pages {
        match leaf_of(l0, *page) {
            // A populated leaf: a mapping may be here.
            Ok(_) => return,
            Err(past) => *page = past,
        }
    }
}

/// The mapped pages of a range, in order.
///
/// Leaf by leaf: the tree is descended once per 64 pages and an absent
/// subtree is skipped whole. A [`lookup`] per page descends all the levels
/// every time, and `mprotect` asked that of every page of its range four
/// times over -- 7 ns a page in a release build, where the call itself costs
/// 450 ns (`tests/guest/src/bin/mprotect_scaling.rs`).
pub struct Mapped<'a> {
    l0: Option<&'a L0>,
    /// The rest of the current leaf's slots in the range; the first is `page`.
    slots: std::slice::Iter<'a, PtEntry>,
    page: u64,
    end: u64,
}

impl<'a> Mapped<'a> {
    pub(crate) fn new(l0: Option<&'a L0>, start: u64, pages: u64) -> Mapped<'a> {
        let end = start.saturating_add(pages).min(ffi::MEM_PAGES);
        Mapped { l0, slots: [].iter(), page: start, end }
    }
}

impl Mapped<'_> {
    /// Point `slots` at the leaf `page` is in, from `page` to the end of the
    /// leaf or the range, skipping absent subtrees. False at the end.
    fn refill(&mut self) -> bool {
        let Some(l0) = self.l0 else {
            return false;
        };
        while self.page < self.end {
            match leaf_of(l0, self.page) {
                Ok(leaf) => {
                    let at = index(self.page, LEAF);
                    let len = (LEAF_PAGES - at).min((self.end - self.page) as usize);
                    self.slots = leaf[at..at + len].iter();
                    return true;
                }
                Err(past) => self.page = past,
            }
        }
        false
    }
}

impl<'a> Iterator for Mapped<'a> {
    type Item = (u64, &'a PtEntry);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            for entry in self.slots.by_ref() {
                let page = self.page;
                self.page += 1;
                if entry.data().is_some() {
                    return Some((page, entry));
                }
            }
            if !self.refill() {
                return None;
            }
        }
    }
}

/// Consecutive pages that point at one mapping with one set of flags, or that are reserved
/// with one: the nearest thing this page table has to a Linux VMA, and the unit a check
/// that Linux makes per VMA is made over.
#[derive(Clone, Copy)]
pub struct Extent<'a> {
    pub start: u64,
    pub pages: u64,
    pub flags: u32,
    /// The entry of the first page. `None` where nothing has touched what is reserved.
    pub entry: Option<&'a PtEntry>,
}

impl<'a> Extent<'a> {
    pub fn end(&self) -> u64 {
        self.start + self.pages
    }

    pub fn data(&self) -> Option<&'a Arc<crate::Data>> {
        self.entry?.data()
    }
}

/// The extents of a range, in order. The walk is per page, inside this crate
/// and a leaf's slots at a time; what a caller does with each answer is per
/// extent.
pub struct Extents<'a> {
    pages: Mapped<'a>,
    /// The next mapped one. What is reserved before it comes first.
    mapped: Option<Extent<'a>>,
    reservations: &'a [ffi::Reservation],
    /// Everything before this has been answered.
    at: u64,
}

impl<'a> Extents<'a> {
    pub(crate) fn new(mut pages: Mapped<'a>, reservations: &'a [ffi::Reservation]) -> Extents<'a> {
        let at = pages.page;
        Extents { mapped: pages.extent(), pages, reservations: ffi::ending_after(reservations, at), at }
    }

    /// What is reserved between what has been answered and the next mapped extent.
    fn reserved(&mut self) -> Option<Extent<'a>> {
        let end = self.mapped.map_or(self.pages.end, |x| x.start);
        while let Some((first, rest)) = self.reservations.split_first() {
            if first.end() > self.at {
                let r = first.within(self.at, end)?;
                return Some(Extent { start: r.start, pages: r.pages, flags: r.flags, entry: None });
            }
            self.reservations = rest;
        }
        None
    }
}

impl<'a> Iterator for Extents<'a> {
    type Item = Extent<'a>;

    fn next(&mut self) -> Option<Extent<'a>> {
        let x = match self.reserved() {
            Some(x) => x,
            None => std::mem::replace(&mut self.mapped, self.pages.extent())?,
        };
        self.at = x.end();
        Some(x)
    }
}

impl<'a> Mapped<'a> {
    /// The next pages that are one extent.
    fn extent(&mut self) -> Option<Extent<'a>> {
        let (start, first) = self.next()?;
        let data = first.data()?;
        let mut extent = Extent { start, pages: 1, flags: first.flags(), entry: Some(first) };
        loop {
            let rest = self.slots.as_slice();
            // An empty slot has no data and ends the extent as a different
            // mapping does; `Mapped` then skips it.
            let same = rest
                .iter()
                .take_while(|e| e.flags() == extent.flags && e.data().is_some_and(|d| Arc::ptr_eq(d, data)))
                .count();
            self.slots = rest[same..].iter();
            self.page += same as u64;
            extent.pages += same as u64;
            if same < rest.len() || !self.refill() || self.page != extent.end() {
                return Some(extent);
            }
        }
    }
}
