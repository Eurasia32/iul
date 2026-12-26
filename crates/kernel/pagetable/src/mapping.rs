//! Page-table mapping, unmapping, protection, and copy-on-write operations.

use std::ffi::{c_int, c_uint, c_void};
use std::sync::Arc;

use guest_errno::Errno;
use taskview::ffi;

use crate::memlock::{self, NotMapped};
use crate::reservations::MADE_AT_ONCE;
use crate::space::SpaceMut;
use crate::{Data, P_META, anonbudget, note_host_map_failure, tree, vdso_data};

// ---------------------------------------------------------------------------
// Mapping
// ---------------------------------------------------------------------------

impl SpaceMut<'_> {
    /// Point `pages` guest pages at `memory`, which the caller has already mapped.
    ///
    /// # Safety
    /// `memory` is a host mapping of at least `pages * PAGE_SIZE + offset` bytes,
    /// which the page table then owns.
    pub unsafe fn map(
        &mut self,
        start: u64,
        pages: u64,
        memory: *mut c_void,
        offset: usize,
        flags: c_uint,
    ) -> Result<(), Errno> {
        // SAFETY: caller's contract.
        unsafe { self.map_inner(start, pages, memory, offset, flags, true) }
    }

    unsafe fn map_inner(
        &mut self,
        start: u64,
        pages: u64,
        memory: *mut c_void,
        offset: usize,
        flags: c_uint,
        drop_reservations: bool,
    ) -> Result<(), Errno> {
        if memory == libc::MAP_FAILED {
            return Err(Errno::from_negative_or_eio(kernel_errno::errno_map()));
        }
        // If this fails, the munmap in pt_unmap would probably fail too.
        debug_assert!(
            (memory as usize).is_multiple_of(memlock::host_page_size()) || memory == vdso_data()
        );
        // A guest page is at a multiple of its size in the host too, which is what
        // lets a TLB entry be the page and the gadgets put the rest in it.
        debug_assert!(offset.is_multiple_of(ffi::PAGE_SIZE as usize));

        let data = Data::new(memory, pages as usize * ffi::PAGE_SIZE as usize + offset);
        if pages > 0
            && u32::try_from(
                pages.saturating_sub(1).saturating_add((offset >> ffi::PAGE_BITS) as u64),
            )
            .is_err()
        {
            return Err(Errno::ENOMEM);
        }

        if pages > 0 {
            if drop_reservations {
                self.remove_reservations(start, pages);
            } else {
                // What was promised here counts by its entries from now on, if they do.
                anonbudget::anon_pages_sub(self.space().promised(start, pages));
            }
        }
        let mut replaced = false;
        for page in start..start + pages {
            // Replaced, and not given back to the address space, so the hole
            // search's hint stays where it is: moving it here sent the next
            // `mmap(NULL)` back over everything below a `MAP_FIXED`.
            replaced |= self.clear_page(page);
            let at = ((page - start) << ffi::PAGE_BITS) as usize + offset;
            let was = self.put(page, Arc::clone(&data), at, flags);
            debug_assert!(was.is_none(), "cleared above");
        }
        if replaced {
            self.changed();
        }
        // The loop holds every reference there is. Dropping the last local one
        // here with `pages == 0` frees the mapping immediately, which is what the
        // C's refcount reaching zero did.
        Ok(())
    }

    /// Point the mapped `page` at its copy-on-write copy in `slot`.
    ///
    /// Not an unmap and a map: nothing is given back to the address space,
    /// so neither the anonymous-page budget nor the hole search's hint moves.
    /// Through `map` it moved the hint to every copied page, and an `execve`'s
    /// relocations, which are copies since private file mappings became
    /// copy-on-write, moved where its later `mmap`s were placed.
    pub(crate) fn map_copy(&mut self, page: u64, slot: crate::copies::Slot, flags: c_uint) {
        let data = Data::in_slot(slot);
        let was = self.space().pt(page).map_or(0, |entry| entry.flags());
        // A page of the vdso a store has copied is still the vdso's.
        if let Some(name) = self.space().pt(page).and_then(|entry| entry.data()?.name()) {
            data.set_name(name);
        }
        self.invalidate(page, was);
        drop(self.put(page, data, 0, flags));
        self.changed();
    }

    /// Unmap a range, or nothing if any page in it is not mapped.
    pub fn unmap(&mut self, start: u64, pages: u64) -> Result<(), NotMapped> {
        if !self.space().covered(start, pages) {
            return Err(NotMapped);
        }
        self.unmap_always(start, pages);
        Ok(())
    }
}

/// Whether a page counts against the anonymous-page budget: anonymous **and**
/// accessible.
///
/// The two halves are not the same question, and treating them as one drove the
/// count negative. `sys_mmap` charges an anonymous mapping only when its
/// protection is not `PROT_NONE`, but `pt_map_nothing` marks every page it maps
/// `P_ANONYMOUS` and the unmap subtracted for all of them -- so a
/// `mmap(64 MB, PROT_NONE)`, which is what glibc reserves for each per-thread
/// malloc arena, subtracted 16384 pages it had never added. Two of those and
/// `anon_pages_used()` is negative, which makes `sysinfo` and `/proc/meminfo`
/// fall back to reporting half the machine and, worse, *raises* the budget:
/// `anon_pages_try_add` compares against a total that has gone below zero, so
/// the thing standing between a guest and the host running out stops standing.
///
/// `PROT_NONE` anonymous memory is address space and nothing else, and Linux
/// does not charge it either -- `mmap` maps it `VM_NORESERVE`. So the rule is
/// accessibility, applied at every place that changes it: the map, the unmap,
/// the move, and `mprotect`.
pub(crate) fn charged(flags: u32) -> bool {
    flags & ffi::P_ANONYMOUS != 0 && flags & ffi::P_NOACCESS == 0
}

impl SpaceMut<'_> {
    /// Unmap whatever of the range is mapped. Cannot fail.
    pub fn unmap_always(&mut self, start: u64, pages: u64) {
        if pages == 0 {
            return;
        }
        self.search_from(start + pages - 1, start);
        self.clear_range(start, pages);
    }

    /// Clear existing mappings and reservations in `start..start + pages`
    /// without advancing `mmap_hint` (used when replacing a range in place).
    pub(crate) fn clear_range(&mut self, start: u64, pages: u64) {
        if pages == 0 {
            return;
        }
        self.remove_reservations(start, pages);

        let mut any = false;
        let mut page = start;
        while page < start + pages {
            any |= self.clear_page(page);
            self.space().next_page(&mut page);
        }
        // An `mmap` unmaps where it is going to map, and there is mostly nothing.
        if any {
            self.changed();
        }
    }

    /// `first..=last` has been given back to the address space: the search for
    /// a hole, which starts at the hint, is moved up to where it will find it.
    ///
    /// Only what that search could hand out. It stays below 4 GB and above it
    /// `find_hole_high` keeps no hint, so an unmap up there -- a Go arena, a
    /// piece of V8's cage -- has nothing to say to it. The hint was moved to
    /// the top of the range by one until 2026-12-25, and the next `mmap(NULL)`
    /// walked every mapping below. 0 is the top already.
    fn search_from(&mut self, last: u64, first: u64) {
        let top = ffi::MMAP_HOLE_START as u64;
        if first <= top && *self.mmap_hint != 0 && last.min(top) > *self.mmap_hint {
            *self.mmap_hint = last.min(top);
        }
    }

    /// Forget what is mapped at `page`, if anything is. The caller bumps the
    /// change generation, once for all it clears.
    fn clear_page(&mut self, page: u64) -> bool {
        let Some(flags) = self.space().pt(page).map(|entry| entry.flags()) else {
            return false;
        };
        self.invalidate(page, flags);
        // Per page, for an anonymous mapping. That is what makes a partial
        // unmap right: the mapping's reference count does not reach zero, but
        // the guest page is gone.
        if charged(flags) {
            anonbudget::anon_pages_sub(1);
        }
        // The entry's reference, taken out and dropped here. When it is the
        // last one this is where `Data::drop` runs -- `munmap`, the
        // shared-mapping-gone notification and the descriptor's whole
        // teardown, with `mem->lock` held for writing. See that destructor's
        // comment, which is the only record of the order.
        drop(tree::entry_del(self.root, page));
        true
    }

    /// Map anonymous memory over a range.
    ///
    /// **Host `PROT_NONE` for a guest `PROT_NONE` mapping.** Go's runtime reserves
    /// about 1.1 GB of it for page summaries, and giving that real memory wastes
    /// physical RAM and gets an iOS app killed by jetsam.
    ///
    pub fn map_nothing(&mut self, start: u64, pages: u64, flags: c_uint) -> Result<(), Errno> {
        self.map_nothing_inner(start, pages, flags, true)
    }

    /// Materialise pages inside an existing reservation without removing the
    /// parent reservation entry.
    pub(crate) fn map_nothing_in_reservation(&mut self, start: u64, pages: u64, flags: c_uint) -> Result<(), Errno> {
        self.map_nothing_inner(start, pages, flags, false)
    }

    fn map_nothing_inner(&mut self, start: u64, pages: u64, flags: c_uint, drop_reservations: bool) -> Result<(), Errno> {
        if pages == 0 {
            return Ok(());
        }
        let readable = flags & (ffi::P_READ | ffi::P_WRITE | ffi::P_EXEC) != 0;
        let host_prot = if readable {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_NONE
        };
        let size = pages as usize * ffi::PAGE_SIZE as usize;
        // SAFETY: a fresh anonymous mapping, which aliases nothing.
        let memory = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                host_prot,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if memory == libc::MAP_FAILED {
            note_host_map_failure(size);
            return Err(Errno::ENOMEM);
        }
        let flags = flags | ffi::P_ANONYMOUS;
        // SAFETY: `memory` is the `size` bytes just mapped, handed over whole.
        unsafe { self.map_inner(start, pages, memory, 0, flags, drop_reservations) }?;
        if charged(flags) {
            anonbudget::anon_pages_add(pages);
        }
        if !readable && let Some(data) = self.space().pt(start).and_then(|entry| entry.data()) {
            data.set_opened(false);
        }
        Ok(())
    }
}

/// One host `mprotect` for a run of guest pages contiguous in host memory.
///
/// The host page can be larger than the guest's — 16 KB on Apple silicon
/// against the guest's 4 KB — so the start rounds down and the end rounds up.
pub(crate) fn protect_host_run(start: usize, len: usize, prot: c_int) -> c_int {
    // This crate's own static, read through its own accessor. It was
    // `ffi::real_page_size` -- a bindgen-generated `extern` declaration of a
    // symbol defined forty lines away in src/memlock.rs, which is an `unsafe`
    // for a plain load and a header read for a fact the crate already has.
    let page = memlock::host_page_size();
    let begin = start & !(page - 1);
    let end = (start + len + page - 1) & !(page - 1);
    // SAFETY: the range is guest pages the caller holds mapped, rounded out to
    // host pages that belong to the same mappings; `prot` only widens access
    // to memory the page table owns.
    unsafe { libc::mprotect(begin as *mut c_void, end - begin, prot) }
}

/// A run of guest pages being made more permissive, batched into one host
/// `mprotect`.
///
/// One call per *guest* page measured at 318 ns and flat, so V8's 128 MB heap
/// cage — 32768 pages, which it mprotects in one call — took 10.4 ms where a
/// real kernel takes 0.34 ms.
#[derive(Default)]
struct Run {
    at: Option<(usize, usize, c_int)>,
}

impl Run {
    /// Apply and forget whatever has accumulated.
    fn flush(&mut self) -> c_int {
        match self.at.take() {
            Some((start, len, prot)) => protect_host_run(start, len, prot),
            None => 0,
        }
    }

    /// Add one page, or start a new run.
    fn push(&mut self, host: *mut u8, prot: c_int) -> c_int {
        let size = ffi::PAGE_SIZE as usize;
        let host = host as usize;
        if let Some((start, len, run_prot)) = self.at
            && host == start + len
            && prot == run_prot
        {
            self.at = Some((start, len + size, prot));
            return 0;
        }
        let err = self.flush();
        self.at = Some((host, size, prot));
        err
    }
}

impl SpaceMut<'_> {
    /// `mprotect`'s change to a range.
    ///
    /// **Linux's order at a hole**: the pages before the first page that is
    /// neither mapped nor reserved are changed, and the answer is `ENOMEM`. A
    /// caller that wants all or nothing asks [`Space::covered`] first; this
    /// does not, because that is a second walk of the whole range and the
    /// walk is what an `mprotect` of V8's 32768-page cage costs.
    pub fn set_flags(&mut self, start: u64, pages: u64, flags: c_int) -> Result<(), Errno> {
        let prot = flags as u32;
        let mut delta: i64 = 0;
        let mut expect = start;
        for x in self.space().extents(start, pages) {
            if x.start != expect {
                break;
            }
            let new = prot | (x.flags & P_META);
            if x.entry.is_some() {
                if x.flags & ffi::P_ANONYMOUS != 0 {
                    delta += (i64::from(charged(new)) - i64::from(charged(x.flags))) * (x.pages as i64);
                }
            } else {
                delta += (i64::from(crate::reservations::counts(new))
                    - i64::from(crate::reservations::counts(x.flags)))
                    * (x.pages as i64);
            }
            expect = x.end();
        }
        if delta > 0 && !anonbudget::anon_pages_would_fit(delta as u64) {
            return Err(Errno::ENOMEM);
        }

        let mut charge: i64 = 0;
        let mut reached = start;
        let mut result = self.change_protection(start, pages, prot, &mut charge, &mut reached);
        // And what is reserved, for all of it at once: a guard page in a writable
        // reservation nothing had touched was left writable until 2026-12-25.
        if reached > start {
            result = result.and(self.protect_reserved(start, reached - start, flags as u32));
        }
        // Whatever was changed before a refusal stays changed, so the budget
        // and the TLB hear about it on every exit. A host failure returned
        // before both until 2026-11-11, leaving other threads' TLBs with the
        // permissions the pages had before.
        if charge > 0 {
            anonbudget::anon_pages_add(charge as u64);
        } else if charge < 0 {
            anonbudget::anon_pages_sub(-charge as u64);
        }
        self.changed();
        result
    }

    /// [`SpaceMut::set_flags`]'s walk. `charge` is the signed change to the
    /// anonymous-page budget, batched because this runs per guest page, and `reached`
    /// where the walk has come to.
    fn change_protection(
        &mut self,
        start: u64,
        pages: u64,
        flags: u32,
        charge: &mut i64,
        reached: &mut u64,
    ) -> Result<(), Errno> {
        let host_error = || Err(Errno::from_negative_or_eio(kernel_errno::errno_map()));
        let end = start + pages;
        let mut run = Run::default();
        let mut page = start;
        while page < end {
            // The mapped pages from `page` up to the first hole.
            let mut hole_end = end;
            for (at, entry) in self.space().mapped(page, end - page) {
                if at != page {
                    hole_end = at;
                    break;
                }
                page += 1;
                *reached = page;

                let old = entry.flags();
                let mut new = flags | (old & P_META);
                // What was compiled from the page goes with the right to read it, or a
                // branch to it runs on where Linux has a fault.
                if new & ffi::P_NOACCESS != 0 {
                    self.invalidate(at, old);
                    new &= !ffi::P_CODE;
                }
                entry.set_flags(new);
                // An mprotect that makes an anonymous page reachable charges for it and
                // one that takes it away gives it back. Without this a page mapped
                // PROT_NONE and then made writable was never charged, and one made
                // PROT_NONE after being writable was charged for ever.
                *charge += i64::from(charged(new)) - i64::from(charged(old));

                // Only a page whose protection is *increasing* joins a run. A page
                // that needs nothing must not be swept into one: `prot` below has no
                // PROT_EXEC, and may lack PROT_WRITE, so applying it to a page that
                // already had write could take it away.
                //
                // Any access at all on a page that had none is an increase, and
                // execute alone is one: the host page behind a PROT_NONE page is
                // PROT_NONE, and the interpreter and every system call *read* an
                // executable page. Asking about read and write only left it so
                // until 2026-12-25, and a `write(2)` from such a page was a
                // SIGSEGV in the emulator.
                //
                // A private file page is never written where it is: a store
                // breaks the copy first, and asking the host for write there
                // is refused outright, since it is a shared read-only host
                // mapping of the file (realfs's `map`). It is the one kind
                // that is copy-on-write and not anonymous. A copy-on-write
                // page of anonymous memory is written where it is once nobody
                // else has it, by which time nobody asks the host again.
                //
                // And a copy's host page is never changed at all: it holds
                // other mappings' copies too (`crate::copies`).
                //
                // Otherwise the host is asked for write whenever the memory can
                // take it, and not only when this page is to be writable: the
                // host page is 16 KB and holds the guest pages beside this one,
                // which keep whatever protection they had, enforced by their
                // flags. Raising one page of four from PROT_NONE to PROT_READ
                // asked the host for read alone until 2026-11-12, and the next
                // store to a neighbour killed the emulator with SIGSEGV.
                let data = entry.data();
                let in_shared_host_page = data.is_some_and(|d| d.in_shared_host_page());
                let opened = (flags & !old) & (ffi::P_READ | ffi::P_WRITE) != 0
                    || (old & ffi::P_RWX == 0 && flags & ffi::P_RWX != 0);
                let err = if opened && !in_shared_host_page {
                    let host = entry.host().unwrap();
                    let file_writable = data
                        .and_then(|d| d.fd())
                        .is_some_and(|fd| fd.flags() & ffi::O_ACCMODE_ != ffi::O_RDONLY_);
                    let mut prot = libc::PROT_READ;
                    if new & ffi::P_ANONYMOUS != 0
                        || (new & ffi::P_COW == 0 && (flags & ffi::P_WRITE != 0 || file_writable))
                    {
                        prot |= libc::PROT_WRITE;
                    }
                    if let Some(data) = data {
                        data.set_opened(true);
                    }
                    run.push(host, prot)
                } else {
                    run.flush()
                };
                if err < 0 {
                    return host_error();
                }
            }
            if run.flush() < 0 {
                return host_error();
            }
            if page == end {
                break;
            }
            // As far as it is reserved, which is what comes before a hole.
            let reserved = self.space().reserved_until(page, hole_end);
            // Reservation-only: V8 reserved this chunk of its heap cage
            // PROT_NONE and the guest is now mprotecting it RW. Materialise it,
            // and open it as anything that is mapped, unless it is more than will
            // be used soon, which is made as it is touched.
            //
            // Coalesced, so the host mmap allocates one VM region rather than
            // one per page: V8 mprotects a whole 128 MB cage in one syscall,
            // and per-page mmap exhausts the iOS vm_map entry limit (about
            // 64k) and answers ENOMEM well before physical memory is tight.
            // That was the primary npm segfault on iPhone 8. A cage that size is
            // made 256 KB at a time now, which is 512 regions if all of it is used.
            if flags & ffi::P_RWX != 0
                && reserved > page
                && reserved - page <= MADE_AT_ONCE
                && self.make_reserved(page, reserved)
            {
                continue;
            }
            page = reserved;
            *reached = page;
            if page != hole_end {
                return Err(Errno::ENOMEM);
            }
        }
        Ok(())
    }

    /// Set `set` and clear `clear` on every page of a range, mapped or reserved, leaving
    /// the protection alone: `mseal`, `mlock` and the `madvise` dispositions.
    ///
    /// Only bits of [`P_META`]: a protection bit changed here would bypass the
    /// host `mprotect` that [`SpaceMut::set_flags`] keeps in step, and the
    /// anonymous-page budget with it.
    ///
    /// `ENOMEM`, and nothing changed, if there is no room to say it of a part of a
    /// reservation. Until 2026-12-26 a reserved page that nothing had touched was left as
    /// it was, and a child could read one that was `MADV_WIPEONFORK` once it was touched.
    pub fn change_meta(&mut self, start: u64, pages: u64, set: u32, clear: u32) -> Result<(), Errno> {
        debug_assert_eq!((set | clear) & !P_META, 0, "change_meta of a protection bit");
        // There is nothing in a reservation to copy or to have compiled.
        let (own, off) = (set & !(ffi::P_COW | ffi::P_CODE), clear & !(ffi::P_COW | ffi::P_CODE));
        if own | off != 0 {
            self.change_reserved(start, pages, |r| r.flags = (r.flags | own) & !off)?;
        }
        // `mapped` skips a whole absent subtree, which is what makes
        // `mlockall`'s sweep of the entire address space cheap.
        for (at, entry) in self.space().mapped(start, pages) {
            let old = entry.flags();
            let mut new = (old | set) & !clear;
            if set & ffi::P_GUARD != 0 {
                self.invalidate(at, old);
                new &= !ffi::P_CODE;
            }
            entry.set_flags(new);
        }
        // A guard changes what an access may do, so every cached translation
        // of these pages has to go.
        self.changed();
        Ok(())
    }

    /// Relocate `pages` entries from `src` to `dst` within one address space.
    ///
    /// **Nothing is copied.** A `struct pt_entry` is a pointer to a `struct data`
    /// and an offset into it, so moving a mapping is moving those — which is why
    /// this works for a file-backed mapping as well as an anonymous one, and why
    /// `mremap` no longer has to refuse the first.
    ///
    /// The reference is taken on the way in and released by the unmap on the way
    /// out, rather than transferred by hand. That is one atomic more than strictly
    /// necessary and it keeps every invariant `pt_unmap_always` relies on — the
    /// anonymous-page count included, which is decremented per page there and would
    /// otherwise drift down by the size of every `mremap`.
    ///
    /// The caller has checked that the destination is a hole. **The two ranges
    /// must not overlap**, which is asserted: this walks forwards, so an
    /// overlapping move would read entries it had already written.
    ///
    /// `ENOMEM`, and nothing moved, if there is no room for what is reserved.
    pub fn move_pages(&mut self, src: u64, dst: u64, pages: u64) -> Result<(), Errno> {
        self.duplicate_pages(src, dst, pages)?;
        self.unmap_always(src, pages);
        Ok(())
    }

    /// [`SpaceMut::move_pages`] without the unmap: `dst` names the same
    /// backing as `src`, and both stay mapped. `MREMAP_DONTUNMAP` of a shared
    /// mapping, where the old range keeps reaching the same pages.
    ///
    /// Not for a private page a store could reach through both: neither entry
    /// is marked copy-on-write here, so the caller is the one that knows the
    /// pages are shared or that it marks them.
    pub fn duplicate_pages(&mut self, src: u64, dst: u64, pages: u64) -> Result<(), Errno> {
        assert!(
            src + pages <= dst || dst + pages <= src,
            "move_pages of overlapping ranges"
        );
        let mut reserved = Vec::new();
        let there = ffi::ending_after(self.reservations, src).iter().map_while(|r| r.within(src, src + pages));
        reserved.try_reserve(there.clone().count()).map_err(|_| Errno::ENOMEM)?;
        reserved.extend(there.map(|r| ffi::Reservation { start: r.start - src + dst, ..r }));
        self.reservations.add(reserved.iter().copied()).map_err(|_| Errno::ENOMEM)?;
        let mut page = src;
        let end = src + pages;
        while page < end {
            if let Some(from) = self.space().pt(page) {
                let i = page - src;
                // Everything read out of `from` before `put` takes the tree
                // mutably -- which the borrow checker insists on: the two entries are
                // in one address space and may share a leaf.
                let data = from.duplicate();
                let (offset, flags) = (from.offset(), from.flags());
                // P_CODE is not inherited: the destination pages have no compiled
                // blocks yet and asbestos re-marks on the first compile. Copying it
                // would leave pages marked as code that nothing has translated.
                let was = self.put(dst + i, data, offset, flags & !ffi::P_CODE);
                debug_assert!(was.is_none(), "the destination is a hole");
                if charged(flags) {
                    anonbudget::anon_pages_add(1);
                }
            }
            self.space().next_page(&mut page);
        }
        anonbudget::anon_pages_add(self.space().promised(dst, pages));
        self.changed();
        Ok(())
    }

    /// Point `pages` pages from `start` at `data`, the first `offset` bytes into
    /// it and each after that a page further, with `flags`: `remap_file_pages`
    /// over shared anonymous memory, which rearranges pages inside one object.
    ///
    /// `data` covers `offset + pages` pages; the caller holds a reference, so
    /// unmapping what was there cannot free it.
    pub fn repoint(&mut self, start: u64, pages: u64, data: &Arc<Data>, offset: usize, flags: u32) {
        assert!(offset + (pages << ffi::PAGE_BITS) as usize <= data.size(), "repoint past its object");
        self.unmap_always(start, pages);
        for i in 0..pages {
            let at = offset + (i << ffi::PAGE_BITS) as usize;
            let was = self.put(start + i, Arc::clone(data), at, flags & !ffi::P_CODE);
            debug_assert!(was.is_none(), "unmapped above");
            if charged(flags) {
                anonbudget::anon_pages_add(1);
            }
        }
        self.changed();
    }

    /// Drop the private copy at `page` and show the file's page it was
    /// copied from again, copy-on-write: what `MADV_DONTNEED` and a
    /// truncation do to a copy on Linux. Answers whether `page` was one.
    pub fn revert_copy(&mut self, page: u64) -> bool {
        let Some(entry) = self.space().pt(page) else {
            return false;
        };
        let Some((data, offset)) = entry.data().and_then(|d| d.origin()).map(|o| o.page()) else {
            return false;
        };
        let data = Arc::clone(data);
        // Not P_CODE: the copy's compiled blocks go with it.
        let was = entry.flags();
        let flags = (was | ffi::P_COW) & !ffi::P_CODE;
        self.invalidate(page, was);
        drop(self.put(page, data, offset, flags));
        self.changed();
        true
    }

    /// Give `dst` the same mappings as this address space, marked
    /// copy-on-write -- `fork`. Two views, so two write locks: this one's entries
    /// gain `P_COW`.
    pub fn copy_on_write_into(&mut self, dst: &mut SpaceMut<'_>, start: u64, pages: u64) {
        let src = self.space();
        let mut anon_copied: u64 = 0;
        for (page, entry) in src.mapped(start, pages) {
            dst.clear_page(page);
            let flags = entry.flags();
            // MADV_DONTFORK: the child has nothing here at all.
            if flags & ffi::P_DONTFORK != 0 {
                continue;
            }
            // MADV_WIPEONFORK: the child has the mapping, zero-filled, and
            // keeps the disposition; `map_nothing` charges the page. A refusal
            // leaves the child a hole there, which is what it would see of a
            // DONTFORK page -- better than the parent's bytes, which are what
            // the advice exists to keep from it.
            if flags & ffi::P_WIPEONFORK != 0 {
                let keep = flags & !(ffi::P_CODE | ffi::P_COW | ffi::P_LOCKED);
                let _ = dst.map_nothing(page, 1, keep);
                continue;
            }
            // A shared mapping is not copied on write, which is what MAP_SHARED
            // means: both processes see each other's stores.
            if entry.flags() & ffi::P_SHARED == 0 {
                entry.add_flags(ffi::P_COW);
            }
            let data = entry.duplicate();
            // Not P_CODE: the child's asbestos has no blocks for this page yet
            // and re-marks on its own first compile. Not P_LOCKED: a lock is
            // the process's, and Linux clears VM_LOCKED in the child.
            let was = dst.put(page, data, entry.offset(), entry.flags() & !(ffi::P_CODE | ffi::P_LOCKED));
            debug_assert!(was.is_none(), "cleared above");
            // `charged()`, not `P_ANONYMOUS`. They are different questions -- the
            // budget counts *accessible* anonymous pages, because a PROT_NONE one
            // is address space and nothing else -- and this was the one of the
            // five places that changes the count which asked the wrong one. The
            // refund in `unmap_always` asks `charged()`, so every fork of a
            // PROT_NONE reservation charged pages nothing would ever give back:
            // 16384 per glibc malloc arena, permanent for the life of the
            // emulator, against a cap of 1048576.
            if charged(entry.flags()) {
                anon_copied += 1;
            }
        }
        // The child now has its own set of anonymous pages; they are decremented
        // per page when its mm is freed.
        anonbudget::anon_pages_add(anon_copied);

        // All or none: a child missing some of its parent's reservations would
        // fault where the parent does not, and one missing all of them is the same
        // as a refused `malloc` per node was before, only consistent. What a page's
        // flags say of a fork, above, a reservation's do.
        let kept = src
            .reservations
            .iter()
            .filter_map(|r| r.within(start, start + pages))
            .filter(|r| r.flags & ffi::P_DONTFORK == 0)
            .map(|r| ffi::Reservation { flags: r.flags & !ffi::P_LOCKED, ..r });
        let _ = dst.reservations.add(kept);
        anonbudget::anon_pages_add(dst.space().promised(start, pages));
        // What is above the parent's hint has no room in the child either.
        *dst.mmap_hint = *self.mmap_hint;
        self.changed();
        dst.changed();
    }
}
