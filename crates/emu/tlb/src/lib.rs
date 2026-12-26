//! The software TLB's misses and its lifetime.
//!
//! Every guest load and store goes through a lookup, and what that lookup does
//! on a *miss* is call [`tlb_handle_miss`] — the gadgets call it too, as
//! `entry.S`'s `bl NAME(tlb_handle_miss)`. So it is a call either way, and the
//! translate it performs reaches `mem_ptr`, which has been
//! `crates/kernel/pagetable`'s since 2026-09-02.
//!
//! # There is one implementation of the lookup, and the other one is assembly
//!
//! `emu/tlb.h` kept `__tlb_read_ptr` and `__tlb_write_ptr` as `forceinline`
//! functions, because `emu/tlb.c`'s operations inlined them on every call.
//! Those operations are [`access`] and the header went on 2026-09-09 with its
//! last reader; the two C callers it was kept for — `asbestos/guest-arm64/gen.c`,
//! which read four bytes per guest instruction while *compiling* a block, and
//! `kernel/native_offload_sym.c` — are Rust and gone respectively. Compilation
//! happens once per block and is amortised over every execution of it, so the
//! call it now pays is not on a hot path.
//!
//! What is left is the assembly's own copy of the lookup, which is a contract
//! no header could have helped with.
//!
//! `emu/tlb.c` itself went on 2026-09-06 with the last thing in it, a
//! sixteen-byte compare-exchange that is [`cas128`] now — which picks `caspal`
//! or the `ldaxp`/`stlxp` loop off `cfg(target_feature = "lse")`, the same
//! input clang chose from, checked target by target against it.
//!
//! # A cached translation is only as good as the generation it was taken at
//!
//! `mmu->changes` counts every mapping change, from whichever thread made it.
//! An entry records the generation its host pointer was valid for, and a hit is
//! rejected when the two differ — a partial `munmap` or a copy-on-write leaves
//! the old host page readable through its lingering refcount, so a stale
//! pointer does not fault, it silently reads the wrong bytes.
//!
//! [`tlb_handle_miss`] therefore translates under a **seqlock**: read the
//! generation, translate, read it again, and retry if it moved. A write miss on
//! a copy-on-write page does the copy inside the translate and bumps the
//! generation itself, so the first pass essentially always retries once. The
//! loop is bounded at eight, because a thread that keeps remapping could
//! otherwise livelock this one — past the cap it takes the last translation and
//! stamps the generation that goes with it, and the per-block coherence check
//! catches anything later.


use std::ffi::{c_int, c_void};
use std::sync::atomic::Ordering;

// The shared Rust types and constants are re-exported by kernel-taskview.
use emu_abi as ffi;

pub mod access;
pub mod cas128;

/// `struct tlb` as bindgen generates it, for a crate that holds one — the
/// symbol-level offload's handler context carries a `struct tlb *`.
pub use ffi::tlb as ffi_tlb;

/// What a miss asks of the address space above it, which is
/// `crates/kernel/pagetable`'s and so cannot be called from here directly.
///
/// It was `mmu.ops`, a `#[repr(C)]` table of `Option<extern "C" fn>` stored in
/// every address space, until 2026-10-16: one table, filled only by Rust and
/// read only here, with a `None` arm nothing could reach and a null `ops` that
/// would have been dereferenced. A hook installed once says the same thing.
#[derive(Clone, Copy)]
pub struct Translator {
    /// The host address for `page` as `kind` (`MEM_READ` or `MEM_WRITE`),
    /// resolving a fault -- a stack to grow, a copy-on-write to break. Null if
    /// the guest may not have it.
    ///
    /// # Safety
    /// `mmu` is live, and this thread holds its address space's read lock.
    pub translate: unsafe fn(mmu: *mut ffi::mmu, page: u64, kind: c_int) -> *mut c_void,
    /// As `translate` for `MEM_READ`, but null instead of resolving a fault or
    /// upgrading `mem->lock`: the block compiler uses it while holding
    /// `asbestos.cache()` so lock order is never inverted.
    ///
    /// # Safety
    /// As `translate`.
    pub translate_read_nofault: unsafe fn(mmu: *mut ffi::mmu, page: u64) -> *mut c_void,
    /// As `translate` for `MEM_WRITE`, but null instead of resolving a fault:
    /// a read miss uses it to fill write permission speculatively.
    ///
    /// # Safety
    /// As `translate`.
    pub translate_write_nofault: unsafe fn(mmu: *mut ffi::mmu, page: u64) -> *mut c_void,
}

static TRANSLATOR: std::sync::OnceLock<Translator> = std::sync::OnceLock::new();

/// Install the translator. `crates/kernel/pagetable`'s `mem_init` does, before
/// the first address space exists; a second install is ignored.
pub fn install_translator(t: Translator) {
    let _ = TRANSLATOR.set(t);
}

/// Whether [`install_translator`] has run, for the wiring test.
pub fn translator_installed() -> bool {
    TRANSLATOR.get().is_some()
}

/// A panic and not a null when missing: a TLB exists only for an address space
/// `mem_init` made, so a miss without a translator is a broken build, and a
/// null would read as a guest segfault far from the cause.
#[inline]
fn translator() -> &'static Translator {
    TRANSLATOR
        .get()
        .expect("emu_tlb: no translator installed; crates/kernel/pagetable's mem_init installs it")
}

/// Which entry an address hashes to.
///
/// The write watchpoint that used to live beside this is the assembly's alone:
/// `emu/tlb.h`'s `ENABLE_C_WRITE_WATCHPOINT` was keyed on the C lookup, and
/// `gadgets.h`'s `ENABLE_WRITE_WATCHPOINT` is the counterpart that remains.
/// The two globals it compares against are `crates/asbestos/diag`'s.
///
/// **This is a contract with the gadgets**, which compute the same index in
/// assembly (`tlb_lookup` in `gadgets.h`). The two halves of a page number are
/// mixed so that a stride of exactly `TLB_SIZE` pages — the blocks of an allocator
/// that aligns them, each with its header at the start — does not hit one entry
/// over and over.
pub(crate) fn index(addr: u64) -> usize {
    let page = addr >> ffi::PAGE_BITS;
    ((page ^ page >> ffi::TLB_BITS) & (ffi::TLB_SIZE as u64 - 1)) as usize
}

/// What `page_if_writable` is in the entry of a page that must not be stored through:
/// one that no address which hashes to that entry is in, since its neighbour hashes to
/// another.
///
/// The gadgets do not compare pages. They ask how far an address is from the one in the
/// entry, so a value that is merely no page's, as 1 was here until 2026-12-26, is near
/// to some addresses.
fn not_writable(page: u64) -> u64 {
    page ^ ffi::PAGE_SIZE as u64
}

/// The page an address is in, as an entry's `page` field holds it: the address
/// with its offset cleared, **not** a page number.
///
/// Named `page_of` until 2026-09-15, which is what three other crates
/// (`kernel/mmapcalls`, `asbestos/dispatch`, `asbestos/blockcache`) call a
/// function that answers `addr >> PAGE_BITS` — a page *number*. One name, two
/// meanings, in a tree where both appear. Nothing could confuse them (they are
/// private to their crates) except a reader, which is who the name is for.
///
/// The mask was written out as `0xffff_ffff_ffff_f000`, a 4096 spelled in hex
/// beside an `index` that derives its shift from `ffi::PAGE_BITS`. Derived
/// now, so the two cannot disagree — and `index` says why that matters: it is
/// a contract with the gadgets, which compute the same thing in assembly.
pub(crate) fn page_base(addr: u64) -> u64 {
    addr & !WITHIN_PAGE
}

/// The bits of an address that say where in its page it is.
pub(crate) const WITHIN_PAGE: u64 = ffi::PAGE_SIZE as u64 - 1;

/// The derived mask is the constant that was written out, to the bit. This is
/// a contract with the gadgets rather than an internal convenience, so the
/// value is asserted at compile time rather than left to a test that might not
/// be run on the build that matters.
const _: () = assert!(
    !(ffi::PAGE_SIZE as u64 - 1) == 0xffff_ffff_ffff_f000,
    "page_base's mask stopped being the one the gadgets compute"
);

/// The address space's change counter.
///
/// Acquire on every read: this is the check that decides whether a thread's
/// entries still describe the address space, so a stale or torn read is a
/// thread going on to use translations for memory that has been unmapped or
/// remapped. Three reads here were plain until ThreadSanitizer reported the
/// pair against `mem_changed`'s release store.
///
/// # Safety
/// `mmu` is live.
unsafe fn generation(mmu: *mut ffi::mmu) -> u64 {
    unsafe { (*mmu).changes.load(Ordering::Acquire) }
}

/// The generations [`next_generation`] has given out.
static GENERATIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A number for `mmu.changes`, which no address space has ever had and none
/// will have again. Never 0.
///
/// Each space counted from 0 until 2026-12-26. An entry left from the space
/// before an `execve` could then carry the number the new one had reached, so
/// the table was filled with nothing -- 256 KB of stores, for every `execve` and
/// for every new thread, and that much memory kept for one that does nothing.
/// Numbers used once refuse the old space's entries as they refuse this one's
/// old entries. And a zeroed entry is refused with them, 0 being nobody's, so a
/// new thread's table is the zeroes it was allocated as.
pub fn next_generation() -> u64 {
    // Relaxed: what is published with the number is published by storing it in
    // `mmu.changes`.
    GENERATIONS.fetch_add(1, Ordering::Relaxed) + 1
}

/// The address space has changed: no translation taken before this is good.
///
/// A swap and not a store, so that a thread which reads the last of several
/// numbers stored at once also sees what the others were stored for. They need
/// not end in order, only differ.
pub fn space_changed(changes: &std::sync::atomic::AtomicU64) {
    changes.swap(next_generation(), Ordering::Release);
}

/// Point a TLB at an address space.
///
/// An `execve` gives a thread a *different* `mmu`, which invalidates more than
/// the entries: the block cache and the reusable frame both describe code in
/// the old address space.
///
/// # Safety
/// `tlb` and `mmu` are live and this is the thread that owns `tlb`.
pub unsafe fn tlb_refresh(tlb: *mut ffi::tlb, mmu: *mut ffi::mmu) {
    unsafe {
        debug_assert_ne!((*mmu).space, 0, "an address space has a non-zero identity");
        debug_assert_ne!(generation(mmu), 0, "an address space has a non-zero generation");
        if (*tlb).mmu == mmu && (*tlb).mem_changes == generation(mmu) {
            return;
        }
        // The entries are left as they are, for a new address space as for the
        // same one moving on: every entry carries the generation it was filled
        // at, no generation is used twice, and the lookups (here, `cached`, and
        // the gadgets' inline one) refuse one that is not current. Flushing
        // wrote all 256 KB of the table.
        // The lock for [`give_back`], which looks at `mmu` from another thread.
        let _tables = ((*tlb).mmu != mmu || (*tlb).space != (*mmu).space).then(tables);
        if (*tlb).mmu != mmu {
            (*tlb).mmu = mmu;
        }
        if (*tlb).space != (*mmu).space {
            // A cached block has no such stamp. A table that has had no address
            // space yet is still the zeroes `tlb_new` got, and not written.
            if (*tlb).space != 0 {
                (*tlb).block_cache.fill(std::ptr::null_mut());
                (*tlb).block_cache_gen = 0;
                (*tlb).frame = None;
            }
            (*tlb).space = (*mmu).space;
        }
        (*tlb).mem_changes = generation(mmu);
    }
}

/// An entry that matches nothing: generation 0 is no address space's.
///
/// **Written whole**, which is what makes the flush below a vectorised fill
/// rather than 8192 pairs of strided stores. Setting only the two page fields
/// is less work on paper and measured 1.8x worse: a one-page `mprotect`, which
/// bumps the generation and so flushes on the way back to the guest, went 12.9
/// to 23.6 us. The C this replaces assigned the whole 32-byte struct and got
/// the good shape by accident.
const CLEAR: ffi::tlb_entry = ffi::tlb_entry {
    page: 0,
    page_if_writable: 0,
    host: 0,
    gen_: 0,
};

/// Forget every cached translation, current ones too: for a host fault inside a
/// gadget, which says that one of them is wrong.
///
/// # Safety
/// As [`tlb_refresh`].
pub unsafe fn tlb_flush(tlb: *mut ffi::tlb) {
    unsafe {
        (*tlb).mem_changes = generation((*tlb).mmu);
        (*tlb).entries.fill(CLEAR);
    }
}

/// How many TLBs are allocated right now, for `/proc/iul/objects`.
///
/// One per guest thread, and freed by that thread's own `pthread_exit`
/// handler — so a leak here is 288 KB per thread that ever ran, which is the
/// size that made this worth counting rather than reasoning about.
static LIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many TLBs exist.
pub fn tlb_live_count() -> usize {
    LIVE.load(Ordering::Relaxed)
}

/// Tables that threads which have ended left, for the next ones.
///
/// Making one costs a mapping and a fault for every page of it that is touched, and
/// a guest that starts a thread a millisecond paid for that a millisecond: a
/// quarter of a thread's whole life, measured with `threading.Thread`. Two are kept,
/// which is enough for one thread after another and no more memory than two threads.
static SPARE: std::sync::Mutex<[Option<Spare>; 2]> = std::sync::Mutex::new([None, None]);

struct Spare(std::ptr::NonNull<ffi::tlb>);
// SAFETY: a table nothing points at, on its way from one thread to another.
unsafe impl Send for Spare {}

/// The table of every guest thread. Under the lock each is mapped, and the address space
/// it is in stays the one it says.
static TABLES: std::sync::Mutex<Vec<Table>> = std::sync::Mutex::new(Vec::new());

struct Table(*mut ffi::tlb);
// SAFETY: what is used of it by a thread that does not own it is said by [`give_back`].
unsafe impl Send for Table {}

fn tables() -> std::sync::MutexGuard<'static, Vec<Table>> {
    TABLES.lock().unwrap_or_else(|p| p.into_inner())
}

fn host_page_size() -> usize {
    static PAGE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE.get_or_init(|| {
        // SAFETY: no preconditions.
        let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(p).ok().filter(|&n| n > 0).unwrap_or(4096)
    })
}

/// Give the host the memory of what the threads of an address space have cached, for a host
/// that is short of it, and answer how many bytes that is at the most. Of a process that
/// waits it is most of what it does not share with others, and it is found again a page at
/// a time.
///
/// New pages take the place of the old ones: of zeroes, which is a table of nothing. The
/// fields before the entries and behind the blocks stay as they are, with the entries that
/// share a page of the host's with them.
///
/// # Safety
/// No thread of the address space `mmu` is in the interpreter, or can enter it, until this
/// returns.
pub unsafe fn give_back(mmu: *const ffi::mmu) -> usize {
    let host_page = host_page_size();
    let from = std::mem::offset_of!(ffi::tlb, entries).next_multiple_of(host_page);
    let end = std::mem::offset_of!(ffi::tlb, block_cache_gen) / host_page * host_page;
    if from >= end {
        return 0;
    }
    // SAFETY: `mmu` is live for this call.
    let space = unsafe { (*mmu).space };
    let mut bytes = 0;
    for table in tables().iter() {
        // SAFETY: mapped, and `mmu` changes only under the lock that is held. The range is
        // whole pages of the table's own mapping, which only the interpreter reads, and
        // `tlb_refresh` writes with the lock.
        unsafe {
            if !std::ptr::eq((*table.0).mmu, mmu) || (*table.0).space != space {
                continue;
            }
            let (prot, flags) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_ANON | libc::MAP_PRIVATE | libc::MAP_FIXED);
            // Refused, the old pages are still there, and still true.
            if libc::mmap(table.0.byte_add(from).cast(), end - from, prot, flags, -1, 0) != libc::MAP_FAILED {
                bytes += end - from;
            }
        }
    }
    bytes
}

/// And the tables kept for threads to come. Answers how many bytes were unmapped.
pub fn give_back_spares() -> usize {
    let spares = std::mem::take(&mut *SPARE.lock().unwrap_or_else(|p| p.into_inner()));
    let mut bytes = 0;
    for spare in spares.into_iter().flatten() {
        // SAFETY: from `map_table`, and nothing else has it.
        unsafe { unmap_table(spare.0.as_ptr()) };
        bytes += size_of::<ffi::tlb>();
    }
    bytes
}

/// A TLB for one guest thread: one that a thread left, or a new one, in a mapping of
/// its own.
///
/// **A mapping and not an allocation**, because it is 288 KB of which a thread
/// touches a part: a page of it that is never touched is no memory. `calloc`
/// was thought to give that and did not -- macOS clears a block of this size by
/// writing it -- so every guest thread kept all of it, and starting one wrote it.
///
/// **All-zero is a usable table of nothing**: an entry says guest page 0 is cached
/// at host address 0, and at generation 0, which no address space is ever at
/// ([`next_generation`]). What a table lacks here is an address space.
/// [`tlb_refresh`] sets it, and every caller runs that before the first guest
/// access: `task_run_current`'s loop does it at the top of every iteration.
pub fn tlb_new() -> *mut ffi::tlb {
    LIVE.fetch_add(1, Ordering::Relaxed);
    let spare = SPARE.lock().unwrap_or_else(|p| p.into_inner()).iter_mut().find_map(Option::take);
    let tlb = spare.map_or_else(map_table, |s| s.0.as_ptr());
    tables().push(Table(tlb));
    tlb
}

fn map_table() -> *mut ffi::tlb {
    // SAFETY: a new mapping, wherever the host likes.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size_of::<ffi::tlb>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_ANON | libc::MAP_PRIVATE,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        // As `Box` would have: there is no guest thread without one.
        std::alloc::handle_alloc_error(std::alloc::Layout::new::<ffi::tlb>());
    }
    // All-zero is a valid `tlb`: every field is a pointer, an integer, an array
    // of those, or the frame's `Option<Box>`, whose `None` is zero.
    p.cast()
}

/// Give a table back, to be kept or unmapped.
///
/// # Safety
/// `tlb` came from [`tlb_new`] and nothing holds it any more.
pub unsafe fn tlb_free(tlb: *mut ffi::tlb) {
    let Some(non_null) = std::ptr::NonNull::new(tlb) else {
        return;
    };
    LIVE.fetch_sub(1, Ordering::Relaxed);
    {
        let mut tables = tables();
        // SAFETY: the caller's contract, and non-null above.
        unsafe { leave_the_space(&mut *tlb) };
        tables.retain(|t| !std::ptr::eq(t.0, tlb));
    }
    if let Some(place) = SPARE.lock().unwrap_or_else(|p| p.into_inner()).iter_mut().find(|s| s.is_none()) {
        *place = Some(Spare(non_null));
        return;
    }
    // SAFETY: the caller's contract.
    unsafe { unmap_table(tlb) };
}

/// # Safety
/// `tlb` came from [`map_table`] and nothing holds it any more.
unsafe fn unmap_table(tlb: *mut ffi::tlb) {
    // SAFETY: the caller's contract. Dropped in place first, for the frame it
    // owns and for whatever field grows a destructor next.
    unsafe {
        std::ptr::drop_in_place(tlb);
        libc::munmap(tlb.cast(), size_of::<ffi::tlb>());
    }
}

/// Take a table out of its address space, which may be freed before it has another.
///
/// What it has stays: the next thread is mostly one of the same process, and then finds
/// the translations, the blocks and the return targets of this one. A program that starts
/// a thread for each piece of work looked up every block that such a thread runs again.
/// In another address space the translations are refused by their generation, and the
/// blocks, which are pointers to what may be gone, are taken out by `tlb_refresh` before
/// they are looked at; whether any has gone in the same one, the dispatch loop asks as it
/// does after every syscall.
fn leave_the_space(tlb: &mut ffi::tlb) {
    tlb.mmu = std::ptr::null_mut();
    tlb.mem_changes = 0;
    if let Some(frame) = &mut tlb.frame {
        frame.last_code = std::ptr::null_mut();
    }
}

/// Translate `addr` and cache the result. Null if the guest may not have it,
/// with `segfault_addr` left for the caller to report.
///
/// Called from the header's inline lookup and from `entry.S` by `bl`.
///
/// # Safety
/// `tlb` is live, this is the thread that owns it, and its `mmu` is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tlb_handle_miss(
    tlb: *mut ffi::tlb,
    addr: u64,
    kind: c_int,
) -> *mut c_void {
    let mmu = unsafe { (*tlb).mmu };
    let page = page_base(addr);

    // The seqlock; see the module comment.
    // `gen` is a keyword in edition 2024, which is why the local is `at` and
    // the generated field is `gen_`.
    let mut at;
    let mut ptr;
    let mut attempt = 0;
    loop {
        at = unsafe { generation(mmu) };
        // No flush when the generation has moved: the entry is stamped below
        // and a stale one is refused by its stamp. See `tlb_refresh`.
        unsafe { (*tlb).mem_changes = at };
        ptr = unsafe { (translator().translate)(mmu, page, kind) };
        if unsafe { generation(mmu) } == at {
            break;
        }
        if attempt >= 8 {
            // Take the post-translate generation, so the entry stamped below is
            // at least self-consistent with this last translation.
            at = unsafe { generation(mmu) };
            unsafe { (*tlb).mem_changes = at };
            break;
        }
        attempt += 1;
    }

    if ptr.is_null() {
        unsafe { (*tlb).segfault_addr = addr };
        return std::ptr::null_mut();
    }

    debug_assert_eq!(ptr as u64 & WITHIN_PAGE, 0, "a guest page starts at a multiple of its size");
    unsafe {
        let entry = &mut (*tlb).entries[index(addr)];
        entry.page = page;
        entry.host = ptr as usize;
        // The generation this host pointer is valid for. A hit is trustworthy
        // only while `mmu->changes` still equals it.
        // bindgen renames `gen` to `gen_`: it is a keyword in edition 2024.
        entry.gen_ = at as usize;

        entry.page_if_writable = if kind == ffi::MEM_WRITE as c_int {
            page
        } else {
            // A read miss asks speculatively whether the page is writable too,
            // so that the store which usually follows a load does not miss
            // again. It must not *fault*: this is the no-fault entry point, and
            // a copy-on-write break here would do the copy for a read.
            if (translator().translate_write_nofault)(mmu, page).is_null() {
                not_writable(page)
            } else {
                page
            }
        };
        ptr.wrapping_byte_add((addr & WITHIN_PAGE) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_index_is_what_the_gadgets_compute() {
        // Written out as the assembly has it, which computes it on its own:
        // `eor x9, x7, x7, lsr #13; ubfx x9, x9, #12, #13`.
        assert_eq!(ffi::TLB_BITS, 13);
        assert_eq!(ffi::TLB_SIZE, 8192);
        for addr in [
            0u64,
            0x1000,
            0x1fff,
            0xdead_b000,
            0xffff_f000,
            0x1_2345_6789,
            0xc0_0000_0000,
            0xffff_ffff_f000,
        ] {
            let want = ((addr ^ addr >> 13) >> 12 & 8191) as usize;
            assert_eq!(index(addr), want, "{addr:#x}");
        }
    }

    /// The gadgets take an address for being in the page of the entry it hashes to if
    /// it is less than a page above it. So nothing that hashes to an entry may be that
    /// near to what it says instead of the page, when that may not be stored through.
    #[test]
    fn what_is_not_writable_is_near_to_nothing_that_looks_there() {
        for page in (0..1u64 << 14).chain([(1 << 25) - 1, 1 << 25, (1 << 36) - 1]) {
            let page = page << 12;
            let instead = not_writable(page);
            assert_eq!(instead & WITHIN_PAGE, 0);
            for near in [instead, instead + WITHIN_PAGE] {
                assert_ne!(index(near), index(page), "{page:#x}");
            }
        }
    }

    #[test]
    fn the_two_halves_of_an_address_are_mixed() {
        // Which is the point of the sum: a stride of exactly TLB_SIZE
        // pages -- what a page-table walk or a large memset produces -- would
        // otherwise land on one entry every time.
        let stride = 8192u64 << 12;
        let hits: std::collections::BTreeSet<usize> =
            (0..8).map(|i| index(0x1000_0000 + i * stride)).collect();
        assert!(
            hits.len() > 1,
            "a TLB_SIZE stride must not alias to one entry"
        );
    }

    fn new_space() -> ffi::mmu {
        ffi::mmu { changes: next_generation().into(), space: next_generation(), ..Default::default() }
    }

    /// A table on an address space nobody has mapped anything in: what a lookup
    /// answers comes from the table alone.
    fn with_tlb(f: impl FnOnce(*mut ffi::tlb, access::Tlb<'_>)) {
        let mut mmu = new_space();
        let tlb = tlb_new();
        // SAFETY: this thread's, and live until it is freed here.
        unsafe {
            tlb_refresh(tlb, &raw mut mmu);
            f(tlb, access::Tlb::new(tlb));
            tlb_free(tlb);
        }
    }

    /// Put a translation of `page` in the table, as a miss does.
    ///
    /// # Safety
    /// `tlb` is live, and this thread's.
    unsafe fn fill(tlb: *mut ffi::tlb, page: u64) {
        unsafe {
            let gen_ = generation((*tlb).mmu) as usize;
            (*tlb).entries[index(page)] = ffi::tlb_entry { page, page_if_writable: page, host: page as usize, gen_ };
        }
    }

    /// The zeroes it was allocated as, which say that page 0 is at host address
    /// 0, are refused; and nothing has been written over them, which is the
    /// memory a thread that touches little keeps.
    #[test]
    fn a_new_table_is_empty_as_it_is() {
        with_tlb(|_, handle| {
            for page in [0, 0x1000, 0x7f_f000] {
                assert_eq!(handle.cached(page, false), None);
                assert_eq!(handle.cached(page, true), None);
            }
        });
        let tlb = map_table();
        // SAFETY: just mapped, and nothing else has it.
        unsafe {
            assert!((*tlb).entries.iter().all(|e| (e.page, e.page_if_writable, e.gen_) == (0, 0, 0)));
            unmap_table(tlb);
        }
    }

    /// The next thread's table is the last one's: in the same address space it knows what
    /// that one did, and in another nothing, though it is at the same address.
    #[test]
    fn a_table_that_is_left_behind_is_of_its_own_address_space() {
        let mut mmu = new_space();
        let tlb = map_table();
        let block: *mut ffi::fiber_block = std::ptr::dangling_mut();
        // SAFETY: just mapped, and nothing else has it.
        unsafe {
            tlb_refresh(tlb, &raw mut mmu);
            fill(tlb, 0x4000);
            (*tlb).block_cache[7] = block;
            (*tlb).block_cache_gen = 3;
            let mut frame = ffi::fiber_frame::new_boxed();
            frame.ret_cache[9] = 1;
            frame.last_code = std::ptr::dangling_mut();
            (*tlb).frame = Some(frame);

            leave_the_space(&mut *tlb);
            assert!((*tlb).mmu.is_null());
            tlb_refresh(tlb, &raw mut mmu);
            assert_eq!(access::Tlb::new(tlb).cached(0x4000, true), Some(0x4000 as *mut u8));
            assert_eq!(((*tlb).block_cache[7], (*tlb).block_cache_gen), (block, 3));
            let frame = (*tlb).frame.as_ref().expect("the frame is kept, it is 33 KB of zeroes to make");
            assert!(frame.last_code.is_null());
            assert_eq!(frame.ret_cache[9], 1);

            // The space is freed, and the next one is where it was. The thread is in it
            // at once, or after having ended.
            for ended in [false, true] {
                (*tlb).block_cache[7] = block;
                (*tlb).block_cache_gen = 3;
                (*tlb).frame.get_or_insert_with(ffi::fiber_frame::new_boxed).ret_cache[9] = 1;
                if ended {
                    leave_the_space(&mut *tlb);
                }
                mmu = new_space();
                tlb_refresh(tlb, &raw mut mmu);
                assert_eq!(access::Tlb::new(tlb).cached(0x4000, false), None);
                assert!((*tlb).block_cache.iter().all(|b| b.is_null()));
                assert_eq!((*tlb).block_cache_gen, 0);
                assert!((*tlb).frame.as_ref().is_none_or(|f| f.ret_cache.iter().all(|&r| r == 0)));
            }
            unmap_table(tlb);
        }
    }

    /// What a thread that waits is robbed of it finds again, and no other thread loses any.
    #[test]
    fn a_table_that_is_given_back_is_one_of_nothing() {
        let (mut here, mut there) = (new_space(), new_space());
        let (waits, other) = (tlb_new(), tlb_new());
        let block: *mut ffi::fiber_block = std::ptr::dangling_mut();
        // SAFETY: this thread's, and nothing is in the interpreter.
        unsafe {
            for (tlb, mmu) in [(waits, &raw mut here), (other, &raw mut there)] {
                tlb_refresh(tlb, mmu);
                // In every page of the host's that it has.
                (*tlb).entries.fill(ffi::tlb_entry { page: 0x4000, page_if_writable: 0x4000, host: 0x4000, gen_: generation(mmu) as usize });
                (*tlb).block_cache.fill(block);
                (*tlb).block_cache_gen = 7;
            }
            let given = give_back(&raw const here);
            assert!(given > size_of::<ffi::tlb>() * 7 / 8 && given < size_of::<ffi::tlb>());
            let left = (*waits).entries.iter().filter(|e| e.gen_ != 0).count();
            assert_eq!((*waits).entries.len() - left, ((*waits).entries.iter().rev().take_while(|e| e.gen_ == 0)).count(), "all but the first of them");
            assert!(left < 512 && (*waits).block_cache.iter().take(2048).all(|b| b.is_null()));
            assert_eq!(((*waits).mmu, (*waits).block_cache_gen, (*waits).mem_changes), (&raw mut here, 7, generation(&raw mut here)));
            assert!((*other).entries.iter().all(|e| e.gen_ != 0) && (*other).block_cache.iter().all(|&b| b == block));

            // And it is as good as it was.
            fill(waits, 0x1234_5000);
            assert_eq!(access::Tlb::new(waits).cached(0x1234_5000, true), Some(0x1234_5000 as *mut u8));

            // One that has left is of no address space, and is not looked for.
            tlb_free(waits);
            assert_eq!(give_back(&raw const here), 0);
            tlb_free(other);
        }
    }

    /// An `execve` leaves the entries of the address space before it.
    #[test]
    fn another_address_space_finds_none_of_this_ones_translations() {
        with_tlb(|tlb, handle| {
            // SAFETY: `with_tlb`'s; `other` outlives its use here.
            unsafe {
                fill(tlb, 0x4000);
                assert_eq!(handle.cached(0x4000, true), Some(0x4000 as *mut u8));
                let mut other = new_space();
                let was = (*tlb).mmu;
                tlb_refresh(tlb, &raw mut other);
                assert_eq!(handle.cached(0x4000, false), None, "the old space's");
                // Nor however far this one counts.
                for _ in 0..100 {
                    space_changed(&other.changes);
                    assert_eq!(handle.cached(0x4000, false), None);
                }
                tlb_refresh(tlb, was);
            }
        });
    }

    #[test]
    fn no_generation_is_given_out_twice() {
        let mut all: Vec<u64> = std::thread::scope(|s| {
            let each = || (0..1000).map(|_| next_generation()).collect::<Vec<_>>();
            let threads: Vec<_> = (0..4).map(|_| s.spawn(each)).collect();
            threads.into_iter().flat_map(|t| t.join().unwrap()).collect()
        });
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 4000);
        assert_ne!(all[0], 0, "a zeroed entry's");
    }

    #[test]
    fn the_page_is_an_address_and_not_a_page_number() {
        // The entry has `addr & ~0xfff`, not `addr >> 12`, because the gadgets
        // subtract it from the address, and what is left is where in the page.
        assert_eq!(page_base(0x1234_5678), 0x1234_5000);
    }
}
