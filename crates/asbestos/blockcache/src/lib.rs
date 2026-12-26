//! Which compiled blocks exist, where to find one, and which ones a mapping
//! change has to throw away.
//!
//! Three collections out of `asbestos/asbestos.c`: the table keyed by guest
//! address, the index keyed by guest *page* — so an `munmap` can find what it
//! invalidates without walking every block — and the jetsam list, which is
//! what a block goes on when it has been disconnected but may still be
//! executing on another thread.
//!
//! # The struct could change, which is why this is possible at all
//!
//! `struct fiber_block`'s layout is a contract with the gadgets, but only for
//! two fields: `entry.S` does `add _pc, x0, #FIBER_BLOCK_code`, and
//! `asbestos/offsets.c` **computes** `FIBER_BLOCK_code` at build time rather
//! than writing it down. So removing the three list nodes this crate replaces —
//! `chain`, `page[2]` and `jetsam` — moved `code` and nothing had to be told.
//!
//! # The chaining graph
//!
//! A block's last gadget holds the address of the next block, and chaining
//! overwrites it with that block's `code` pointer so the two run without
//! returning to the dispatch loop; disconnecting a block has to find everything
//! that jumped to it and put the address back. That was two intrusive lists per
//! slot in every block header, kept in C-shaped Rust on the argument that a
//! `list_add` ran on every dispatch; it runs once per new edge, and the graph is
//! [`Cache`]'s map since 2026-10-17. The header lost the four list nodes, and
//! `code` moved again with nothing told.
//!
//! # What the guest is owed when it rewrites its code
//!
//! A store invalidates the blocks of the page it lands on, on its way through
//! `mem_ptr`; [`Asbestos::page_written`] is that path. **A page with a block in the
//! index is a marked one** (`P_CODE`), which is how the store, and an `munmap`, know
//! that there is something to ask for here. The mark comes off under the cache lock,
//! which a compile holds from before it marks the page to after the block is in the
//! index, so there is no block that the store does not find, and none is compiled from a
//! page that is half patched by such a store.
//!
//! That was the cause of the `claude-cli` crashes: a guest JIT patches its own pages while
//! another of its threads runs into them, and a block of torn bytes stays for as long as
//! the page does. `IUL_NO_BLOCK_CACHE=2` made them disappear, for a block that is never
//! used again does not serve them twice. The answer was a sequence lock, a compile that
//! looked at the mark and the change generation when it was done and began again if either
//! had moved, sixteen times at the most. Until 2026-12-26 the store did not wait for it
//! either: it could land between that look and the block's going in, and the block was then
//! on a page without a mark, where it stayed when the page was unmapped and something else
//! mapped there.
//!
//! It misses two stores:
//!
//! - one through **another mapping** of the memory, whose guest page is not the
//!   one the blocks were compiled from;
//! - one that has been let by and has not landed when another thread marks the page
//!   and compiles from it.
//!
//! The architecture has an instruction for exactly this, so [`slow_ic_ivau`] is
//! what makes both good: it invalidates the page it names, and waits for a compile
//! already reading it. Until 2026-12-25 it only read the page.
//!
//! The rest of the contract is `ISB`'s, which ends the block it is in
//! (`crates/asbestos/gen`'s `system.rs`), so the dispatch loop notices the
//! invalidation before the next instruction.
//!
//! # Ownership
//!
//! The compiler allocates a block and hands it over; this owns it from
//! [`Cache::insert`] until it is freed, either directly or by way of the jetsam
//! list. Nothing else frees one.


#[path = "cache.rs"]
mod cache;
pub use cache::Cache;

use std::ffi::c_int;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};

// The shared Rust types and constants are re-exported by kernel-taskview.
use emu_abi as ffi;

type Block = ffi::fiber_block;


// ---------------------------------------------------------------------------
// `struct asbestos`
// ---------------------------------------------------------------------------

/// A JIT for one address space: its block cache, and the two locks that order
/// access to it against reclamation.
///
/// **This crate's type since 2026-10-17.** It was `emu_abi::asbestos`, a
/// `#[repr(C)]` struct in a lower crate with the cache behind a
/// `*mut c_void`, so every reach for the cache was `(*a).cache.cast::<Shared>()`
/// and a `cache_mut` whose contract -- "the caller holds `asbestos->lock`" --
/// nothing checked: the lock and the value it guards were two fields. They are
/// one [`locks::mutex::Mutex`] now, and holding its guard is the only way to
/// the cache. `struct mmu` keeps an opaque `*mut emu_abi::asbestos`, which
/// [`Asbestos::of`] turns back into this; nothing in the assembly reads it.
pub struct Asbestos {
    pub mmu: *mut ffi::mmu,
    /// Bumped under the cache lock when a block is invalidated; read with no
    /// lock by every JIT thread on every dispatch, to know its per-thread
    /// block cache is stale. `Relaxed` both ways -- what keeps a stale block
    /// from being freed under a thread is `jetsam_lock`, not this.
    pub invalidate_gen: AtomicU32,
    /// Threads inside the JIT.
    pub active_threads: AtomicU32,
    /// Held for reading by every thread in the JIT for its whole quantum, and
    /// tried for writing by whoever frees the jetsam list.
    pub jetsam_lock: locks::wrlock::wrlock_t,
    cache: locks::mutex::Mutex<Cache>,
    /// The cache's occupancy bits, for the one question asked **without** the
    /// lock: [`Asbestos::page_has_blocks`].
    occupied: Arc<[AtomicBool]>,
    /// The page a block is being compiled from, or [`NOT_COMPILING`]. One is
    /// enough: a compile holds the cache lock from before it reads the first
    /// instruction until the block is indexed. Written by [`Asbestos::compiling`].
    compiling: AtomicU64,
}

/// No page: a page number is an address without its low twelve bits.
const NOT_COMPILING: u64 = u64::MAX;

/// A block is being compiled, until this is dropped. See [`Asbestos::compiling`].
#[must_use = "dropping it says the compile is over"]
pub struct Compiling<'a>(&'a AtomicU64);

impl Drop for Compiling<'_> {
    fn drop(&mut self) {
        // Release: whoever reads this sees the block in the index.
        self.0.store(NOT_COMPILING, Ordering::Release);
    }
}

/// A block inside the cache is reached only under its lock; the raw `mmu` is
/// the address space this JIT belongs to, which outlives it.
// SAFETY: every field another thread touches is an atomic or a lock; `mmu` is
// read, never written, after construction.
unsafe impl Sync for Asbestos {}
// SAFETY: as `Sync`.
unsafe impl Send for Asbestos {}

impl Asbestos {
    /// A JIT for the address space whose MMU is `mmu`, as the opaque pointer
    /// `struct mmu` keeps. Freed with [`Asbestos::free`].
    pub fn create(mmu: *mut ffi::mmu) -> *mut ffi::asbestos {
        let cache = Cache::new();
        let occupied = cache.occupancy();
        Box::into_raw(Box::new(Asbestos {
            mmu,
            invalidate_gen: AtomicU32::new(0),
            active_threads: AtomicU32::new(0),
            jetsam_lock: Default::default(),
            cache: locks::mutex::Mutex::new(cache),
            occupied,
            compiling: AtomicU64::new(NOT_COMPILING),
        }))
        .cast()
    }

    /// Free every block, live and jetsam alike, and then the locks, which
    /// trap on `EBUSY`: a JIT thread still parked in `jetsam_lock` is a thread
    /// about to run code in a block this is freeing.
    ///
    /// # Safety
    /// `p` is null or came from [`Asbestos::create`]; nothing is executing any of
    /// its blocks and no thread is inside either lock.
    pub unsafe fn free(p: *mut ffi::asbestos) {
        if !p.is_null() {
            // SAFETY: the caller's contract.
            drop(unsafe { Box::from_raw(p.cast::<Asbestos>()) });
        }
    }

    /// The JIT `struct mmu` points at, borrowed.
    ///
    /// # Safety
    /// `p` is null or came from [`Asbestos::create`] and is not freed for `'a`.
    pub unsafe fn of<'a>(p: *mut ffi::asbestos) -> Option<&'a Asbestos> {
        // SAFETY: the caller's contract.
        unsafe { p.cast::<Asbestos>().as_ref() }
    }

    /// The cache, locked. It serialises a compile and an insert against an
    /// invalidation.
    pub fn cache(&self) -> locks::mutex::MutexGuard<'_, Cache> {
        locks::locked!(&self.cache)
    }

    /// The cache if it is free. The `chain` path, which will not wait: a chain
    /// is an optimisation, and blocking for it would put the dispatch loop
    /// behind whatever is compiling.
    pub fn try_cache(&self) -> Option<locks::mutex::MutexGuard<'_, Cache>> {
        locks::try_locked!(&self.cache)
    }

    /// Is there a block of this page? **The fast path**, with no lock: a racy
    /// false positive costs the slow path and nothing else; a false negative
    /// is impossible, because a block is indexed before anything can reach it
    /// and the bit is set with it.
    pub fn page_has_blocks(&self, page: u64) -> bool {
        self.occupied[cache::bucket(page)].load(Ordering::Acquire)
    }

    /// Throw away every block of a page in `start .. end`. The caller
    /// does not hold the cache lock.
    pub fn invalidate_range(&self, start: u64, end: u64) {
        self.retire_range(&mut self.cache(), start, end);
    }

    fn retire_range(&self, cache: &mut Cache, start: u64, end: u64) {
        let doomed = cache.blocks_in(start, end);
        for &block in &doomed {
            cache.retire(block);
        }
        if !doomed.is_empty() {
            self.invalidate_gen.fetch_add(1, Ordering::Release);
        }
    }

    /// One page that is going, or going to be another. Its caller holds the lock on
    /// the address space for writing, so nothing is being compiled, and the empty case
    /// is an index and a load, with no lock.
    pub fn invalidate_page(&self, page: u64) {
        if self.page_has_blocks(page) {
            self.invalidate_range(page, page + 1);
        }
    }

    /// A page that is marked is about to be stored to: throw its blocks away, and take
    /// the mark off with `unmark`. Both under the lock, which waits for a compile that
    /// has read the page or is reading it. See the module comment.
    pub fn page_written(&self, page: u64, unmark: impl FnOnce()) {
        let mut cache = self.cache();
        self.retire_range(&mut cache, page, page + 1);
        unmark();
    }
    /// Say that a block starting on `page` is about to be compiled. Held until
    /// the block is in the index, or is given up; `_cache` is the proof that the
    /// lock is held for as long.
    pub fn compiling(&self, _cache: &mut Cache, page: u64) -> Compiling<'_> {
        self.compiling.store(page, Ordering::Release);
        // Before the first instruction is read: see `code_changed`.
        fence(Ordering::SeqCst);
        Compiling(&self.compiling)
    }

    /// The guest says it has rewritten code on `page`: `IC IVAU`. Every block
    /// of the page goes, whatever the store that rewrote it did.
    ///
    /// Issued a cache line at a time over ranges with nothing compiled in them,
    /// so the empty case is a fence and two loads, with no lock.
    ///
    /// **An empty index is not enough to answer that nothing is there**, because
    /// a compile that has read the old bytes and not finished is not in it. The
    /// store came before this fence and `compiling` was published before the
    /// compile read anything, so either the compile read the new bytes or it is
    /// seen here -- and then taking the lock waits for it, and finds its block.
    pub fn code_changed(&self, page: u64) {
        fence(Ordering::SeqCst);
        // Before the index: a compile that ended in between has indexed its block.
        if self.compiling.load(Ordering::Acquire) == page || self.page_has_blocks(page) {
            self.invalidate_range(page, page + 1);
        }
    }

    /// Free every block, if no thread is inside one, and answer how many bytes that was: for
    /// a host that is short of memory. The next branch finds nothing and compiles what it
    /// needs. `also` frees what else the interpreter alone uses, while no thread is in it.
    ///
    /// The write side of `jetsam_lock`, as in [`Asbestos::collect_jetsam`], and for its
    /// reason. A thread that comes in after this empties its own caches first, for the
    /// generation has moved. A page stays marked for a block it had, which costs the next
    /// store to it one look.
    pub fn give_back(&self, also: impl FnOnce() -> usize) -> usize {
        let Some(_quiet) = locks::write_tryguard!(&self.jetsam_lock) else {
            return 0;
        };
        let Some(mut cache) = self.try_cache() else {
            return 0;
        };
        self.invalidate_gen.fetch_add(1, Ordering::Release);
        // SAFETY: the write side of `jetsam_lock` is held, so no thread is inside a block,
        // and each looks at the generation before it uses a pointer it kept.
        let blocks = unsafe { cache.give_back() };
        // Release the cache lock before `also()` acquires any other locks.
        drop(cache);
        blocks + also()
    }

    /// Free the blocks waiting to be freed, if this thread is the one that
    /// gets to.
    ///
    /// The write side of `jetsam_lock` is what establishes that no thread is
    /// still inside a block: every JIT thread holds the read side for its
    /// whole quantum. It is **tried** rather than taken, so exactly one thread
    /// cleans and the rest carry straight on -- many `node` worker threads all
    /// reaching for it at once is a multi-writer pattern that has been observed
    /// to wedge macOS's psynch rwlock, and the list is drained by whoever wins.
    ///
    /// The caller holds neither lock.
    pub fn collect_jetsam(&self) {
        if !self.cache().has_jetsam() {
            return;
        }
        if let Some(_quiet) = locks::write_tryguard!(&self.jetsam_lock) {
            // SAFETY: the write side of `jetsam_lock` is held, so no thread is
            // inside a block.
            unsafe { self.cache().free_jetsam() };
        }
    }
}

/// `IC IVAU, Xt`: operand `Xt`. See [`Asbestos::code_changed`].
///
/// The address is a data address, so its top byte is ignored. One nothing is
/// mapped at does nothing: there are no blocks there.
///
/// # Safety
/// The `slow_call` gadget's: `cpu` and `tlb` are the running frame's, and so is
/// the address space `tlb` names.
pub unsafe extern "C" fn slow_ic_ivau(cpu: *mut ffi::cpu_state, tlb: *mut ffi::tlb, _addr: u64, arg: u64) -> c_int {
    // SAFETY: the caller's contract; only this thread writes the registers.
    let (regs, asbestos) = unsafe { (&(*cpu).regs, Asbestos::of((*(*tlb).mmu).asbestos)) };
    // Register 31 is XZR here, which names page zero.
    let addr = regs.get(arg as usize & 0x1f).copied().unwrap_or(0) & 0x00ff_ffff_ffff_ffff;
    if let Some(asbestos) = asbestos {
        asbestos.code_changed(addr >> ffi::PAGE_BITS);
    }
    ffi::SLOW_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block with nothing in its code, which is all these tests need: the
    /// cache never reads `code`, only the gadgets do.
    fn block(addr: u64, end: u64) -> *mut Block {
        Block::alloc(Block::new(addr, end), &[0; 8]).expect("allocation").as_ptr()
    }

    const FAKE: u64 = Block::UNCHAINED;

    /// One whose first words after a gadget's are its exits, as `gen_end` would leave it,
    /// and where they are.
    fn block_to(addr: u64, end: u64, targets: &[u64]) -> (*mut Block, *mut u64) {
        let mut header = Block::new(addr, end);
        let mut code = vec![0];
        for (i, &target) in targets.iter().enumerate() {
            header.set_exit(i, code.len(), target);
            code.push(FAKE | target);
        }
        let b = Block::alloc(header, &code).expect("allocation").as_ptr();
        (b, Block::code(b).wrapping_add(1))
    }

    #[test]
    fn a_block_is_found_by_the_address_it_starts_at() {
        let mut c = Cache::new();
        let b = block(0x1000, 0x1020);
        unsafe { c.insert(b) };
        assert_eq!(c.lookup(0x1000), b);
        assert!(c.lookup(0x1004).is_null(), "not by an address inside it");
        assert_eq!(c.size(), (1, 8));
    }

    #[test]
    fn a_block_is_found_by_its_page() {
        let mut c = Cache::new();
        let b = unsafe { c.insert(block(0x1ff0, 0x1fff)) };
        // A table apart, and so in the same bucket.
        let other = unsafe { c.insert(block(0x40_1ff0, 0x40_1fff)) };
        assert_eq!(c.blocks_in(1, 2), vec![b]);
        assert_eq!(c.blocks_in(0x401, 0x402), vec![other]);
        assert!(c.blocks_in(0, 1).is_empty() && c.blocks_in(2, 0x401).is_empty());
        assert_eq!(c.blocks_in(0, 1 << 36).len(), 2, "and each once in a range wider than the table");
    }

    #[test]
    fn invalidating_takes_it_out_of_both_indexes_but_does_not_free_it() {
        // The whole point of the jetsam list: another thread may be executing
        // the block right now, and what makes the wait is jetsam_lock.
        let mut c = Cache::new();
        let b = unsafe { c.insert(block(0x1ff0, 0x1fff)) };
        c.retire(b);
        assert!(c.lookup(0x1ff0).is_null());
        assert!(c.blocks_in(1, 3).is_empty());
        assert_eq!(c.size(), (0, 0));
        assert!(
            unsafe { (*b.as_ptr()).is_jetsam.load(Ordering::Relaxed) },
            "and marked, which the chaining reads"
        );
        unsafe { c.free_jetsam() };
    }

    /// The lock-free answer follows the locked one: set by an insert, cleared
    /// when the last block in the bucket goes. A false negative here is a store to code that the JIT keeps
    /// running stale.
    #[test]
    fn the_lock_free_page_answer_follows_the_index() {
        let a = Asbestos::create(std::ptr::null_mut());
        // SAFETY: just made, freed below.
        let asb = unsafe { Asbestos::of(a) }.unwrap();
        assert!(!asb.page_has_blocks(1));
        unsafe { asb.cache().insert(block(0x1ff0, 0x1fff)) };
        unsafe { asb.cache().insert(block(0x1000, 0x1003)) };
        assert!(asb.page_has_blocks(1));
        assert!(!asb.page_has_blocks(2));
        asb.invalidate_page(1);
        assert!(!asb.page_has_blocks(1), "and cleared");
        assert_eq!(asb.invalidate_gen.load(Ordering::Relaxed), 1, "and the generation moved");
        asb.collect_jetsam();
        assert!(!asb.cache().has_jetsam(), "and freed, with no thread in the JIT");
        unsafe { Asbestos::free(a) };
    }

    /// A compile in progress has read the page and put nothing in the index yet.
    /// `IC IVAU` on another thread must wait for it and take its block.
    #[test]
    fn a_block_still_being_compiled_is_not_missed() {
        let a = Asbestos::create(std::ptr::null_mut());
        // SAFETY: just made, freed below.
        let asb = unsafe { Asbestos::of(a) }.unwrap();
        std::thread::scope(|s| {
            let mut cache = asb.cache();
            let compiling = asb.compiling(&mut cache, 1);
            // A page nothing is compiled from does not wait for the lock.
            asb.code_changed(2);
            let changed = s.spawn(|| asb.code_changed(1));
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(!changed.is_finished(), "answered before the compile was over");
            unsafe { cache.insert(block(0x1ff0, 0x1fff)) };
            drop(compiling);
            drop(cache);
        });
        assert!(!asb.page_has_blocks(1), "and the block went");
        assert_eq!(asb.invalidate_gen.load(Ordering::Relaxed), 1);
        asb.collect_jetsam();
        unsafe { Asbestos::free(a) };
    }

    /// Everything goes, retired blocks and the room for them as well, and what is compiled
    /// next is found. Unless a thread is inside a block, or may be.
    #[test]
    fn a_host_that_is_short_gets_every_block_that_nobody_runs() {
        let a = Asbestos::create(std::ptr::null_mut());
        // SAFETY: just made, freed below.
        let asb = unsafe { Asbestos::of(a) }.unwrap();
        let fill = || {
            let mut cache = asb.cache();
            for at in 0..3000 {
                // SAFETY: a block nothing else has.
                unsafe { cache.insert(block(0x1000 + at * 16, 0x1003 + at * 16)) };
            }
        };
        fill();
        asb.invalidate_page(1);
        locks::wrlock::read_lock(&asb.jetsam_lock);
        assert_eq!(asb.give_back(|| unreachable!("with a thread in the JIT")), 0);
        assert!(!asb.cache().lookup(0x2000).is_null());
        // SAFETY: taken above.
        unsafe { locks::wrlock::read_unlock(&asb.jetsam_lock) };

        let generation = asb.invalidate_gen.load(Ordering::Relaxed);
        let blocks = asb.cache().size().0;
        assert!(asb.give_back(|| 1 << 40) >= (1 << 40) + blocks * (size_of::<Block>() + 8 * 8 + 48));
        assert_ne!(asb.invalidate_gen.load(Ordering::Relaxed), generation, "every thread drops what it kept");
        assert_eq!(asb.cache().size(), (0, 0));
        assert!(!asb.cache().has_jetsam() && asb.cache().lookup(0x2000).is_null());
        assert!((0..1024).all(|page| !asb.page_has_blocks(page)));

        fill();
        assert!(!asb.cache().lookup(0x2000).is_null() && asb.page_has_blocks(2));
        asb.invalidate_page(2);
        assert!(asb.cache().lookup(0x2000).is_null());
        // SAFETY: nothing runs.
        unsafe { Asbestos::free(a) };
    }

    /// With nothing compiled or compiling, `IC IVAU` changes nothing: no thread
    /// is made to throw its caches away.
    #[test]
    fn a_line_with_no_code_in_it_invalidates_nothing() {
        let a = Asbestos::create(std::ptr::null_mut());
        // SAFETY: just made, freed below.
        let asb = unsafe { Asbestos::of(a) }.unwrap();
        unsafe { asb.cache().insert(block(0x5000, 0x5020)) };
        asb.code_changed(1);
        asb.code_changed(u64::MAX >> 12);
        assert_eq!(asb.invalidate_gen.load(Ordering::Relaxed), 0);
        assert!(asb.page_has_blocks(5));
        asb.code_changed(5);
        assert_eq!(asb.invalidate_gen.load(Ordering::Relaxed), 1);
        assert!(!asb.page_has_blocks(5));
        unsafe { Asbestos::free(a) };
    }

    #[test]
    fn a_second_block_for_one_address_stays_until_its_page_is_invalidated() {
        // IUL_NO_BLOCK_CACHE=2 compiles a fresh block on every dispatch. The
        // previous one is unreachable by lookup and a thread may still be
        // executing it, so it stays in `by_page` for an invalidation to find --
        // which is what the C did by leaving it in the hash chain.
        //
        // The first version of this retired it straight to jetsam while
        // `by_page` still pointed at it, so `free_jetsam` freed something an
        // invalidation was about to walk. This test is why that did not ship.
        let mut c = Cache::new();
        let first = block(0x1000, 0x1020);
        let second = block(0x1000, 0x1020);
        unsafe { c.insert(first) };
        unsafe { c.insert(second) };
        assert_eq!(c.lookup(0x1000), second, "a dispatch runs the newest");
        assert!(
            !unsafe { (*first).is_jetsam.load(Ordering::Relaxed) },
            "and the older one is still live"
        );
        assert_eq!(c.size(), (2, 16), "both are owned and both are counted");
        assert_eq!(c.blocks_in(1, 2).len(), 2, "and an invalidation finds both");
        for b in c.blocks_in(1, 2) {
            c.retire(b);
        }
        assert_eq!(c.size(), (0, 0));
        unsafe { c.free_jetsam() };
    }

    /// A chain patches the predecessor's slot to the successor's code, and
    /// disconnecting either end undoes exactly its half: the successor going
    /// puts the predecessor's original word back; the predecessor going takes
    /// it out of the successor's list, so a later disconnect of the successor
    /// writes into nothing that has been freed.
    #[test]
    fn a_chain_is_undone_from_either_end() {
        let mut c = Cache::new();
        let ((a, slot), b) = (block_to(0x1000, 0x1020, &[0x2000]), block(0x2000, 0x2020));
        let (ha, hb);
        unsafe {
            ha = c.insert(a);
            hb = c.insert(b);
            c.try_chain(a, b);
            assert_eq!(*slot, (*b).code.as_ptr() as u64, "patched to b's code");
            c.try_chain(a, b);
            assert_eq!(c.chained_into(hb), 1, "once, however often asked");

            c.disconnect(hb);
            assert_eq!(*slot, FAKE | 0x2000, "b going restores a's exit");
            assert_eq!(c.chained(), 0);

            c.try_chain(a, b);
            c.disconnect(ha);
            assert_eq!(c.chained_into(hb), 0, "a going leaves nothing in b's list");
            c.retire(ha);
            c.retire(hb);
            c.free_jetsam();
        }
    }

    /// A retired block's **own** exits go back to guest addresses too. A thread
    /// may be inside it, and its next exit must not run what was retired with it:
    /// a store that patches its own page retires the block doing the store and
    /// the block it branches to, and left the branch chained when the first was
    /// retired first.
    #[test]
    fn a_retired_block_jumps_into_nothing() {
        for a_first in [true, false] {
            let mut c = Cache::new();
            // `a` exits to `b` and to itself, a loop that falls out into `b`.
            let ((a, slots), b) = (block_to(0x1000, 0x101f, &[0x1020, 0x1000]), block(0x1020, 0x103f));
            unsafe {
                let (ha, hb) = (c.insert(a), c.insert(b));
                c.try_chain(a, b);
                c.try_chain(a, a);
                assert_eq!(*slots, (*b).code.as_ptr() as u64, "chained to b");
                assert_eq!(*slots.add(1), Block::code(a) as u64, "and to itself");
                for h in if a_first { [ha, hb] } else { [hb, ha] } {
                    c.retire(h);
                }
                assert_eq!(*slots, FAKE | 0x1020, "a retired first: {a_first}");
                assert_eq!(*slots.add(1), FAKE | 0x1000, "the loop, a retired first: {a_first}");
                assert_eq!(c.chained(), 0);
                c.free_jetsam();
            }
        }
    }

    #[test]
    fn a_range_bigger_than_the_index_walks_the_index() {
        // asbestos_invalidate_range is called with one page by the store path
        // and with the whole address space by nothing -- but pt_unmap_always
        // asks for 0..MEM_PAGES on teardown, and iterating 2^36 pages to find
        // three blocks would not return.
        let mut c = Cache::new();
        let b = unsafe { c.insert(block(0x1000, 0x1020)) };
        assert_eq!(c.blocks_in(0, 1 << 36), vec![b]);
        c.retire(b);
        unsafe { c.free_jetsam() };
    }

    #[test]
    fn everything_is_freed_when_the_address_space_goes() {
        // Both lists: live blocks and jetsam. Reached from asbestos_free.
        let mut c = Cache::new();
        unsafe { c.insert(block(0x1000, 0x1020)) };
        unsafe { c.insert(block(0x2000, 0x2020)) };
        let doomed = unsafe { c.insert(block(0x3000, 0x3020)) };
        c.retire(doomed);
        assert_eq!(c.size().0, 2);
        drop(c); // and valgrind or ASan is what checks the rest
    }
}
