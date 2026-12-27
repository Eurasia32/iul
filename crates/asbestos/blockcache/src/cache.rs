//! Block cache indexes and ownership.

use super::*;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The page a guest address is in. Blocks are indexed by page so that
/// invalidating a mapping does not walk every block there is.
fn page_of(addr: u64) -> u64 {
    addr >> ffi::PAGE_BITS
}

/// How many page buckets. `FIBER_PAGE_HASH_SIZE` in `asbestos/asbestos.h`,
/// which the C used for the same index.
const PAGE_BUCKETS: usize = ffi::FIBER_PAGE_HASH_SIZE as usize;

pub(crate) fn bucket(page: u64) -> usize {
    (page as usize) % PAGE_BUCKETS
}

/// The bits of an unchained exit that are the guest pc: the low 56, keeping
/// bits 55:48 intact so an unmapped high-bit target faults at its real address
/// (matching `control.S`'s `0x00ffffffffffffff` mask in `unchained`). Bit 63 is
/// [`Block::UNCHAINED`], which says that the word is an address. Chaining puts
/// a pointer to the code of the block there instead, so the last gadget jumps
/// straight to it.
const EXIT_PC_MASK: u64 = (1 << 56) - 1;

/// No node, and no element of a list.
const NONE: u32 = u32::MAX;

/// Where an element is in a doubly linked list of elements. Which list it is on
/// is for the element's owner to know: the head has no `prev`.
#[derive(Clone, Copy)]
struct Link {
    prev: u32,
    next: u32,
}

const UNLINKED: Link = Link { prev: NONE, next: NONE };

/// One exit of a block, and the block it has been chained to.
#[derive(Clone, Copy)]
struct Exit {
    /// The node of the block it jumps straight into, or [`NONE`].
    to: u32,
    /// Its place among everything that jumps straight into that block.
    link: Link,
}

const UNCHAINED: Exit = Exit { to: NONE, link: UNLINKED };

/// What the cache knows of one block beside the block: its places in the two
/// indexes and in the chaining graph.
///
/// All of it is indexes into one array, so an edge or an index entry is no
/// allocation, removing one is no search, and there is nothing unsafe in it.
/// Until 2026-12-26 it was three structures: a table of 1024 buckets of 48 bytes
/// for the pages, written whole for every address space there was; a chain
/// through the block headers; and a `HashMap` from each block to what jumps into
/// it, 96 KB for the 700 blocks an `execve` of `/bin/true` compiles, with the
/// rehashing on the way there. A process that sleeps kept about 150 KB of it, and
/// keeps 50 KB of this.
struct Node {
    /// The block, or `None` for a node on the free list.
    block: Option<Held>,
    /// The next block in its address chain; the next free node of a free one.
    next: u32,
    /// The first element of the list of exits that jump straight into it. An
    /// element is `node * 2 + exit`.
    preds: u32,
    /// Its place in the list of its page. An element is the node.
    page: Link,
    exits: [Exit; 2],
}

const _: () = assert!(size_of::<Node>() == 48, "48 bytes a block, for every block there is");

/// Which node an exit is of, and which of its two.
fn element(e: u32) -> (usize, usize) {
    ((e >> 1) as usize, (e & 1) as usize)
}

/// A block this cache holds.
///
/// **The one place the cache's ownership is a type.** Made only by
/// [`Cache::insert`], which took the block fresh from the compiler; a block
/// leaves only through `Block::free` in this file. So every `Held` the cache
/// stores names a live block, and reading its header is safe -- what other
/// threads touch while it is shared is the code after the header, and the
/// header's one mutable field, `node`, is written only through `&mut Cache`.
///
/// It was `usize` and `*mut Block` until 2026-10-18, each read of a header an
/// `unsafe` block repeating that argument.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Held(NonNull<Block>);

// SAFETY: a `Held` is an address the cache's lock serialises access through;
// the block itself is shared between threads by design.
unsafe impl Send for Held {}

impl Held {
    pub fn as_ptr(self) -> *mut Block {
        self.0.as_ptr()
    }
}

/// Everything one address space's compiled blocks are held in.
///
/// # The page lists are the owner and `by_addr` is a lookup
///
/// Every live block is in the list of the page it was compiled from; `by_addr` says which block a *dispatch* should run for an address, and there
/// can be a block it no longer finds. `IUL_NO_BLOCK_CACHE=2` compiles a fresh
/// block on every dispatch, so the previous one is behind the newest in its
/// chain while a thread may still be executing it, and an invalidation finds it
/// by its page.
///
/// Getting that wrong is a use-after-free rather than a leak, which is what
/// `a_second_block_for_one_address_stays_until_its_page_is_invalidated` is for:
/// the first version of this retired the shadowed block straight to jetsam
/// while its page still named it, and `free_jetsam` would then have freed
/// something an invalidation was about to walk.
pub struct Cache {
    /// One for each block, and the free ones among them.
    nodes: Vec<Node>,
    /// The first free node, or [`NONE`].
    free: u32,
    /// Which block a dispatch runs for an address: a direct-mapped table of
    /// chain heads, indexed by [`Cache::slot`], threaded through [`Node::next`].
    ///
    /// **Not a `HashMap`**, and the reason is measured: hashbrown's insert and
    /// lookup against an index and four stores cost 4% on a workload that is
    /// nothing but `execve`. Two things it needs from a hash table it does not
    /// have — an owned key and safety — it does not need: the key is in the
    /// block, and the whole cache is behind `asbestos->lock`.
    by_addr: Vec<u32>,
    /// How many blocks there are.
    count: usize,
    /// The first element of the list of each page bucket.
    ///
    /// Direct-mapped rather than a `HashMap`, and the C's shape: `page % 1024`
    /// into a fixed array, so asking whether a page holds anything is an index
    /// and a compare rather than a hash. That question is asked on **every store
    /// to a code page** — `mem_ptr`'s W^X path calls
    /// `asbestos_invalidate_page` — and on every page of an `munmap`. A bucket
    /// can hold blocks from other pages, so the walk filters, exactly as the
    /// C's chain did.
    by_page: Vec<u32>,
    /// Whether each `by_page` bucket is non-empty, for the one question asked
    /// **without** the lock: [`Asbestos::page_has_blocks`]. Written here, under
    /// the lock, after every change to a bucket; shared with [`Asbestos`] so the
    /// reader never forms a reference to this struct while a writer holds
    /// `&mut` to it.
    occupied: Arc<[AtomicBool]>,
    /// Disconnected, and waiting for every thread to leave the JIT before it
    /// can be freed. `asbestos->jetsam_lock` is what makes that wait; this is
    /// only the list.
    jetsam: Vec<Held>,
    /// How much gadget memory the live blocks take, for the resize trace.
    mem_used: usize,
}

impl Default for Cache {
    fn default() -> Cache {
        Cache::new()
    }
}

impl Cache {
    pub fn new() -> Cache {
        Cache {
            nodes: Vec::new(),
            free: NONE,
            // Sized up front, as the C's was: the blocks one `execve` compiles
            // -- 679 for `/bin/true` -- go in without a rehash.
            by_addr: vec![NONE; ffi::FIBER_INITIAL_HASH_SIZE as usize],
            count: 0,
            by_page: vec![NONE; PAGE_BUCKETS],
            occupied: (0..PAGE_BUCKETS).map(|_| AtomicBool::new(false)).collect(),
            jetsam: Vec::new(),
            mem_used: 0,
        }
    }

    /// The occupancy bits, shared with the [`Asbestos`] that asks them
    /// without the lock.
    pub(crate) fn occupancy(&self) -> Arc<[AtomicBool]> {
        Arc::clone(&self.occupied)
    }

    /// Whether any retired blocks are waiting for reclamation.
    pub fn has_jetsam(&self) -> bool {
        !self.jetsam.is_empty()
    }

    /// A held block's header. See [`Held`] for why this is safe.
    fn header(&self, b: Held) -> &Block {
        // SAFETY: `Held`'s invariant.
        unsafe { b.0.as_ref() }
    }

    /// The block of a node on a list.
    fn block(&self, node: usize) -> Held {
        self.nodes[node].block.expect("a node on a list has a block")
    }

    /// The node of a block that is in here, or [`NONE`].
    fn node_of(&self, b: Held) -> u32 {
        self.header(b).node
    }

    /// The nodes on the address chain that begins at `slot`, newest first.
    fn chain(&self, slot: usize) -> impl Iterator<Item = usize> + '_ {
        let some = |n: u32| (n != NONE).then_some(n as usize);
        std::iter::successors(some(self.by_addr[slot]), move |&n| some(self.nodes[n].next))
    }

    /// The nodes on the list of page bucket `b`.
    fn on_page(&self, b: usize) -> impl Iterator<Item = usize> + '_ {
        let some = |n: u32| (n != NONE).then_some(n as usize);
        std::iter::successors(some(self.by_page[b]), move |&n| some(self.nodes[n].page.next))
    }

    /// The exits that jump straight into the block of `node`, as elements.
    #[cfg(test)]
    fn preds(&self, node: usize) -> impl Iterator<Item = u32> + '_ {
        let some = |e: u32| (e != NONE).then_some(e);
        std::iter::successors(some(self.nodes[node].preds), move |&e| {
            let (node, exit) = element(e);
            some(self.nodes[node].exits[exit].link.next)
        })
    }

    /// The block compiled for `addr`, or null.
    pub fn lookup(&self, addr: u64) -> *mut Block {
        self.chain(self.slot(addr))
            .map(|n| self.block(n))
            .find(|&b| self.header(b).addr == addr)
            .map_or(std::ptr::null_mut(), Held::as_ptr)
    }

    /// Double the table when the average chain reaches two, which is what the
    /// C did and for the same reason: a longer chain is a walk on the
    /// block-cache miss path.
    fn grow_if_full(&mut self) {
        if self.count < self.by_addr.len() * 2 {
            return;
        }
        let mut chained = Vec::with_capacity(self.count);
        for slot in 0..self.by_addr.len() {
            chained.extend(self.chain(slot));
        }
        self.by_addr = vec![NONE; self.by_addr.len() * 2];
        // From the back, so that of two blocks for one address the newest is
        // still the first.
        for node in chained.into_iter().rev() {
            self.push_addr(node);
        }
    }

    /// Which chain holds the block for `addr`: the *instruction* number, because
    /// the low two bits of an address are the same for every block. By the address
    /// itself, three slots in four were never used and a chain was four times as
    /// long as the load factor `grow_if_full` keeps.
    fn slot(&self, addr: u64) -> usize {
        (addr >> 2) as usize % self.by_addr.len()
    }

    /// Put a block at the head of its address chain.
    fn push_addr(&mut self, node: usize) {
        let at = self.slot(self.header(self.block(node)).addr);
        self.nodes[node].next = self.by_addr[at];
        self.by_addr[at] = node as u32;
    }

    /// Take a block out of its address chain.
    fn unlink_addr(&mut self, node: usize) {
        let at = self.slot(self.header(self.block(node)).addr);
        let next = self.nodes[node].next;
        let previous = self.chain(at).take_while(|&n| n != node).last();
        match previous {
            Some(previous) => self.nodes[previous].next = next,
            None => self.by_addr[at] = next,
        }
    }

    /// The page a block was compiled from.
    fn page(&self, b: Held) -> u64 {
        page_of(self.header(b).addr)
    }

    /// Put a block on the list of its page's bucket.
    fn push_page(&mut self, node: usize) {
        let b = bucket(self.page(self.block(node)));
        let next = std::mem::replace(&mut self.by_page[b], node as u32);
        if next != NONE {
            self.nodes[next as usize].page.prev = node as u32;
        }
        self.nodes[node].page = Link { prev: NONE, next };
        self.occupied[b].store(true, Ordering::Release);
    }

    /// Take a block off that list.
    fn unlink_page(&mut self, node: usize) {
        let Link { prev, next } = std::mem::replace(&mut self.nodes[node].page, UNLINKED);
        if next != NONE {
            self.nodes[next as usize].page.prev = prev;
        }
        if prev != NONE {
            self.nodes[prev as usize].page.next = next;
        } else {
            let b = bucket(self.page(self.block(node)));
            self.by_page[b] = next;
            self.occupied[b].store(next != NONE, Ordering::Release);
        }
    }

    /// Record that an exit of `from` jumps straight into the block of `to`.
    fn push_pred(&mut self, from: usize, exit: usize, to: usize) {
        let e = (from * 2 + exit) as u32;
        let next = std::mem::replace(&mut self.nodes[to].preds, e);
        if next != NONE {
            let (n, x) = element(next);
            self.nodes[n].exits[x].link.prev = e;
        }
        self.nodes[from].exits[exit] = Exit { to: to as u32, link: Link { prev: NONE, next } };
    }

    /// Forget where an exit was chained to.
    fn unlink_pred(&mut self, from: usize, exit: usize) {
        let Exit { to, link: Link { prev, next } } = std::mem::replace(&mut self.nodes[from].exits[exit], UNCHAINED);
        if next != NONE {
            let (n, x) = element(next);
            self.nodes[n].exits[x].link.prev = prev;
        }
        if prev != NONE {
            let (n, x) = element(prev);
            self.nodes[n].exits[x].link.next = next;
        } else {
            self.nodes[to as usize].preds = next;
        }
    }

    /// Take ownership of a freshly compiled block.
    ///
    /// # Safety
    /// `block` came from the compiler and is not in any cache; the caller
    /// holds `asbestos->lock`.
    pub unsafe fn insert(&mut self, block: *mut Block) -> Held {
        let block = Held(NonNull::new(block).expect("a compiled block is not null"));
        self.mem_used += self.header(block).used();
        let new = Node { block: Some(block), next: NONE, preds: NONE, page: UNLINKED, exits: [UNCHAINED; 2] };
        let node = if self.free == NONE {
            self.nodes.push(new);
            self.nodes.len() - 1
        } else {
            let node = self.free as usize;
            self.free = self.nodes[node].next;
            self.nodes[node] = new;
            node
        };
        assert!(node < (NONE / 2) as usize, "block cache node index overflow");
        // SAFETY: the caller's contract; nothing else has the block yet.
        unsafe { (*block.as_ptr()).node = node as u32 };
        debug_assert_eq!(page_of(self.header(block).end_addr()), self.page(block), "a block is of one page");
        self.push_page(node);
        // Last writer wins: prepended, so a lookup finds the newest, and the
        // block it displaces stays on its page's list for an invalidation to
        // find.
        self.grow_if_full();
        self.push_addr(node);
        self.count += 1;
        block
    }

    /// Take a block out of both indexes, without freeing it.
    fn unindex(&mut self, block: Held) {
        let node = self.node_of(block) as usize;
        self.mem_used = self.mem_used.saturating_sub(self.header(block).used());
        self.unlink_addr(node);
        self.unlink_page(node);
        self.count -= 1;
        self.nodes[node].block = None;
        self.nodes[node].next = std::mem::replace(&mut self.free, node as u32);
        // SAFETY: `Held`'s invariant; `&mut self` is the cache lock, which
        // everything that reads or writes `node` holds.
        unsafe { (*block.as_ptr()).node = NONE };
    }

    /// Retire a block: out of the chaining graph and the indexes, marked dead,
    /// and onto the jetsam list.
    ///
    /// It is **not** freed: another thread may be executing it right now, and
    /// what makes the wait is `asbestos->jetsam_lock`, held for reading for as
    /// long as a thread is in the JIT.
    pub(crate) fn retire(&mut self, block: Held) {
        self.disconnect(block);
        self.unindex(block);
        self.header(block).is_jetsam.store(true, Ordering::Relaxed);
        self.jetsam.push(block);
    }

    /// Is there a block of this page? With the lock held; [`Asbestos`] answers
    /// the same question without it.
    pub fn page_has_blocks(&self, page: u64) -> bool {
        // The bucket is shared with every page congruent to this one mod 1024,
        // so a non-empty bucket does not prove a block is on *this* page --
        // which is what the C's `list_null` check answered too. A false
        // positive costs the slow path; a false negative is impossible,
        // because a block is indexed before anything can reach it.
        self.by_page[bucket(page)] != NONE
    }

    /// Every block of a page in `start .. end`.
    pub(crate) fn blocks_in(&self, start: u64, end: u64) -> Vec<Held> {
        // Over the buckets the range can reach, filtering by the block's own
        // page -- a bucket holds blocks from every page congruent to it. A
        // range wider than the table reaches all of them, and each once.
        (start..end)
            .take(PAGE_BUCKETS)
            .flat_map(|page| self.on_page(bucket(page)))
            .map(|n| self.block(n))
            .filter(|&b| (start..end).contains(&self.page(b)))
            .collect()
    }

    /// Free everything on the jetsam list. The caller has established that no
    /// thread is in the JIT.
    ///
    /// # Safety
    /// Nothing is executing any of them.
    pub unsafe fn free_jetsam(&mut self) {
        for block in self.jetsam.drain(..) {
            // SAFETY: the caller's contract, and `Held`'s: retired here, so
            // in no index, and freed once because drained.
            unsafe { Block::free(block.as_ptr()) };
        }
    }

    /// Free every block, retired or not, and shrink tables in place without fresh
    /// allocations while the host is short of memory. Answers how many bytes were
    /// released.
    ///
    /// # Safety
    /// Nothing is executing any of them, or has a pointer to one that it does not check
    /// against the generation first.
    pub(super) unsafe fn give_back(&mut self) -> usize {
        let live_blocks = self.count * size_of::<Block>() + self.mem_used * size_of::<u64>();
        let retired_blocks: usize = self
            .jetsam
            .iter()
            .map(|&b| size_of::<Block>() + self.header(b).used() * size_of::<u64>())
            .sum();
        let nodes_bytes = self.nodes.capacity() * size_of::<Node>();
        let jetsam_bytes = self.jetsam.capacity() * size_of::<Held>();
        let addr_before = self.by_addr.capacity();

        for block in self.nodes.iter().filter_map(|n| n.block).chain(self.jetsam.drain(..)) {
            // SAFETY: the caller's contract and `Held`'s invariant.
            unsafe { Block::free(block.as_ptr()) };
        }
        self.nodes = Vec::new();
        self.jetsam = Vec::new();
        self.free = NONE;
        self.count = 0;
        self.mem_used = 0;

        let initial = ffi::FIBER_INITIAL_HASH_SIZE as usize;
        if self.by_addr.len() > initial {
            self.by_addr.truncate(initial);
            self.by_addr.shrink_to_fit();
        }
        self.by_addr.fill(NONE);
        self.by_page.fill(NONE);
        for o in self.occupied.iter() {
            o.store(false, Ordering::Release);
        }
        let addr_freed = addr_before.saturating_sub(self.by_addr.capacity()) * size_of::<u32>();
        live_blocks + retired_blocks + nodes_bytes + jetsam_bytes + addr_freed
    }

    /// Patch `from`'s exit to jump straight into `to`, for each of the two
    /// slots that still holds `to`'s *address*.
    ///
    /// A slot that has already been chained holds a code pointer instead, so
    /// running twice does nothing the second time -- which is what keeps an exit
    /// on at most one block's list.
    ///
    /// It runs on every dispatch that follows an *unchained* exit: once chained,
    /// the gadget jumps straight to `to` and the dispatch loop never sees the
    /// edge again.
    ///
    /// # Safety
    /// Both are live blocks this cache owns or a dispatch is about to run, and
    /// neither has been freed.
    pub unsafe fn try_chain(&mut self, from: *mut Block, to: *mut Block) {
        // SAFETY: the caller's contract; the slots point into `from`'s code.
        unsafe {
            // A block marked jetsam is assumed to have no pointers left, so
            // none may be minted to or from it: it would outlive the free. One
            // that is not in here has nowhere to keep them either.
            let (f, t) = ((*from).node, (*to).node);
            if (*from).is_jetsam.load(Ordering::Relaxed) || (*to).is_jetsam.load(Ordering::Relaxed) || f == NONE || t == NONE {
                return;
            }
            for i in 0..2 {
                if self.nodes[f as usize].exits[i].to != NONE {
                    continue;
                }
                let Some((slot, unchained)) = Block::exit(from, i) else {
                    continue;
                };
                // A thread may be running through it, and reads what it finds there.
                let slot = AtomicU64::from_ptr(slot);
                let cur = slot.load(Ordering::Relaxed);
                if (cur & Block::UNCHAINED) == 0
                    || cur != unchained
                    || cur & EXIT_PC_MASK != (*to).addr
                {
                    continue;
                }
                slot.store((*to).code.as_ptr() as usize as u64, Ordering::Release);
                self.push_pred(f as usize, i, t as usize);
            }
        }
    }

    /// Undo the chaining for one block, in both directions: everything that
    /// jumped straight into it gets the original address back, and so does every
    /// exit of its own. Called **before** it leaves the indexes.
    ///
    /// Its own exits matter although nothing will look it up again: a thread may
    /// be inside it, and the block it was chained to may be retired next, by the
    /// same store. They were left patched until 2026-12-25, so of two blocks on
    /// one page the first retired still jumped into the second -- the old code,
    /// after an `ISB` -- and a block chained to itself never let go at all.
    pub(crate) fn disconnect(&mut self, block: Held) {
        let node = self.node_of(block) as usize;
        for exit in 0..2 {
            if self.nodes[node].exits[exit].to != NONE {
                self.unchain(node, exit);
            }
        }
        // The head each time: taking an exit off the list moves it.
        while self.nodes[node].preds != NONE {
            let (from, exit) = element(self.nodes[node].preds);
            self.unchain(from, exit);
        }
    }

    /// Give one chained exit back the address the compiler wrote.
    fn unchain(&mut self, node: usize, exit: usize) {
        let block = self.block(node).as_ptr();
        // SAFETY: `Held`'s invariant; the slot is in the block's own code. Another
        // thread may be running through it.
        unsafe {
            let (slot, unchained) = Block::exit(block, exit).expect("an exit that is chained is one");
            AtomicU64::from_ptr(slot).store(unchained, Ordering::Release);
        }
        self.unlink_pred(node, exit);
    }

    /// How many blocks are live, and how much gadget memory they hold.
    pub fn size(&self) -> (usize, usize) {
        (self.count, self.mem_used)
    }

    /// How many exits jump straight into a block, for the tests.
    #[cfg(test)]
    pub(crate) fn chained_into(&self, block: Held) -> usize {
        self.preds(self.node_of(block) as usize).count()
    }

    /// How many exits are chained at all, for the tests.
    #[cfg(test)]
    pub(crate) fn chained(&self) -> usize {
        self.nodes.iter().filter(|n| n.block.is_some()).flat_map(|n| &n.exits).filter(|e| e.to != NONE).count()
    }
}

impl Drop for Cache {
    /// Frees every block, live and jetsam alike. Reached from `asbestos_free`,
    /// which runs when the address space is gone.
    fn drop(&mut self) {
        for block in self.nodes.iter().filter_map(|n| n.block).chain(self.jetsam.drain(..)) {
            // SAFETY: `Held`'s invariant; a live block has one node, a retired
            // one none, and nothing runs in a dropped address space.
            unsafe { Block::free(block.as_ptr()) };
        }
        for o in self.occupied.iter() {
            o.store(false, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod table_tests {
    use super::*;

    fn block(addr: u64, end_addr: u64) -> *mut Block {
        Block::alloc(Block::new(addr, end_addr), &[0; 8]).expect("allocation").as_ptr()
    }

    /// Instructions are four bytes apart, so a table as long as a run of code
    /// has a slot for each of them. Indexed by the whole address it used one
    /// slot in four, and a chain was four times as long as its load factor said.
    #[test]
    fn every_slot_of_the_address_table_is_used() {
        let mut c = Cache::new();
        let slots = c.by_addr.len();
        for i in 0..slots as u64 {
            let addr = 0x5555_0000_0000 + 4 * i;
            // SAFETY: a block nothing else has.
            unsafe { c.insert(block(addr, addr + 3)) };
        }
        assert_eq!(c.by_addr.len(), slots, "a load of one does not grow it");
        assert_eq!(c.by_addr.iter().filter(|&&n| n != NONE).count(), slots);
        assert!(!c.lookup(0x5555_0000_0000 + 4 * 17).is_null());
    }

    /// Every index against a plain map of what should be in it, through growth,
    /// removal from the middle of lists and nodes used again.
    #[test]
    fn the_indexes_agree_with_a_map_of_what_was_done() {
        use std::collections::BTreeMap;
        let mut c = Cache::new();
        // Which blocks there are, by address, newest last.
        let mut there: BTreeMap<u64, Vec<Held>> = BTreeMap::new();
        let mut random = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random
        };
        for round in 0..8000 {
            if next() % 3 != 0 {
                // Few pages, some a table apart, so that buckets are shared.
                let page = next() % 12 + [0, 1024][next() as usize % 2];
                let at = next() % 1024;
                let addr = (page << 12) + at * 4;
                let b = unsafe { c.insert(block(addr, addr + (next() % 32).min(1023 - at) * 4 + 3)) };
                there.entry(addr).or_default().push(b);
            } else {
                let page = next() % 12;
                for b in c.blocks_in(page, page + 1) {
                    c.retire(b);
                    there.values_mut().for_each(|v| v.retain(|&x| x != b));
                }
                assert!(c.blocks_in(page, page + 1).is_empty());
                // SAFETY: nothing runs.
                unsafe { c.free_jetsam() };
            }
            if round % 50 != 0 {
                continue;
            }
            let mut all: Vec<Held> = there.values().flatten().copied().collect();
            all.sort_unstable();
            let mut found = c.blocks_in(0, 1 << 36);
            found.sort_unstable();
            assert_eq!(found, all);
            assert_eq!(c.size().0, all.len());
            for (&addr, blocks) in &there {
                assert_eq!(NonNull::new(c.lookup(addr)).map(Held), blocks.last().copied(), "{addr:#x}: the newest");
            }
            for page in 0..PAGE_BUCKETS as u64 {
                let any = !c.blocks_in(page, page + 1).is_empty() || !c.blocks_in(page + 1024, page + 1025).is_empty();
                assert_eq!(c.page_has_blocks(page), any, "page {page}");
                assert_eq!(c.occupied[page as usize].load(Ordering::Relaxed), any, "page {page}, without the lock");
            }
        }
        assert!(c.by_addr.len() > ffi::FIBER_INITIAL_HASH_SIZE as usize, "it grew");
    }

    /// Many exits into one block, taken away from the front, the back and the
    /// middle, and then all of them at once.
    #[test]
    fn a_block_knows_everything_that_jumps_into_it() {
        const FAKE: u64 = Block::UNCHAINED;
        let mut c = Cache::new();
        let to = unsafe { c.insert(block(0x9000, 0x9003)) };
        let from: Vec<Held> = (0..8u64)
            .map(|i| {
                let mut header = Block::new(0x1000 + i * 0x1000, 0x1003 + i * 0x1000);
                header.set_exit((i % 2) as usize, 1, 0x9000);
                let b = Block::alloc(header, &[0, FAKE | 0x9000]).expect("allocation").as_ptr();
                // SAFETY: a block nothing else has.
                unsafe {
                    let b = c.insert(b);
                    c.try_chain(b.as_ptr(), to.as_ptr());
                    b
                }
            })
            .collect();
        // SAFETY: live blocks of this cache.
        let word = |b: Held| unsafe { *Block::code(b.as_ptr()).add(1) };
        assert_eq!(c.chained_into(to), 8);
        for (gone, left) in [(0, 7), (7, 6), (3, 5)] {
            c.disconnect(from[gone]);
            assert_eq!(c.chained_into(to), left);
            assert_eq!(word(from[gone]), FAKE | 0x9000);
        }
        c.disconnect(to);
        assert_eq!((c.chained_into(to), c.chained()), (0, 0));
        assert!(from.iter().all(|&b| word(b) == FAKE | 0x9000));
    }

    /// An exit that is already chained must not be overwritten even if a later
    /// target's guest address happens to match the chained host code pointer.
    #[test]
    fn try_chain_never_overwrites_an_already_chained_exit() {
        const FAKE: u64 = 1 << 63;
        let mut c = Cache::new();
        let a = block(0x1000, 0x1003);
        let b = block(0x2000, 0x2003);
        let b_code = unsafe { (*b).code.as_ptr() as usize as u64 };
        // Collide c_blk's guest addr with b's host code address.
        let c_blk = block(b_code & EXIT_PC_MASK, (b_code & EXIT_PC_MASK) + 3);
        unsafe {
            let slot = Block::code(a).add(1);
            *slot = FAKE | 0x2000;
            (*a).set_exit(0, 1, 0x2000);
            let (ha, hb, hc) = (c.insert(a), c.insert(b), c.insert(c_blk));
            c.try_chain(a, b);
            assert_eq!(c.chained_into(hb), 1);
            c.try_chain(a, c_blk);
            assert_eq!(c.chained_into(hb), 1);
            assert_eq!(c.chained_into(hc), 0);
            c.retire(hb);
            c.retire(ha);
            c.retire(hc);
            c.free_jetsam();
        }
    }

    #[test]
    fn give_back_counts_live_and_retired_blocks() {
        let block_bytes = size_of::<Block>() + size_of::<[u64; 8]>();

        // Mix of one live block and one retired block.
        let mut c = Cache::new();
        unsafe {
            let _live = c.insert(block(0x1000, 0x1003));
            let retired = c.insert(block(0x2000, 0x2003));
            c.retire(retired);
            let overhead = c.nodes.capacity() * size_of::<Node>() + c.jetsam.capacity() * size_of::<Held>();
            assert_eq!(c.give_back(), 2 * block_bytes + overhead);
            assert_eq!(c.size(), (0, 0));
            assert!(!c.has_jetsam());
        }

        // All blocks retired (count == 0, mem_used == 0): retired block bytes still counted.
        let mut c = Cache::new();
        unsafe {
            let retired = c.insert(block(0x3000, 0x3003));
            c.retire(retired);
            let overhead = c.nodes.capacity() * size_of::<Node>() + c.jetsam.capacity() * size_of::<Held>();
            assert_eq!(c.give_back(), block_bytes + overhead);
            assert_eq!(c.size(), (0, 0));
            assert!(!c.has_jetsam());
        }
    }
}
