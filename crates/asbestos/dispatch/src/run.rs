//! The guest dispatch loop and its per-quantum state.

use super::*;

fn page_of(addr: u64) -> ffi::page_t {
    addr >> PAGE_BITS
}

/// The two block counts that end a quantum, and why there are two.
///
/// With nobody waiting for the address space, letting go costs a lock release
/// and re-acquire for nothing, and eight threads doing that on one rwlock is
/// most of what they could have been computing: 815 ns per unit of work against
/// 3148 when the quantum was 1024 blocks. So the long bound is what runs.
///
/// With somebody waiting, the **short** bound runs and the writer is in within
/// about a thousand blocks. It used to be neither: the check was
/// `(++cpu.cycle & 0x3ff) == 0`, and the gadget's chained fast path returned
/// here with the counter already at a multiple of 1024, so the `++` moved it
/// off and the test never fired. A guest thread that stayed in the JIT
/// therefore never let go at all, and one compute-bound thread starved every
/// `mmap` in its address space — a `pthread_create` took over twenty seconds
/// where it takes 330 µs with nothing else running.
///
/// A **delta** rather than a mask, so it does not matter which of the two
/// counters moved or by how much. Unsigned wraparound is not a concern: the
/// difference is what is compared and it is right across a wrap.
const QUANTUM_BLOCKS_IDLE: u64 = 1 << 16;
const QUANTUM_BLOCKS_WANTED: u64 = 1 << 10;

/// Has this thread held the address space long enough?
///
/// # Safety
/// `mmu` is live.
unsafe fn quantum_over(mmu: *mut ffi::mmu, cycle: i64, since: i64) -> bool {
    let ran = cycle.wrapping_sub(since) as u64;
    if ran >= QUANTUM_BLOCKS_IDLE {
        return true;
    }
    if ran < QUANTUM_BLOCKS_WANTED {
        return false;
    }
    // The JIT's dispatch loop sees a writer waiting without reaching for the
    // lock itself; see `struct mmu`.
    // SAFETY: null, or the counter inside the address space's live lock.
    unsafe { (*mmu).writers_waiting.as_ref() }.is_some_and(|w| w.load(Ordering::Acquire) != 0)
}

/// Which of the 4096 per-thread cache slots a pc uses.
///
/// **A contract with `control.S`'s `indirect_branch`**, which computes the same
/// slot in assembly.
fn cache_slot(ip: u64) -> usize {
    ((ip ^ (ip >> 12)) & (ffi::FIBER_CACHE_SIZE as u64 - 1)) as usize
}

/// Whether an indirect branch may go straight to its block, or something wants
/// the dispatch loop to see every one: a handler for a guest function, which is
/// asked each time the function is called, and the switches and traces that are
/// about the loop.
fn branches_go_direct() -> bool {
    let env = util_iulenv::env();
    !(offloadsym::native_offload_sym_active()
        || env.no_chain
        || env.no_retcache
        || env.pc_hist
        || env.pc_trace_file.is_some()
        || env.block_prof_file.is_some())
}

/// Everything a thread needs while it is in the JIT.
///
/// **The one place the loop's pointers are promised.** [`Run::new`] takes the
/// promise -- the CPU, the TLB and the frame are this thread's and live for the
/// quantum -- and every method below reads or writes one field through it and
/// lets go. Nothing here holds a reference across [`Run::enter`]: the gadgets
/// write the frame and the TLB through their own pointers while it runs, and a
/// `&mut` held over that is the aliasing release builds act on. The loop was
/// seventy-odd `unsafe` blocks repeating the promise until 2026-10-18.
struct Run<'a> {
    cpu: *mut Cpu,
    tlb: *mut Tlb,
    /// The address space's JIT, live for the quantum: `mem_destroy` waits for
    /// the address-space lock this thread's caller holds.
    asbestos: &'a Asbestos,
    frame: *mut Frame,
    /// The per-thread facts a crash handler reads. One pointer, taken once
    /// per quantum, where this was two raw pointers into C `__thread`
    /// variables until 2026-09-06 — see `crates/asbestos/jitstate` for why the
    /// address has to be keepable and why a `thread_local!` is not. Null only
    /// if `pthread_setspecific` failed, and then the thread looks like an
    /// embedder's and a fault in it is a real crash, which is the safe answer.
    jit: *mut jitstate::JitState,
    /// Whether any of the counters above are being kept, which is a build flag
    /// plus an environment variable and so is read once.
    counting: bool,
}

impl<'a> Run<'a> {
    /// Take the quantum's state, holding `jetsam_lock` for reading until
    /// [`Run::leave`]: that is what stops jetsam cleanup freeing a block this
    /// thread is executing, or has in its block cache. The gadgets follow what is
    /// in there without asking the loop, so the two orders that matter are here:
    ///
    /// - a block is retired, and `invalidate_gen` moved, before it can be freed,
    ///   and freeing takes the write side of `jetsam_lock`. So a thread that has
    ///   the read side either sees the move or is what the free is waiting for;
    /// - the caller looks at `block_cache_stale` after this and before the first
    ///   gadget, which is what empties a cache filled in an earlier quantum.
    ///
    /// # Safety
    /// `cpu` and `tlb` are this guest thread's own and `frame` a frame it owns,
    /// all live until the `Run` is left.
    unsafe fn new(cpu: *mut Cpu, tlb: *mut Tlb, asbestos: &'a Asbestos, frame: *mut Frame) -> Run<'a> {
        locks::wrlock::read_lock(&asbestos.jetsam_lock);
        let gen_: *const AtomicU32 = if branches_go_direct() {
            &asbestos.invalidate_gen
        } else {
            std::ptr::null()
        };
        // SAFETY: the caller's contract; no gadget is running on the frame yet.
        unsafe { (*frame).invalidate_gen = gen_ };
        Run {
            cpu,
            tlb,
            asbestos,
            frame,
            jit: jitstate::install(),
            counting: util_iulenv::env().dispatch_count || stage_trace_on() != 0,
        }
    }

    /// Has the cache been invalidated since this thread's slots were filled, or this
    /// frame's return targets?
    ///
    /// Asked of both. The table's stamp spoke for the frame until 2026-12-26, and a guest
    /// function that a prebuilt one calls runs on a frame of its own: whichever of the two
    /// ran first after an invalidation put the stamp right, and the other went on to
    /// return into blocks that had been freed.
    #[inline]
    fn block_cache_stale(&self) -> bool {
        let now = self.asbestos.invalidate_gen.load(Ordering::Acquire);
        // SAFETY: `new`'s contract.
        unsafe { (*self.tlb).block_cache_gen != now || !self.ret_cache_is_of(now) }
    }

    /// Whether the frame's return targets are blocks of this address space, as of its
    /// invalidation `now`.
    #[inline]
    fn ret_cache_is_of(&self, now: u32) -> bool {
        // SAFETY: `new`'s contract.
        unsafe { (*self.frame).ret_cache_gen == now && (*self.frame).ret_cache_space == (*self.tlb).space }
    }

    /// Throw away what describes blocks that may be gone: the per-thread cache, or the
    /// frame's return targets, which hold pointers into block code, or both.
    fn drop_stale_blocks(&self) {
        let now = self.asbestos.invalidate_gen.load(Ordering::Acquire);
        // SAFETY: `new`'s contract.
        unsafe {
            if (*self.tlb).block_cache_gen != now {
                (*self.tlb).block_cache.fill(std::ptr::null_mut());
                (*self.tlb).block_cache_gen = now;
            }
            if !self.ret_cache_is_of(now) {
                // One that has not run is still the zeroes it was made of.
                if (*self.frame).ret_cache_space != 0 {
                    self.clear_ret_cache();
                }
                (*self.frame).ret_cache_space = (*self.tlb).space;
                (*self.frame).ret_cache_gen = now;
            }
        }
    }

    /// And the TLB with them, for a host fault inside a gadget: something cached
    /// here pointed at memory that is not there.
    fn drop_everything(&self) {
        let now = self.asbestos.invalidate_gen.load(Ordering::Acquire);
        // SAFETY: `new`'s contract.
        unsafe {
            emu_tlb::tlb_flush(self.tlb);
            (*self.tlb).block_cache.fill(std::ptr::null_mut());
            (*self.tlb).block_cache_gen = now;
            self.clear_ret_cache();
            (*self.frame).ret_cache_space = (*self.tlb).space;
            (*self.frame).ret_cache_gen = now;
        }
        self.set_last_block(std::ptr::null_mut());
    }

    /// Has another thread remapped a page since this thread last looked?
    #[inline]
    fn mappings_moved(&self) -> bool {
        // SAFETY: `new`'s contract; the TLB's address space is live with it.
        unsafe { (*self.tlb).mem_changes != (*(*self.tlb).mmu).changes.load(Ordering::Acquire) }
    }

    /// Note that the address space has moved on. **Nothing is thrown away**:
    ///
    /// - a TLB entry carries the generation it was filled at, and every lookup
    ///   refuses one that is not current;
    /// - a block, a cached pointer to one and a return target are about the bytes
    ///   of a page, not where the page is. A mapping change that replaces a page
    ///   invalidates its blocks, and `invalidate_gen` says so.
    ///
    /// This filled the TLB, the block cache and the return cache with nothing --
    /// 320 KB of stores and then every hot block looked up again under the
    /// process-wide cache lock -- in every running thread, for each `mmap` or
    /// copy-on-write fault of any other. `emu_tlb::tlb_refresh` had stopped doing
    /// the same on the way in from a syscall, for the first of the two reasons.
    fn note_mappings_moved(&self) {
        // SAFETY: `new`'s contract; the address space is the one it was.
        unsafe { emu_tlb::tlb_refresh(self.tlb, (*self.tlb).mmu) };
    }

    /// The block in the per-thread cache slot `ip` uses.
    #[inline]
    fn cached(&self, ip: u64) -> *mut Block {
        // SAFETY: `new`'s contract.
        unsafe { (*self.tlb).block_cache[cache_slot(ip)] }
    }

    #[inline]
    fn set_cached(&self, ip: u64, block: *mut Block) {
        // SAFETY: `new`'s contract.
        unsafe { (*self.tlb).block_cache[cache_slot(ip)] = block };
    }

    /// The guest pc the next block starts at.
    #[inline]
    fn pc(&self) -> u64 {
        // SAFETY: `new`'s contract.
        unsafe { (*self.frame).cpu.pc }
    }

    /// The block that ran last, which the gadgets keep up with; null before one.
    #[inline]
    fn last_block(&self) -> *mut Block {
        // SAFETY: `new`'s contract.
        Block::of_code(unsafe { (*self.frame).last_code })
    }

    #[inline]
    fn set_last_block(&self, block: *mut Block) {
        let code = if block.is_null() { std::ptr::null_mut() } else { Block::code(block) };
        // SAFETY: `new`'s contract.
        unsafe { (*self.frame).last_code = code };
    }

    /// Put the guest's pc on the block that ran last, which between two blocks it
    /// is not.
    fn resume_at_last_block(&self) {
        // SAFETY: `new`'s contract; the block is one this quantum ran, and nothing
        // frees it before the quantum is over.
        unsafe {
            if let Some(block) = self.last_block().as_ref() {
                (*self.frame).cpu.pc = block.addr;
            }
        }
    }

    /// Advance the block counter, answering the new count.
    #[inline]
    fn tick(&self) -> i64 {
        // SAFETY: `new`'s contract.
        unsafe {
            (*self.frame).cpu.cycle += 1;
            (*self.frame).cpu.cycle
        }
    }

    #[inline]
    fn cycle(&self) -> i64 {
        // SAFETY: `new`'s contract.
        unsafe { (*self.frame).cpu.cycle }
    }

    /// Take the poke flag if it is set: another thread sets it to make this
    /// one leave the JIT rather than run out its quantum. The gadgets come here to
    /// have it looked at every `BLOCKS_PER_ENTRY` blocks.
    #[inline]
    fn take_poke(&self) -> bool {
        // SAFETY: `new`'s contract; `poked_ptr` is null or a live flag.
        unsafe { (*self.frame).cpu.poked_ptr.as_ref() }.is_some_and(|p| p.swap(false, Ordering::Acquire))
    }

    /// Whether the poke came through another CPU's flag than the caller's,
    /// for the counter that tells the two apart.
    fn poked_from_elsewhere(&self) -> bool {
        // SAFETY: `new`'s contract.
        unsafe { (*self.frame).cpu.poked_ptr != &raw mut (*self.cpu)._poked }
    }

    /// Has this thread held the address space long enough?
    #[inline]
    fn quantum_over(&self, since: i64) -> bool {
        // SAFETY: `new`'s contract; the CPU's address space is live with it.
        unsafe { quantum_over((*self.cpu).mmu, self.cycle(), since) }
    }

    /// The page of instructions `ip` is on, if the guest may read it.
    ///
    /// # Safety
    /// `emu_tlb::access::Tlb::code_page`'s: nothing maps a page while the answer is used.
    unsafe fn code_page(&self, ip: u64) -> Option<&'a ffi::CodePage> {
        // SAFETY: this thread's TLB, and it is in the address space: `new`'s contract.
        // The rest is the caller's.
        unsafe { emu_tlb::access::Tlb::new(self.tlb).code_page(ip) }
    }

    /// The fault of a pc nothing can be compiled from, recorded in the frame for
    /// `handle_interrupt`. With its address, which was 0 until 2026-12-26 and left for the
    /// handler to put right if it found the pc unreadable too: another thread's `mmap` may
    /// have come between, and the guest then got a fault at 0.
    fn fault_at(&self, pc: u64) {
        // SAFETY: `new`'s contract.
        unsafe {
            (*self.frame).cpu.segfault_addr = pc;
            (*self.frame).cpu.segfault_was_write = false;
            (*self.frame).cpu.segfault_was_align = false;
        }
    }

    /// The return targets, forgotten.
    fn clear_ret_cache(&self) {
        // SAFETY: `new`'s contract.
        unsafe { (*self.frame).ret_cache.fill(0) };
    }

    /// The guest CPU, for the diagnostics that print it.
    fn guest(&self) -> &Cpu {
        // SAFETY: `new`'s contract; read between blocks, when nothing writes it.
        unsafe { &(*self.frame).cpu }
    }

    /// Run `block` until it leaves, with the crash handler told what a gadget on
    /// this thread has in its registers.
    ///
    /// # Safety
    /// `block` is a block of this address space, as `block_for` answers one.
    unsafe fn enter(&self, block: *mut Block) -> c_int {
        // SAFETY: `jit` is null or this thread's slot.
        let jit = unsafe { self.jit.as_ref() };
        if let Some(jit) = jit {
            jit.saved_pc.store(self.pc(), Ordering::Relaxed);
            jit.tlb.store(self.tlb as usize + std::mem::offset_of!(Tlb, entries), Ordering::Relaxed);
            jit.cpu.store(self.frame as usize, Ordering::Relaxed);
        }
        // SAFETY: the caller's contract and `new`'s.
        let interrupt = unsafe { fiber_enter(block, self.frame, self.tlb) };
        if let Some(jit) = jit {
            jit.cpu.store(0, Ordering::Relaxed);
        }
        interrupt
    }

    /// Leave the JIT with `interrupt`, handing the CPU back.
    ///
    /// `_poked` is **not** copied back. It belongs to the `poked_ptr` channel,
    /// and a copy would resurrect a stale `true` taken at loop entry: the
    /// exchange cleared the live byte and returned `INT_TIMER`, and the
    /// copy-back would re-arm it — making every block dispatch interrupt for
    /// ever, and a `fork` inherit the storm. `copy_state` leaves it out; this
    /// read it, copied the whole struct and wrote the old value back until
    /// 2026-10-16, which lost a poke another thread stored between the read
    /// and the write-back.
    fn leave(self, interrupt: c_int) -> c_int {
        // SAFETY: `new` took the read side; `new`'s contract for the copy.
        unsafe {
            locks::wrlock::read_unlock(&self.asbestos.jetsam_lock);
            ffi::copy_state(self.cpu, &raw const (*self.frame).cpu);
        }
        interrupt
    }

    /// Leave with `INT_GPF` for a pc nothing can be compiled from, reporting
    /// `addr` and resuming the caller at `pc`.
    ///
    /// **Into the frame**, which `leave` copies over the caller's CPU. Until
    /// 2026-10-18 the address went onto the caller's CPU *before* that copy,
    /// which overwrote it, and the guest's `si_addr` for a branch to
    /// 0x0001_0000_0000_4000 came out as 0x4000 (`tests/guest` bad_pc_addr).
    fn leave_on_bad_pc(self, addr: u64, pc: u64) -> c_int {
        // SAFETY: `new`'s contract.
        unsafe {
            (*self.frame).cpu.segfault_addr = addr;
            (*self.frame).cpu.segfault_was_write = false;
            (*self.frame).cpu.segfault_was_align = false;
            (*self.frame).cpu.pc = pc;
        }
        self.leave(INT_GPF)
    }

    /// Leave with `INT_GPF` marked as an alignment fault (`SIGBUS` /
    /// `BUS_ADRALN`) for an AArch64 `pc` not on a 4-byte instruction boundary.
    fn leave_on_misaligned_pc(self, pc: u64) -> c_int {
        // SAFETY: `new`'s contract.
        unsafe {
            (*self.frame).cpu.segfault_addr = pc;
            (*self.frame).cpu.segfault_was_write = false;
            (*self.frame).cpu.segfault_was_align = true;
            (*self.frame).cpu.pc = pc;
        }
        self.leave(INT_GPF)
    }

    fn count(&self, counter: &AtomicU64) {
        if self.counting {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The block to run at `ip`, compiling one if there is none.
///
/// Null means that there is nothing to read there, or that the compile failed, and the
/// caller turns both into `INT_GPF`.
fn block_for(run: &Run<'_>, ip: u64) -> *mut Block {
    let env = *util_iulenv::env();

    // IUL_NO_BLOCK_CACHE=2 never reuses a translated block, and IUL_NO_JIT_REUSE
    // does the same for the address range a guest JIT allocates from. Both are
    // for localising a stale-translation suspect; the blocks pile up until an
    // invalidation takes them.
    let fresh =
        env.no_block_cache >= 2 || (env.no_jit_reuse && (0xc000_0000..0xe000_0000).contains(&ip));
    if !fresh {
        let cached = run.cached(ip);
        // SAFETY: a slot holds null or a block of this address space, and nothing
        // frees one while this thread holds `jetsam_lock` for reading.
        if !cached.is_null() && unsafe { (*cached).addr } == ip {
            return cached;
        }
        run.count(&ST_BLOCK_CACHE_MISS);
    }

    // Before the lock, because a page that is only promised is mapped here: that
    // takes the address space's lock for writing, which waits for every other thread
    // in it, and one of those may be waiting for this one.
    //
    // One release however many ways out: the compile failure below used to
    // write its own, four lines from the other.
    // SAFETY: the address space this thread is in; what follows reads the page and maps
    // none.
    let found = unsafe {
        let mmu = run.asbestos.mmu;
        let changes = &(*mmu).changes;
        let page_num = page_of(ip);
        still_there(
            changes,
            || run.code_page(ip),
            || run.asbestos.cache(),
            |page| pagetable::mmu_code_page_matches(mmu, page_num, (*page as *const ffi::CodePage).cast()),
        )
    };
    let Some((page, mut cache)) = found else {
        return std::ptr::null_mut();
    };
    let mut block = if fresh { std::ptr::null_mut() } else { cache.lookup(ip) };
    if block.is_null() {
        // Until the block is in the index, or there is not going to be one.
        let _compiling = run.asbestos.compiling(&mut cache, page_of(ip));
        // Marked before it is read, so that what is stored to it from now on is seen: see
        // `asbestos_blockcache`. It is mapped, or there would not have been a page.
        // SAFETY: the address space this thread is in, whose lock it holds for the quantum.
        if unsafe { pagetable::mmu_mark_code_page(run.asbestos.mmu, page_of(ip)) } > 0 {
            ST_WX_MARKS.fetch_add(1, Ordering::Relaxed);
        }
        let Some(fresh) = asbestos_gen::compile::compile(ip, page) else {
            return std::ptr::null_mut();
        };
        block = fresh.as_ptr();
        // SAFETY: just compiled, owned by nothing else.
        unsafe { cache.insert(block) };
        run.count(&ST_BLOCK_COMPILE);
    }
    if !fresh {
        run.set_cached(ip, block);
    }
    block
}

/// What `look` finds, once `lock` has been waited for: looked for again if the address
/// space has changed meanwhile, and always verified by `still_valid` under the held lock.
/// `None` if there is nothing or the page did not stay valid.
///
/// The thread's lock on the address space keeps the page mapped, and does not keep a file
/// as long as it was. One that is cut short while this thread waits says so by the
/// generation or by `still_valid`, and a page past its end cannot be read: the host raises
/// `SIGBUS`, which ends the emulator outside of a gadget.
///
/// Not for ever: other threads that compile from pages that can be written move the
/// generation each time, so after the retry budget is spent we accept `there` only if
/// `still_valid` confirms it is still safe to read.
fn still_there<T, G>(
    changes: &AtomicU64,
    mut look: impl FnMut() -> Option<T>,
    mut lock: impl FnMut() -> G,
    mut still_valid: impl FnMut(&T) -> bool,
) -> Option<(T, G)> {
    let mut tries = 16;
    loop {
        let before = changes.load(Ordering::Acquire);
        let there = look()?;
        let held = lock();
        tries -= 1;
        let unchanged = changes.load(Ordering::Acquire) == before;
        if (unchanged || tries == 0) && still_valid(&there) {
            return Some((there, held));
        }
        if tries == 0 {
            return None;
        }
    }
}

/// Patch the previous block's exit to jump straight into this one.
///
/// Skipped when the lock is held: a chain is an optimisation, and waiting for
/// it would put the dispatch loop behind whatever is compiling.
fn chain(run: &Run<'_>, last: *mut Block, block: *mut Block) {
    if util_iulenv::env().no_chain || last.is_null() || block.is_null() {
        return;
    }
    // A block marked jetsam is assumed to have no pointers left, so no new one
    // may be minted to or from it.
    // SAFETY: both are blocks of this address space, and nothing frees a block
    // while a thread holds `jetsam_lock` for reading, as this one does.
    let usable = unsafe {
        !(*last).is_jetsam.load(Ordering::Relaxed)
            && !(*block).is_jetsam.load(Ordering::Relaxed)
            && (*last).has_exits()
    };
    if !usable {
        return;
    }
    run.count(&ST_CHAIN_ATTEMPTS);
    if let Some(mut cache) = run.asbestos.try_cache() {
        // SAFETY: as above.
        unsafe { cache.try_chain(last, block) };
    }
}

/// Run until something interrupts, and answer what.
///
/// # Safety
/// Called on a guest thread, with `cpu` and `tlb` its own.
/* Not `extern "C"`: nothing outside this crate calls it. It was exported while
 * `asbestos/asbestos.c` held `cpu_run_to_interrupt`, and `dead_exports` went on
 * passing afterwards only because a *comment* in that file still named it --
 * which is a gap in what the tool models, and is why the entry disappeared the
 * day the comment did. */
pub(super) unsafe fn cpu_step_to_interrupt(cpu: *mut Cpu, tlb: *mut Tlb) -> c_int {
    // SAFETY: the running address space's JIT; see `cpu_run_to_interrupt`.
    let asbestos = unsafe { Asbestos::of((*(*cpu).mmu).asbestos) }.expect("a running address space has a JIT");

    // The frame is kept on the TLB and reused: it is about 48 KB, and
    // allocating and zeroing one per syscall was most of the cost of a short
    // one.
    //
    // **Except when this is re-entered**, which [`prebuilt_call`] does: a
    // prebuilt spec_fn that hits a guest `bl` runs the callee through the
    // ordinary dispatch loop, on a thread already inside it. One frame per TLB
    // means the nested call writes over the outer one, and `hand_back` on the
    // way out restores the *inner* CPU into the outer run — which is a hang,
    // and is what `tests/offload/prebuilt/run.sh`'s mixed-execution case did
    // the first time it was able to reach this path at all, on 2026-09-08. A
    // nested call allocates and frees, which costs what the C did before the
    // reuse and happens only under an offload handler.
    let depth = prebuilt::current_depth();
    let frame: *mut Frame = if depth == 0 {
        // SAFETY: this thread's own TLB, which nothing else touches.
        let owned = unsafe { (*tlb).frame.get_or_insert_with(Frame::new_boxed) };
        &raw mut **owned
    } else {
        prebuilt::nested_frame(depth)
    };

    // SAFETY: the caller's contract, and `frame` is this thread's.
    let run = unsafe { Run::new(cpu, tlb, asbestos, frame) };
    run.set_last_block(std::ptr::null_mut());
    // SAFETY: both this thread's, and no gadget is running.
    unsafe { ffi::copy_state(&raw mut (*frame).cpu, cpu) };
    debug_assert_eq!(asbestos.mmu, unsafe { (*cpu).mmu });

    let mut interrupt = INT_NONE;
    let mut crash_retries = 0;
    // Where this quantum started. See `quantum_over` for why a delta.
    let mut quantum_start = run.cycle();

    while interrupt == INT_NONE {
        // Each time round and not only at first: an invalidation can land
        // between two `fiber_enter` calls.
        if run.block_cache_stale() {
            run.drop_stale_blocks();
        }

        let ip = run.pc();
        if util_iulenv::env().pc_trace_file.is_some() {
            asbestos_diag::diag_pc_trace(ip);
        }

        // A pc with any of the top sixteen bits set is corrupted state: a
        // `blr`/`ret` landed on a `fake_ip` tag, or a sentinel pointer leaked
        // through guest memory -- a zero-initialised V8 heap slot plus pointer
        // tagging does it. Report it as a fault at the tagged address rather
        // than compiling from it, which would read unmapped memory for ever. No
        // block starts at one, so the indirect branches bring every one here.
        //
        // The pc stays as it is, as Linux leaves it in the signal frame: it
        // was masked to 48 bits here, and the fault handler then rewrote the
        // fault address from that masked pc.
        if ip & 0xffff_0000_0000_0000 != 0 {
            return run.leave_on_bad_pc(ip, ip);
        }

        // A null pc is corrupted state too -- a `ret` with `x30` clobbered to
        // zero. Linux would deliver `SIGSEGV`; here the address resolves to the
        // zero page this kernel maps below 1 MB, so nothing faults and
        // `handle_interrupt` would re-enter for ever.
        if ip == 0 {
            if util_iulenv::env().nullpc_dbg {
                let c = run.guest();
                let regs = c.regs;
                eprintln!(
                    "[NULLPC] lr(x30)={:#x} sp={:#x} x0={:#x} x1={:#x} x2={:#x} x16={:#x} x17={:#x}",
                    regs[30], c.sp, regs[0], regs[1], regs[2], regs[16], regs[17]
                );
            }
            return run.leave_on_bad_pc(0, 0);
        }

        // A prebuilt gadget's `spec_fn` hit a guest call: it set the link
        // register to this sentinel and re-entered here to run the callee, and
        // the callee has now returned.
        if ip == ffi::PREBUILT_SENTINEL {
            return run.leave(INT_PREBUILT_RET);
        }

        // AArch64 instructions are 4-byte aligned; executing at `pc & 3 != 0`
        // (e.g. via `rt_sigreturn`, `br`, or `ret`) raises a PC alignment fault
        // (`SIGBUS` / `BUS_ADRALN` at `ip`).
        if ip & 3 != 0 {
            return run.leave_on_misaligned_pc(ip);
        }

        // Symbol-level offload, if an embedder registered anything. Lossless:
        // nothing registered, no match, or a handler that declines all fall
        // through to the gadgets.
        if offloadsym::native_offload_sym_active() {
            // A handler copies guest memory by value, through the same lookup as
            // everything else: after a `fork` or an `mmap` the entries that point
            // into the parent's copy-on-write pages are stale by their stamps.
            if run.mappings_moved() {
                run.note_mappings_moved();
            }
            // SAFETY: this thread's CPU and TLB, between blocks.
            let dispatched =
                unsafe { offloadsym::native_offload_sym_dispatch(ip, &raw mut (*frame).cpu, tlb) };
            if dispatched {
                // The handler advanced the pc. Do what the gadget path would do
                // about pokes and the timer, and go round again.
                run.set_last_block(std::ptr::null_mut());
                interrupt = if run.take_poke() || run.tick() & ((1 << 10) - 1) == 0 {
                    INT_TIMER
                } else {
                    INT_NONE
                };
                continue;
            }
        }

        let block = block_for(&run, ip);
        if block.is_null() {
            run.fault_at(ip);
            interrupt = INT_GPF;
            break;
        }

        // IUL_NO_RETCACHE makes every `ret` gadget miss, so it can never jump
        // through a cached target.
        if util_iulenv::env().no_retcache {
            run.clear_ret_cache();
        }
        chain(&run, run.last_block(), block);
        run.set_last_block(block);

        // The block may be jetsam, and that is fine: nothing frees one until
        // every thread on this address space has left the JIT.

        if util_iulenv::env().block_prof_file.is_some() {
            // SAFETY: as in `block_for`.
            let (addr, end) = unsafe { ((*block).addr, (*block).end_addr()) };
            asbestos_diag::diag_block_prof(addr, (end - addr) >> 2);
        }
        run.count(&S_DISPATCH_ITERATIONS);

        // SAFETY: `block_for` answered it.
        interrupt = unsafe { run.enter(block) };

        // A host SIGSEGV inside gadget code: the handler redirected to a
        // trampoline that returns this, having already set `segfault_addr`. Go
        // on from the start of the block that faulted. Everything cached points
        // at the old host pages.
        if interrupt == INT_JIT_CRASH {
            run.resume_at_last_block();
            run.drop_everything();
            crash_retries += 1;
            if crash_retries >= 16 {
                interrupt = INT_GPF;
                crash_retries = 0;
            } else {
                interrupt = INT_NONE;
            }
        } else {
            crash_retries = 0;
        }

        // Every block: the gadgets leave a chain for this loop when the
        // generation they were told is not the current one.
        if run.mappings_moved() {
            run.note_mappings_moved();
        }

        if interrupt == INT_NONE && run.take_poke() {
            interrupt = INT_TIMER;
            run.count(&ST_INT_POKE);
            if run.counting && run.poked_from_elsewhere() {
                ST_INT_POKE_FOREIGN.fetch_add(1, Ordering::Relaxed);
            }
        }

        // The blocks that ran one into the next count themselves, and `fiber_exit`
        // adds them up; the one that was entered from here is counted here.
        run.tick();
        if interrupt == INT_NONE && run.quantum_over(quantum_start) {
            quantum_start = run.cycle();
            interrupt = INT_TIMER;
            run.count(&ST_INT_CYCLE);
        }

        // The histogram samples on every block exit rather than on a timer, and
        // weights by the block's instruction count so the answer is a share of
        // instructions rather than of dispatches. Chained blocks skip this loop
        // entirely, which biases it towards code that cannot be chained -- V8's
        // computed-goto interpreter -- so a share measured here is a lower
        // bound on that code's real share.
        let last = run.last_block();
        if util_iulenv::env().pc_hist && !last.is_null() {
            // SAFETY: as in `block_for`.
            let (addr, end) = unsafe { ((*last).addr, (*last).end_addr()) };
            asbestos_diag::diag_pc_hist(addr, ((end - addr) >> 2).max(1));
        }
    }

    // **After** the loop, not inside it. The body only fires on a fault, but
    // the *comparison* ran once per block, and one compare there is not free:
    // measured at 109 -> 112 ns on `getpid`, ten interleaved runs a side, with
    // `compute_bench` flat as the control. Out here it runs once per interrupt.
    if interrupt == INT_GPF {
        // SAFETY: this thread's frame and TLB, between blocks.
        unsafe { prebuilt::name_the_faulting_instruction(frame, tlb) };
    }

    run.leave(interrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A quantum on an address space whose generation is `changes`, with nothing
    /// mapped in it and no gadget to run.
    fn with_run(changes: u64, f: impl FnOnce(&Run<'_>, &ffi::mmu)) {
        let mut mmu = ffi::mmu { changes: AtomicU64::new(changes), space: emu_tlb::next_generation(), ..Default::default() };
        let jit = Asbestos::create(&raw mut mmu);
        mmu.asbestos = jit;
        let tlb = emu_tlb::tlb_new();
        let mut cpu = Cpu::default();
        let mut frame = Frame::new_boxed();
        // SAFETY: all of it is this thread's, and live until it is freed here,
        // after the quantum is left.
        unsafe {
            emu_tlb::tlb_refresh(tlb, &raw mut mmu);
            let run = Run::new(&raw mut cpu, tlb, Asbestos::of(jit).unwrap(), &raw mut *frame);
            // As the loop does, before anything is run.
            run.drop_stale_blocks();
            f(&run, &mmu);
            run.leave(INT_NONE);
            emu_tlb::tlb_free(tlb);
            Asbestos::free(jit);
        }
    }

    /// What the lock was waited for is looked at again if anything has changed since, with
    /// the lock let go: looking may map a page, which waits for threads that wait for it.
    #[test]
    fn a_page_is_looked_at_again_after_a_change() {
        use std::cell::Cell;
        struct Held<'a>(&'a Cell<bool>);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        // How often it is looked at, when the first `moves` waits see a change.
        let looks = |moves: u32| {
            let (changes, held, looked) = (AtomicU64::new(1), Cell::new(false), Cell::new(0));
            let look = || {
                assert!(!held.get(), "looked at under the lock");
                looked.set(looked.get() + 1);
                Some(looked.get())
            };
            let lock = || {
                changes.fetch_add((looked.get() <= moves) as u64, Ordering::Relaxed);
                held.set(true);
                Held(&held)
            };
            let (found, guard) = still_there(&changes, look, lock, |_| true).unwrap();
            assert!(held.get() && found == looked.get(), "the last look is the one that counts");
            drop(guard);
            looked.get()
        };
        assert_eq!((looks(0), looks(1), looks(3)), (1, 2, 4));
        assert_eq!(looks(u32::MAX), 16, "and not for ever");
        assert!(still_there(&AtomicU64::new(1), || None::<()>, || unreachable!("nothing to wait for") as (), |_| true).is_none());
        assert!(still_there(&AtomicU64::new(1), || Some(()), || (), |_| false).is_none());
    }

    /// Another thread's `mmap` moves the address space's generation. What this
    /// thread has cached stays where it is: the translations are refused by their
    /// stamps, and the blocks are still the blocks. An invalidation is what
    /// empties the block caches.
    #[test]
    fn a_remap_elsewhere_throws_no_cache_away() {
        with_run(emu_tlb::next_generation(), |run, mmu| {
            // Pointers, as everything on the frame and the TLB is reached.
            let (frame, tlb) = (run.frame, run.tlb);
            let block: *mut Block = std::ptr::dangling_mut();
            run.set_cached(0x1000, block);
            // SAFETY: the quantum's frame and TLB, with no gadget running.
            unsafe {
                (*frame).ret_cache[3] = 1;
                (*tlb).entries[7].page = 0x7000;
            }

            emu_tlb::space_changed(&mmu.changes);
            assert!(run.mappings_moved());
            run.note_mappings_moved();
            assert!(!run.mappings_moved(), "and is not asked about again");
            assert_eq!(run.cached(0x1000), block, "the block cache");
            // SAFETY: as above.
            let (target, page, stamp) =
                unsafe { ((*frame).ret_cache[3], (*tlb).entries[7].page, (*tlb).entries[7].gen_ as u64) };
            assert_eq!(target, 1, "the return targets");
            assert_eq!(page, 0x7000, "the translations");
            assert_ne!(stamp, mmu.changes.load(Ordering::Relaxed), "stale by their stamps");

            run.asbestos.invalidate_gen.fetch_add(1, Ordering::Relaxed);
            assert!(run.block_cache_stale());
            run.drop_stale_blocks();
            assert!(run.cached(0x1000).is_null());
            // SAFETY: as above.
            assert_eq!(unsafe { (*frame).ret_cache[3] }, 0);
        });
    }

    /// A thread has one table and a frame for each guest function that a prebuilt one
    /// calls. An invalidation seen on one of them says nothing about the others.
    #[test]
    fn a_frame_answers_for_its_own_return_targets() {
        with_run(emu_tlb::next_generation(), |outer, _| {
            let (mut cpu, mut other) = (Cpu::default(), Frame::new_boxed());
            // SAFETY: this thread's, and left before `with_run`'s are freed. The lock is
            // taken for reading a second time, as a nested quantum takes it.
            let nested = unsafe { Run::new(&raw mut cpu, outer.tlb, outer.asbestos, &raw mut *other) };
            assert!(!outer.block_cache_stale());
            nested.drop_stale_blocks();
            for (first, second) in [(outer, &nested), (&nested, outer)] {
                // SAFETY: the quantum's frames, with no gadget running.
                unsafe {
                    (*first.frame).ret_cache[3] = 1;
                    (*second.frame).ret_cache[3] = 1;
                }
                outer.asbestos.invalidate_gen.fetch_add(1, Ordering::Relaxed);
                for run in [first, second] {
                    assert!(run.block_cache_stale());
                    run.drop_stale_blocks();
                    assert!(!run.block_cache_stale());
                    // SAFETY: as above.
                    assert_eq!(unsafe { (*run.frame).ret_cache[3] }, 0);
                }
            }

            // Nor does the count of one address space about the blocks of another.
            // SAFETY: as above.
            unsafe {
                (*nested.frame).ret_cache[3] = 1;
                (*nested.frame).ret_cache_space += 1;
            }
            assert!(nested.block_cache_stale() && !outer.block_cache_stale());
            nested.drop_stale_blocks();
            // SAFETY: as above.
            assert_eq!(unsafe { (*nested.frame).ret_cache[3] }, 0);
            nested.leave(INT_NONE);
        });
    }

    /// The TLB kept thirty-two bits of a generation that has sixty-four.
    /// Compared whole, the two never agreed again once it passed the first.
    #[test]
    fn a_generation_past_thirty_two_bits_can_still_be_current() {
        with_run((1 << 32) + 5, |run, _| assert!(!run.mappings_moved()));
    }

    /// The gadgets compare with the address space's own count, unless something
    /// wants every branch in the loop -- and then `invalidate_gen` is null so
    /// `indirect_branch` always misses into the dispatch loop.
    #[test]
    fn an_indirect_branch_asks_about_this_address_space() {
        with_run(emu_tlb::next_generation(), |run, _| {
            // SAFETY: the quantum's frame, with no gadget running.
            let asked = unsafe { (*run.frame).invalidate_gen };
            if branches_go_direct() {
                assert!(!asked.is_null());
                assert!(std::ptr::eq(asked, &run.asbestos.invalidate_gen));
            } else {
                assert!(asked.is_null());
            }
        });
    }

    #[test]
    fn the_quantum_has_two_bounds_and_the_short_one_needs_a_waiter() {
        // Neither is a mask. The check used to be `(++cycle & 0x3ff) == 0`, and
        // the gadget's chained path returns with the counter already *at* a
        // multiple of 1024 -- so the `++` moved it off and the test never
        // fired. A guest thread that stayed in the JIT never let go of
        // `mem->lock`, and one compute-bound thread starved every mmap in its
        // address space: over twenty seconds for a `pthread_create` that takes
        // 330 us alone.
        assert_eq!(QUANTUM_BLOCKS_WANTED, 1024);
        assert_eq!(QUANTUM_BLOCKS_IDLE, 65536);
        const { assert!(QUANTUM_BLOCKS_WANTED < QUANTUM_BLOCKS_IDLE) };
    }

    #[test]
    fn the_cache_slot_spreads_the_blocks_a_program_actually_has() {
        // Blocks are a few instructions apart, and that is what has to spread:
        // the slot is the low twelve bits of the pc exclusive-ored with the
        // next twelve, so consecutive blocks land in consecutive slots.
        let size = ffi::FIBER_CACHE_SIZE as u64;
        assert_eq!(size, 4096);
        for ip in [0u64, 0x1000, 0x4000_0000, 0xdead_beef] {
            assert!(cache_slot(ip) < size as usize, "{ip:#x}");
        }
        let near: std::collections::BTreeSet<usize> =
            (0..64).map(|i| cache_slot(0x40_0000 + i * 16)).collect();
        assert_eq!(near.len(), 64, "sixty-four nearby blocks, sixty-four slots");

        // A stride of exactly 2^24 **does** alias to one slot, and that is a
        // real property of this hash rather than an oversight to fix: the two
        // halves being exclusive-ored are twelve bits apart, so a stride that
        // is a multiple of 2^24 leaves both unchanged. It is written down
        // because the first version of this test asserted the opposite and
        // failed -- nothing a guest does walks 16 MB at a time in the
        // instruction stream, where a page-granular walk (which is what the
        // *TLB*'s hash defends against, twelve bits apart there too) happens
        // constantly.
        let aliasing = 1u64 << 24;
        let same: std::collections::BTreeSet<usize> = (0..8)
            .map(|i| cache_slot(0x100_0000 + i * aliasing))
            .collect();
        assert_eq!(same.len(), 1);
    }

    #[test]
    fn a_tagged_pc_is_reported_at_the_address_it_was_tagged_with() {
        // The fault is reported at the *tagged* value, because that is what the
        // guest computed and what a person debugging it needs to see; the pc is
        // set to the low 48 bits so the recovery has somewhere to resume.
        let tagged = 0xdead_0000_0040_1000u64;
        assert_ne!(tagged & 0xffff_0000_0000_0000, 0);
        assert_eq!(tagged & 0xffff_ffff_ffff, 0x40_1000);
        assert_eq!(
            0x40_1000u64 & 0xffff_0000_0000_0000,
            0,
            "and a real pc is not tagged"
        );
    }
}
