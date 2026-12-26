//! C-layout data types shared by the emulator, JIT, and assembly.

use super::{addr_t, cpu_state, page_t};

#[repr(C)]
#[derive(Debug, Default)]
pub struct mmu {
    pub asbestos: *mut asbestos,
    /// The generation: a new number for every mapping change, from
    /// `emu_tlb::next_generation`, so never one that another address space has
    /// had, and never 0. Written by the thread that changes the
    /// mapping and read by every thread's TLB, so atomic -- an `AtomicU64`
    /// since 2026-10-16, where it was a `u64` that every Rust access reached
    /// through `AtomicU64::from_ptr`. The gadgets read it with a plain `ldr`.
    pub changes: std::sync::atomic::AtomicU64,
    /// Whether something is waiting to change this address space, from the
    /// write lock that guards it. Null until the owner sets it.
    ///
    /// The JIT holds that lock for **reading** while it runs, and the writer
    /// cannot block — `crates/util/locks`'s `wrlock` explains the deadlock — so
    /// the only way a writer gets in is for the reader to let go. Reading this
    /// in the dispatch loop is what tells it when to bother: with nobody
    /// waiting it keeps the lock and runs, and when somebody is it ends its
    /// quantum at the next block. One shared, almost-never-written word against
    /// a lock release and re-acquire on every quantum.
    pub writers_waiting: *const std::sync::atomic::AtomicI32,
    /// Which address space this is: a number no other has had or will have, where the
    /// address of this is the next one's after it is freed. Never 0.
    pub space: u64,
}
const _: () = {
    assert!(std::mem::size_of::<mmu>() == 32, "Size of mmu");
    assert!(std::mem::align_of::<mmu>() == 8, "Alignment of mmu");
    assert!(
        std::mem::offset_of!(mmu, asbestos) == 0,
        "Offset of field: mmu::asbestos"
    );
    assert!(
        std::mem::offset_of!(mmu, changes) == 8,
        "Offset of field: mmu::changes"
    );
    assert!(
        std::mem::offset_of!(mmu, writers_waiting) == 16,
        "Offset of field: mmu::writers_waiting"
    );
};
/// One cached translation. The order is the lookup's: a read takes `page` and
/// `gen_` in one load, a write `gen_` and `page_if_writable`. Thirty-two bytes,
/// because the assembly indexes entries by a shift of five.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct tlb_entry {
    pub page: page_t,
    /// The coherence generation: a snapshot of `mmu.changes` when this entry
    /// was populated, which is how a stale entry is detected — a page remapped
    /// by copy-on-write, `mmap` or `munmap` on another thread while this one
    /// was mid-block.
    pub gen_: usize,
    pub page_if_writable: page_t,
    /// Where the page is in the host, a multiple of the guest's page size: the
    /// gadgets put the low twelve bits of the address in it.
    pub host: usize,
}
const _: () = {
    assert!(std::mem::size_of::<tlb_entry>() == 32, "Size of tlb_entry");
    assert!(std::mem::align_of::<tlb_entry>() == 8, "Alignment of tlb_entry");
    assert!(std::mem::offset_of!(tlb_entry, page) == 0, "Offset of field: tlb_entry::page");
    assert!(std::mem::offset_of!(tlb_entry, gen_) == 8, "Offset of field: tlb_entry::gen_");
    assert!(
        std::mem::offset_of!(tlb_entry, page_if_writable) == 16,
        "Offset of field: tlb_entry::page_if_writable"
    );
    assert!(
        std::mem::offset_of!(tlb_entry, host) == 24,
        "Offset of field: tlb_entry::host"
    );
};
/// No `Copy` since 2026-10-01: it owns its frame, and a 288 KB `Copy` was
/// never a thing to want.
#[repr(C)]
pub struct tlb {
    pub mmu: *mut mmu,
    /// The generation of `mmu` this thread last noted, all of it: thirty-two
    /// bits until 2026-12-26, beside four of padding.
    pub mem_changes: u64,
    /// One of the return values of `tlb_handle_miss`, `tlb_read`/`tlb_write`
    /// and the two cross-page helpers, carried in the struct because the
    /// assembly's calling convention has nowhere else to put it. `emu/tlb.h`
    /// said "yes, this sucks" and it is still true.
    pub segfault_addr: addr_t,
    /// Nothing: `entries` starts at a multiple of 32, so that an entry is in one
    /// cache line, the allocation being page-aligned.
    pub _pad: u64,
    pub entries: [tlb_entry; 8192usize],
    /// A block cache that survives a syscall, so the dispatch loop does not
    /// look a block up again after every interrupt. Its size must match
    /// `FIBER_CACHE_SIZE`. The indirect branches in `control.S` read it too, by
    /// the same slot; `crates/asbestos/dispatch`'s `cache_slot` is the formula.
    pub block_cache: [*mut fiber_block; 4096usize],
    /// Tracks `asbestos.invalidate_gen`, which is how [`tlb::block_cache`] is
    /// invalidated.
    pub block_cache_gen: std::ffi::c_uint,
    /// A frame that survives a syscall, which is what stops a `malloc`, a
    /// `free` and a 48 KB zeroing of the return cache on every one.
    ///
    /// Owned since 2026-10-01: a `*mut` from `libc::calloc` that `tlb_free`
    /// and `tlb_refresh` each `libc::free`d by hand. `None` is the all-zero
    /// bit pattern, which is what `tlb_new`'s zeroed allocation relies on.
    pub frame: Option<Box<fiber_frame>>,
    /// The address space ([`mmu::space`]) that [`tlb::block_cache`] and the frame's
    /// return cache are of, and 0 for a table that has had none.
    pub space: u64,
}
const _: () = {
    assert!(std::mem::size_of::<tlb>() == 294968, "Size of tlb");
    assert!(std::mem::align_of::<tlb>() == 8, "Alignment of tlb");
    assert!(
        std::mem::offset_of!(tlb, mmu) == 0,
        "Offset of field: tlb::mmu"
    );
    assert!(
        std::mem::offset_of!(tlb, mem_changes) == 8,
        "Offset of field: tlb::mem_changes"
    );
    assert!(
        std::mem::offset_of!(tlb, segfault_addr) == 16,
        "Offset of field: tlb::segfault_addr"
    );
    assert!(
        std::mem::offset_of!(tlb, entries) == 32,
        "Offset of field: tlb::entries"
    );
    assert!(
        std::mem::offset_of!(tlb, block_cache) == 262176,
        "Offset of field: tlb::block_cache"
    );
    assert!(
        std::mem::offset_of!(tlb, block_cache_gen) == 294944,
        "Offset of field: tlb::block_cache_gen"
    );
    assert!(
        std::mem::offset_of!(tlb, frame) == 294952,
        "Offset of field: tlb::frame"
    );
};
impl Default for tlb {
    fn default() -> Self {
        let mut s = std::mem::MaybeUninit::<Self>::uninit();
        unsafe {
            ::std::ptr::write_bytes(s.as_mut_ptr(), 0, 1);
            s.assume_init()
        }
    }
}

pub const INT_MAX: u32 = 2147483647;

pub const INT_MIN: i32 = -2147483648;

pub const PREBUILT_SENTINEL: u64 = 281474976706560;

pub const FIBER_INITIAL_HASH_SIZE: u32 = 1024;

pub const FIBER_CACHE_SIZE: u32 = 4096;

pub const FIBER_PAGE_HASH_SIZE: u32 = 1024;


pub const FIBER_RETURN_CACHE_SIZE: u32 = 4096;

pub const INT_NONE: i32 = -1;

pub const INT_DIV: u32 = 0;

pub const INT_DEBUG: u32 = 1;

pub const INT_NMI: u32 = 2;

pub const INT_BREAKPOINT: u32 = 3;

pub const INT_OVERFLOW: u32 = 4;

pub const INT_BOUND: u32 = 5;

pub const INT_UNDEFINED: u32 = 6;

pub const INT_FPU: u32 = 7;

pub const INT_DOUBLE: u32 = 8;

pub const INT_GPF: u32 = 13;

pub const INT_TIMER: u32 = 32;

pub const INT_SYSCALL: u32 = 128;

pub const INT_JIT_CRASH: u32 = 256;

pub const INT_PREBUILT_RET: u32 = 512;

pub type sqword_t = i64;

pub type qword_t = u64;

pub type dword_t = u32;

pub type sdword_t = i32;

pub type word_t = u16;

pub type byte_t = u8;

pub type uint_t = dword_t;

pub type int_t = sdword_t;

/// What `struct mmu` points at: `asbestos_blockcache::Asbestos`, opaque here.
///
/// A placeholder since 2026-10-17. It was the struct itself, `#[repr(C)]` with
/// the cache behind a `*mut c_void` and its lock a separate field, because
/// `struct mmu` -- this crate's -- has to name it and `crates/asbestos/blockcache`
/// is above this crate. Nothing in the assembly reads it, so the layout was
/// never a contract; `Asbestos::of` is the one cast back.
#[repr(C)]
pub struct asbestos {
    _unused: [u8; 0],
}

/// A compiled block: this, and its code after it. There is one for every four or five
/// instructions a guest has run, so it is as small as what it says allows: 32 bytes,
/// where it was 64 until 2026-12-26.
#[repr(C)]
#[derive(Debug)]
pub struct fiber_block {
    pub addr: addr_t,
    /// Where each exit goes, from `addr` on: see [`fiber_block::set_exit`]. A branch
    /// reaches 128 MB.
    exit_to: [i32; 2],
    /// Which word of the code each exit is, or 0 for one that is not: the first word is
    /// a gadget.
    exit_at: [u16; 2],
    /// Which node of its cache is this block's, or `u32::MAX` for one that is in
    /// none. The cache's alone, under its lock.
    pub node: u32,
    /// How many words of code there are.
    used: u16,
    /// Where the last byte of its instructions is, from `addr` on. They are all on one
    /// page.
    last: u16,
    /// Set under the cache lock when the block is invalidated, and read
    /// **without** it by the dispatch loop before it tries to chain -- so an
    /// atomic since 2026-10-17. It was a `bool`, and that read raced the
    /// write: undefined behaviour however harmless the hint it reads.
    pub is_jetsam: std::sync::atomic::AtomicBool,
    pub code: [std::ffi::c_ulong; 0],
}

impl Default for fiber_block {
    fn default() -> Self {
        Self {
            addr: 0,
            exit_to: [0; 2],
            exit_at: [0; 2],
            node: u32::MAX,
            used: 0,
            last: 0,
            is_jetsam: std::sync::atomic::AtomicBool::new(false),
            code: [],
        }
    }
}
const _: () = {
    assert!(std::mem::size_of::<fiber_block>() == 32, "32 bytes a block, for every block there is");
    // What the assembly reads: from the code to the address, `out_of_blocks`.
    assert!(std::mem::offset_of!(fiber_block, addr) == 0);
    // The code follows the header with no padding, which `fiber_block::layout`
    // relies on.
    assert!(std::mem::offset_of!(fiber_block, code) == std::mem::size_of::<fiber_block>());
};
/// A block is one allocation: the header, then `used` code words. Made here
/// and freed here, so the two agree on the layout; `used` is what `free`
/// recovers it from, and nothing writes it after `alloc`.
///
/// Not a `Box`: the code's length is not in the type, and a `Box<[u64]>`
/// beside the header would be a second allocation the gadgets follow on every
/// instruction. So `free` runs no destructor, and this is the tripwire for a
/// header field that grows one.
const _: () = assert!(
    !std::mem::needs_drop::<fiber_block>(),
    "a field of `struct fiber_block` has grown a destructor, and \
     `fiber_block::free` runs none: the field has to release itself, or move \
     out of the header."
);

/// The instructions of one page of guest memory, which other guest threads may be
/// writing.
pub type CodePage = [std::sync::atomic::AtomicU32; crate::PAGE_SIZE as usize / 4];

impl fiber_block {
    /// What an exit's word has beside the guest address it goes to, until it is chained
    /// and the word is where the other block's code is. An address has 48 bits.
    pub const UNCHAINED: u64 = 1 << 63;

    /// The most words of code there may be. An instruction has some tens, at the worst.
    pub const MAX_CODE: usize = u16::MAX as usize;

    /// A header for the instructions from `addr` to the one that ends at `end_addr`, the
    /// address of its last byte.
    pub fn new(addr: addr_t, end_addr: addr_t) -> Self {
        let last = u16::try_from(end_addr - addr).expect("a block is of one page");
        fiber_block { addr, last, node: u32::MAX, ..Default::default() }
    }

    /// The address of the last byte of its instructions.
    pub fn end_addr(&self) -> addr_t {
        self.addr + self.last as u64
    }

    /// How many words of code there are.
    pub fn used(&self) -> usize {
        self.used as usize
    }

    /// Say that the word at `at` is one of the two exits, and goes to `target`.
    pub fn set_exit(&mut self, exit: usize, at: usize, target: addr_t) {
        assert!(at != 0, "exit slot cannot be at offset 0");
        // Of 48 bits, as an address has, and is taken out of the word again with. A
        // branch at one end of the address space may name the other.
        let to = (target.wrapping_sub(self.addr) << 16) as i64 >> 16;
        self.exit_to[exit] = i32::try_from(to).expect("a branch reaches 128 MB");
        self.exit_at[exit] = u16::try_from(at).expect("in a block's code");
    }

    /// Whether the block can go on to another without the dispatch loop.
    pub fn has_exits(&self) -> bool {
        self.exit_at != [0, 0]
    }

    /// The word of an exit, if there is one, and what it is while it is not chained.
    ///
    /// # Safety
    /// `b` is live.
    pub unsafe fn exit(b: *mut Self, exit: usize) -> Option<(*mut std::ffi::c_ulong, u64)> {
        // SAFETY: the caller's contract. Nothing writes these after the block is made.
        let (at, to, addr) = unsafe { ((*b).exit_at[exit], (*b).exit_to[exit], (*b).addr) };
        let target = addr.wrapping_add(to as i64 as u64);
        (at != 0).then(|| (Self::code(b).wrapping_add(at as usize), target | Self::UNCHAINED))
    }

    fn layout(words: usize) -> std::alloc::Layout {
        let code = std::alloc::Layout::array::<std::ffi::c_ulong>(words).expect("block size");
        std::alloc::Layout::new::<Self>().extend(code).expect("block size").0
    }

    /// `header` followed by `code`, with `used` set to `code.len()`. `None` if
    /// the allocation fails.
    pub fn alloc(mut header: Self, code: &[std::ffi::c_ulong]) -> Option<std::ptr::NonNull<Self>> {
        header.used = u16::try_from(code.len()).expect("the compiler stops before MAX_CODE");
        // SAFETY: the layout is never zero-sized: the header is not.
        let b = std::ptr::NonNull::new(unsafe { std::alloc::alloc(Self::layout(code.len())) }.cast::<Self>())?;
        // SAFETY: `b` is fresh, sized for the header and `code.len()` words.
        unsafe {
            b.write(header);
            std::ptr::copy_nonoverlapping(code.as_ptr(), Self::code(b.as_ptr()), code.len());
        }
        Some(b)
    }

    /// The first code word of `b`.
    pub fn code(b: *mut Self) -> *mut std::ffi::c_ulong {
        b.wrapping_byte_add(std::mem::offset_of!(Self, code)).cast()
    }

    /// The block whose first code word `code` is, and null for null.
    pub fn of_code(code: *mut std::ffi::c_ulong) -> *mut Self {
        if code.is_null() {
            return std::ptr::null_mut();
        }
        code.wrapping_byte_sub(std::mem::offset_of!(Self, code)).cast()
    }

    /// # Safety
    /// `b` came from [`fiber_block::alloc`], and nothing executes or refers to
    /// it any more.
    pub unsafe fn free(b: *mut Self) {
        // SAFETY: the caller's contract; `used` is what `alloc` sized it by.
        unsafe { std::alloc::dealloc(b.cast(), Self::layout((*b).used())) }
    }
}

#[repr(C)]
#[repr(align(16))]
pub struct fiber_frame {
    pub cpu: cpu_state,
    /// An access that straddles two pages goes through here.
    pub value: [u64; 4usize],
    /// The code of the block that is running, or ran last: every way into a block
    /// stores it. The only record of which one it is -- `cpu.pc` is not kept up
    /// between blocks -- so a fault finds its block here. [`fiber_block::of_code`].
    pub last_code: *mut std::ffi::c_ulong,
    pub jit_exit_sp: u64,
    /// Zero, always: what a gadget that takes its operands as offsets reads for
    /// `XZR`. Nothing writes it.
    pub zero: u64,
    /// Where such a gadget puts what is loaded into `XZR`. Nothing reads it.
    pub sink: u64,
    /// What one gadget of an instruction leaves for the next, where the decoder
    /// makes one out of two. Never live from one instruction to another.
    pub temp: u64,
    /// The address space's count of invalidations, which the indirect branches
    /// compare with [`tlb::block_cache_gen`] before they take a block out of
    /// [`tlb::block_cache`], or null when every indirect branch must go through
    /// the dispatch loop. Set for each quantum.
    pub invalidate_gen: *const std::sync::atomic::AtomicU32,
    /// `temp`, for a vector: a multiple of sixteen bytes into the frame, as the
    /// vector registers are.
    pub vector_temp: [u64; 2usize],
    pub ret_cache: [std::ffi::c_long; 4096usize],
    /// Which address space's blocks `ret_cache` points into, [`mmu::space`], and that
    /// space's count of invalidations when they were last known to be there. Zero in a
    /// frame that has not run. The frame's own and not the table's: a thread has a frame
    /// for each guest function that a prebuilt one calls, and one table for all of them.
    pub ret_cache_space: u64,
    pub ret_cache_gen: std::ffi::c_uint,
}

impl fiber_frame {
    /// A zeroed frame on the heap: 33 KB, too large to build on a guest
    /// thread's stack and move. All-zero is a valid frame -- every field is an
    /// integer, a raw pointer, a `bool` or an array or union of those -- which
    /// is what the `libc::calloc` this replaced relied on too.
    pub fn new_boxed() -> Box<fiber_frame> {
        // SAFETY: as above.
        unsafe { Box::<fiber_frame>::new_zeroed().assume_init() }
    }
}
const _: () = {
    assert!(
        std::mem::size_of::<fiber_frame>() == 33776,
        "Size of fiber_frame"
    );
    assert!(
        std::mem::align_of::<fiber_frame>() == 16,
        "Alignment of fiber_frame"
    );
    assert!(
        std::mem::offset_of!(fiber_frame, cpu) == 0,
        "Offset of field: fiber_frame::cpu"
    );
    assert!(
        std::mem::offset_of!(fiber_frame, value) == 896,
        "Offset of field: fiber_frame::value"
    );
    assert!(
        std::mem::offset_of!(fiber_frame, last_code) == 928,
        "Offset of field: fiber_frame::last_code"
    );
    assert!(
        std::mem::offset_of!(fiber_frame, jit_exit_sp) == 936,
        "Offset of field: fiber_frame::jit_exit_sp"
    );
    assert!(
        std::mem::offset_of!(fiber_frame, zero) == 944,
        "Offset of field: fiber_frame::zero"
    );
    assert!(
        std::mem::offset_of!(fiber_frame, invalidate_gen) == 968,
        "Offset of field: fiber_frame::invalidate_gen"
    );
    assert!(
        std::mem::offset_of!(fiber_frame, ret_cache) == 992,
        "Offset of field: fiber_frame::ret_cache"
    );
};
impl Default for fiber_frame {
    fn default() -> Self {
        let mut s = std::mem::MaybeUninit::<Self>::uninit();
        unsafe {
            ::std::ptr::write_bytes(s.as_mut_ptr(), 0, 1);
            s.assume_init()
        }
    }
}



#[cfg(test)]
mod tests {
    use super::*;

    /// An exit is kept as how far it goes, and comes back as where: forward, back, and
    /// over either end of the address space, which a branch in the first page or the
    /// last one can name.
    #[test]
    fn an_exit_goes_where_the_branch_did() {
        const TOP: u64 = 1 << 48;
        for (addr, target) in [
            (0x5555_0000_1000, 0x5555_0000_1000),
            (0x5555_0000_1000, 0x5555_0800_0ffc),
            (0x5555_0000_1000, 0x5554_f800_1000),
            (0x1000, 0x1000u64.wrapping_sub(0x800_0000)),
            (TOP - 0x1000, TOP + 0x100),
        ] {
            let mut header = fiber_block::new(addr, addr + 0xfff);
            assert!(!header.has_exits());
            header.set_exit(1, 2, target);
            assert!(header.has_exits());
            assert_eq!(header.end_addr(), addr + 0xfff);
            let block = fiber_block::alloc(header, &[7, 8, 9]).unwrap().as_ptr();
            // SAFETY: just made, and freed here.
            unsafe {
                assert_eq!((*block).used(), 3);
                assert_eq!(fiber_block::exit(block, 0), None);
                let (word, unchained) = fiber_block::exit(block, 1).unwrap();
                assert_eq!(*word, 9);
                assert_ne!(unchained & fiber_block::UNCHAINED, 0);
                assert_eq!(unchained % TOP, target % TOP, "{addr:#x} to {target:#x}");
                fiber_block::free(block);
            }
        }
    }
}
