//! Compiling one block: run the decoder until it says the block ends.
//!
//! This was `fiber_block_compile` in `asbestos/asbestos.c`, where it stayed
//! because it reached `gen.c`'s decoder. The decoder is this crate, so the loop
//! belongs here and the two C ABI shims it needed — one to call it and one to
//! free a block the caller threw away — are gone.
//!
//! # A block is of one page
//!
//! What a page says changes with the page: a store to it, or its being unmapped, throws
//! away the blocks compiled from it, and `crates/asbestos/blockcache` finds them by it.
//! A block that ran on into the next page belonged to both until 2026-12-26. It was on two
//! lists, had two pages marked, and was compiled twice, for the second page is only known
//! when it has been read. And reading it could map it, which takes the lock on the address
//! space for writing, under the cache's lock that every other thread in there may be
//! waiting for: a deadlock, for code next to a page that is reserved and not yet used.
//!
//! So the compiler has the page, and nothing but the page. The block goes on at the next
//! one by an exit like any other's, which is chained like any other's.

use crate::ffi;

/// Compile the block starting at `ip`, which is on `page`, or `None` if the allocation
/// failed.
pub fn compile(ip: u64, page: &ffi::CodePage) -> Option<std::ptr::NonNull<ffi::fiber_block>> {
    // Ends at whichever of this function's three exits is taken. It was a
    // `finish` closure called at each of them until 2026-09-06, which is the
    // hand-written half of what a guard does.
    let _interval = signpost::enabled()
        .then(|| signpost::Interval::begin(signpost::Category::Jit, c"block_compile"));

    // A `cfg` since 2026-09-06: the whole block, `format!` included, is gone
    // in a build without the channel. It was a call into `kernel/log.c`
    // returning a folded constant, so the format was skipped but the call was
    // not.
    if logchan::Channel::Instr.enabled() {
        logchan::line(
            logchan::Channel::Instr,
            &format!("{} {:08x} --- compiling:", currentpid::current_pid(), ip),
        );
    }

    let mut b = crate::Builder::start(ip, page);

    // A guest function with a host implementation compiles to one gadget that
    // runs it and resumes at the guest's link register. Lossless: no
    // registration means the ordinary compile below.
    if offloadprebuilt::native_offload_prebuilt_active() {
        // `Option<SpecFn>` rather than a null pointer: the Rust signature says
        // "there may be no spec", which the C prototype could only say by
        // convention.
        if let Some(spec) = offloadprebuilt::native_offload_prebuilt_lookup(ip) {
            crate::block::gen_prebuilt_block(&mut b, spec);
            return b.finish();
        }
    }

    while crate::step::gen_step(&mut b) != crate::BLOCK_ENDS {
        // Nor may its code be longer than its header can say.
        if b.code().len() > ffi::fiber_block::MAX_CODE - 256 {
            let next = b.ip();
            b.decoder().go_on(next);
            break;
        }
    }
    b.finish()
}

/// Which guest instruction produced the code word at `offset` in the block that
/// starts at `ip`.
///
/// # Why this exists
///
/// Nothing keeps `cpu->pc` up inside a block, so a fault could name only the
/// block's start. A `SIGSEGV` delivered to the guest then named the wrong
/// instruction, and `rt_sigreturn` resumed at the block's start — every store in
/// it before the fault ran a second time.
///
/// What the gadget knows is the threaded-code cursor, `cpu->fault_code_pc`.
/// Turning that into a guest pc needs a map from code offset to instruction,
/// and this builds one **by compiling the block again** — the decoder is
/// deterministic, so the second pass lays the words out exactly as the first
/// did, and `Gen::begin` already records each instruction's address in
/// `orig_ip`.
///
/// Recompiling costs a `malloc` and a few hundred decoder steps, and it happens
/// once per fault that reaches the guest. The alternatives were a store per
/// memory access — on the hottest path in the emulator — or a side table on
/// every block, which grows the block cache by about a quarter. The costed
/// comparison is in the changelog above.
///
/// # The offset is a strict upper bound
///
/// A gadget's operands are consumed with post-increment, so by the time it
/// faults the cursor has moved past its own words — at least past the gadget
/// pointer itself. The answer is therefore the **last** instruction whose words
/// begin *strictly before* `offset`, not the one whose range contains it: a
/// memory gadget that is the last thing its instruction emits leaves the cursor
/// exactly at the next instruction's first word.
pub fn guest_pc_at_offset(ip: u64, page: &ffi::CodePage, offset: usize) -> Option<u64> {
    // A scratch decode: never finished, so no block is made.
    let mut b = crate::Builder::start(ip, page);

    let mut found = None;
    loop {
        if b.code().len() >= offset {
            // Past it already, and every later instruction is further past.
            break;
        }
        let more = crate::step::gen_step(&mut b);
        // `orig_ip` is this instruction's address, recorded by `Gen::begin`.
        // At a page boundary `gen_step` advances past the page before emitting
        // the fallthrough exit; ignore that synthetic step so `found` stays on
        // the last real instruction of this page.
        if b.orig_ip() >> ffi::PAGE_BITS == ip >> ffi::PAGE_BITS {
            found = Some(b.orig_ip());
        }
        if more == crate::BLOCK_ENDS || b.code().len() > ffi::fiber_block::MAX_CODE - 256 {
            break;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::page;

    /// The map from a code offset back to the instruction that produced it.
    ///
    /// This is what turns `cpu->fault_code_pc` into a pc a `SIGSEGV` can carry,
    /// so the property that matters is that it is **monotonic and in range**:
    /// every offset in a block names an instruction of that block, and a later
    /// offset never names an earlier instruction.
    #[test]
    fn a_code_offset_maps_back_to_the_instruction_that_made_it() {
        const BASE: u64 = 0x1000;
        // add x0, x0, #1 / add x1, x1, #2 / add x2, x2, #3 / ret
        let words = [0x9100_0400u32, 0x9100_0821, 0x9100_0c42, 0xd65f_03c0];
        let last_insn = BASE + (words.len() as u64 - 1) * 4;
        let page = page(BASE, &words);
        let at = |offset| guest_pc_at_offset(BASE, &page, offset);

        // Nothing has started at offset 0.
        assert_eq!(at(0), None);
        // The first word is the first instruction's gadget pointer, and the
        // cursor is always at least one past it when a gadget faults.
        assert_eq!(at(1), Some(BASE));

        let mut previous = BASE;
        let mut reached_each = vec![BASE];
        for offset in 1..64usize {
            let Some(pc) = at(offset) else {
                panic!("offset {offset} named no instruction");
            };
            assert!(
                pc >= previous,
                "offset {offset}: {pc:#x} after {previous:#x}"
            );
            assert!(
                (BASE..=last_insn).contains(&pc),
                "offset {offset}: {pc:#x} is outside the block"
            );
            if pc != previous {
                reached_each.push(pc);
            }
            previous = pc;
        }
        // Every instruction in the block is named by some offset — if the
        // walk skipped one, a fault in it would be reported as its
        // neighbour.
        assert_eq!(
            reached_each,
            (0..words.len() as u64)
                .map(|i| BASE + i * 4)
                .collect::<Vec<_>>(),
            "each instruction owns a range of offsets"
        );
        // Past the end, the last instruction is the answer rather than
        // nothing: an offset that large can only come from a corrupt
        // cursor, and the caller bounds it against `block->used` anyway.
        assert_eq!(at(1000), Some(last_insn));
    }

    /// The last instruction of a page is the last of its block, which goes on at the next
    /// page by an exit that is chained like a branch's: it leaves by the word that
    /// `set_exit` was told of, and not to the dispatch loop.
    #[test]
    fn a_block_ends_with_its_page() {
        const NOP: u32 = 0xd503_201f;
        let last = 0x1000 + ffi::PAGE_SIZE as u64 - 12;
        let page = page(last, &[NOP, NOP, NOP]);
        let block = compile(last, &page).expect("allocation").as_ptr();
        // SAFETY: just made, and freed once, below.
        unsafe {
            assert_eq!((*block).end_addr(), 0x1fff);
            let (word, unchained) = ffi::fiber_block::exit(block, 0).expect("an exit");
            assert_eq!((*word, unchained), (0x2000 | ffi::fiber_block::UNCHAINED, 0x2000 | ffi::fiber_block::UNCHAINED));
            assert!(ffi::fiber_block::exit(block, 1).is_none());
            ffi::fiber_block::free(block);
        }
    }

    /// Two instructions that are one gadget anywhere else are two where they are on two
    /// pages: the second may change without the first.
    #[test]
    fn nothing_is_read_past_the_page() {
        // movz x0, #1 / movk x0, #1, lsl #16
        let words = [0xd280_0020, 0xf2a0_0020];
        let length = |at: u64| {
            let page = page(at, &words);
            let block = compile(at, &page).expect("allocation").as_ptr();
            // SAFETY: just made, and freed once.
            unsafe {
                let last = (*block).end_addr();
                ffi::fiber_block::free(block);
                last + 1 - at
            }
        };
        assert_eq!(length(0x1ffc), 4);
        // And the zeroes after them, which are an instruction that ends the block.
        assert_eq!(length(0x1000), 12);
    }
}
