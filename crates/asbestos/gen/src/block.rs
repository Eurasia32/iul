//! Starting a block, ending one, and the two ways to end one early.
//!
//! A `struct fiber_block` is a header followed by a flat array of `unsigned
//! long`: gadget addresses and the operands each reads after itself. It is one
//! allocation, `fiber_block::alloc`, made by `gen_end` once the code is known,
//! and freed by `fiber_block::free`.
//!
//! # The jump slots are recorded as indices
//!
//! A block that ends in a branch emits the destination as a *value* with bit
//! 63 set, and the block cache overwrites that word with a pointer to the
//! next block's code when it chains the two. The header says which word that is
//! and what was in it.

use crate::ffi;
use crate::gadgets::*;
use offloadprebuilt::SpecFn;

/// Make the block: one allocation of the header and the code, the jump slots
/// resolved, the address of its own code filled in where a call gadget needs it,
/// and the address range it covers recorded. `None` if the allocation fails.
pub(crate) fn gen_end(st: &crate::State) -> Option<std::ptr::NonNull<ffi::fiber_block>> {
    // A block that compiled nothing covers one address; otherwise it ends at the last
    // byte it consumed, which is one before where the decoder stopped.
    let end = if st.addr != st.ip { st.ip - 1 } else { st.addr };
    let mut header = ffi::fiber_block::new(st.addr, end);
    for (i, &at) in st.jump_ip.iter().enumerate() {
        if at != 0 {
            header.set_exit(i, at as usize, st.code[at as usize]);
        }
    }
    let block = ffi::fiber_block::alloc(header, &st.code)?;
    if st.block_patch_ip != 0 {
        let code = ffi::fiber_block::code(block.as_ptr());
        // SAFETY: the block is fresh and nothing else has it, and the index is one the
        // decoder recorded into `st.code`, so inside it.
        unsafe { *code.add(st.block_patch_ip as usize) = code as usize as u64 };
    }
    Some(block)
}

/// Emit a block that is one gadget: run a host implementation of a whole guest
/// function and resume at the guest's link register.
///
/// The layout is what `gadget_prebuilt_entry` in `control.S` reads:
/// the gadget, then the function. See `crates/asbestos/offloadsym`.
///
/// `spec_fn` is a `void (*)(cpu, tlb)` that stays valid for as long as the
/// block does -- the registry leaks its entries for that reason. Emitting it
/// is a word; the gadget is what calls it.
pub(crate) fn gen_prebuilt_block(b: &mut crate::Builder, spec_fn: SpecFn) {
    let mut g = b.decoder();
    g.start(gadget_prebuilt_entry, spec_fn as usize as u64);
}
