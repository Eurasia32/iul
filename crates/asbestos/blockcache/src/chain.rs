//! The block-chaining graph: two blocks patched to run into each other without
//! returning to the dispatch loop.
//!
//! A block that ends in a branch emits its destination as a *value* with bit 63
//! set. Chaining overwrites that word with a pointer to the destination block's
//! `code`, so the last gadget jumps straight there. Undoing it means finding
//! everything that jumped into a block and putting the original word back.
//!
//! The graph itself is [`crate::Cache`]'s, under the cache lock. See
//! [`crate::Cache::try_chain`]. What is here is the encoding.

use crate::ffi;

type Block = ffi::fiber_block;

/// The bits of an unchained slot that are the guest pc: the low 56, keeping
/// bits 55:48 intact so an unmapped high-bit target faults at its real address
/// (matching `control.S`'s `0x00ffffffffffffff` mask in `unchained` and
/// `chain_to_address`). Bit 63 is the fake-ip marker.
pub(crate) const FAKE_IP_PC_MASK: u64 = (1 << 56) - 1;

/// Free a block **no index ever held**: the W^X compile protocol throws away
/// the ones whose page changed underneath them, and those were never inserted,
/// so nothing chained to or from them.
///
/// # Safety
/// `block` came from the compiler, was never inserted, and nothing is
/// executing it.
pub unsafe fn free_orphan(block: *mut Block) {
    // SAFETY: the caller's contract.
    unsafe { Block::free(block) };
}
