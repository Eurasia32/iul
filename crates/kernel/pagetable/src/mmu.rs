//! MMU-facing code-page and fault reason queries.

use std::ffi::c_int;
use std::sync::atomic::Ordering;

use taskview::ffi;

use crate::space::ReadHeld;

// ---------------------------------------------------------------------------
// What the JIT asks
// ---------------------------------------------------------------------------

/// Mark a page as holding compiled code, so the next store to it invalidates
/// the blocks.
///
/// **Three answers, and the caller reads all three**: -1 for a page that is not
/// mapped, 0 for one that was already marked, 1 for one this call marked. The
/// change generation is bumped only for the last — bumping it every time forces
/// every thread's TLB to re-translate, and the JIT then recompiles the block it
/// has just marked, for ever. That is a hang, and it is what the first version
/// of this did.
///
/// And of those only for a page that may be written, because it is a translation
/// to store through that has to go, and there is none for any other. Code is nearly
/// always in the others: each page of a program and its libraries that ran for the
/// first time emptied every thread's TLB until 2026-12-26, five hundred times while
/// python starts.
///
/// # Safety
/// `mmu` belongs to a live address space whose read lock this thread holds --
/// which a guest thread in the dispatch loop does for its whole quantum.
pub unsafe fn mmu_mark_code_page(mmu: *mut ffi::mmu, page: u64) -> c_int {
    // SAFETY: the caller's contract.
    let held = unsafe { ReadHeld::assume(mem_of(mmu)) };
    let Some(entry) = held.space().pt(page) else {
        return -1;
    };
    let old = entry.flags.fetch_or(ffi::P_CODE, Ordering::AcqRel);
    if old & ffi::P_CODE != 0 {
        return 0;
    }
    if old & ffi::P_WRITE != 0 {
        held.changed();
    }
    1
}

/// Whether `page` is still mapped at `host`, readable by the guest, and (for
/// file-backed mappings) not past EOF or zapped by a truncation.
///
/// Checked after acquiring the block-cache lock so a compile never reads a
/// stale or truncated `&CodePage`.
///
/// # Safety
/// `mmu` belongs to a live address space whose read lock this thread holds.
pub unsafe fn mmu_code_page_matches(mmu: *mut ffi::mmu, page: u64, host: *const u8) -> bool {
    // SAFETY: the caller's contract.
    let held = unsafe { ReadHeld::assume(mem_of(mmu)) };
    let Some(entry) = held.space().pt(page) else {
        return false;
    };
    let flags = entry.flags();
    if flags & (ffi::P_GUARD | ffi::P_NOACCESS) != 0 {
        return false;
    }
    if entry.host().is_none_or(|p| p.cast_const() != host) {
        return false;
    }
    flags & ffi::P_ANONYMOUS != 0 || !entry.past_eof_or_zapped()
}

/// The `struct mem` a `struct mmu` is embedded in.
///
/// # Safety
/// `mmu` is the `mmu` member of a live `struct mem`.
pub(crate) unsafe fn mem_of(mmu: *mut ffi::mmu) -> *mut ffi::mem {
    let offset = std::mem::offset_of!(ffi::mem, mmu);
    unsafe { mmu.cast::<u8>().sub(offset).cast() }
}
