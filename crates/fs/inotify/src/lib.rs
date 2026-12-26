//! inotify: the watch registry and the event queue.
//!
//! `kernel/inotify.c` used to accept a watch, validate it carefully, and then
//! never report anything — the comment said so outright: "Watches are accepted
//! and validated, but nothing generates events, so a read has nothing to
//! return and never will." A watcher was told it had succeeded and then waited
//! for ever. Every file watcher works this way: `entr`, `cargo-watch`,
//! webpack, an editor's index.
//!
//! What lives here is the part that is a data structure and a wire format: who
//! is watching what, which events they asked for, which of them a change is
//! told to, and the byte layout a read returns. Where a change comes from is
//! the VFS and the descriptor calls, through `crates/fs/fdobj`'s `watch`.
//!
//! The record, as an aarch64 guest reads it:
//!
//! ```text
//! offset  0   wd      i32
//!         4   mask    u32
//!         8   cookie  u32
//!        12   len     u32   (the name field's length, padding included)
//!        16   name    NUL-terminated, then padded to a multiple of 16
//! ```
//!
//! `len` counts the padding, unlike `getdents64`'s `d_reclen` which counts the
//! whole record. Getting that backwards would put every event after the first
//! at the wrong offset, which is the class of bug `fs/dirent-rs` and
//! `fs/cmsg-rs` were both written to make impossible.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

mod model;

pub use model::*;

// The C ABI this crate used to carry is gone. Every function in it existed so
// that `kernel/inotify.c` could reach an instance through an opaque pointer,
// and there is no `kernel/inotify.c`: `crates/kernel/inotifycalls` owns the
// registry and calls the methods above as Rust. Six exports went with it —
// `tools/dead-exports.py` is what named them.

// ---------------------------------------------------------------------------
// The hook the filesystem calls
// ---------------------------------------------------------------------------

/// What a change is handed to.
pub type ReportFn = fn(&Change<'_>);

/// Installed once by `crates/kernel/inotifycalls`, which owns the instances.
static HOOK: OnceLock<ReportFn> = OnceLock::new();

/// Packed watch masks: low 32 bits are `any` (all watches), high 32 bits are
/// `by_name` (watches on directories). Packed into one `AtomicU64` so a reader
/// on weakly-ordered architectures (ARM64) never observes a torn pair.
static WANTED: AtomicU64 = AtomicU64::new(0);

#[inline]
fn pack_wants(wants: Wants) -> u64 {
    u64::from(wants.any) | (u64::from(wants.by_name) << 32)
}

/// Install the dispatcher. The first call wins; later ones are ignored, which
/// makes this safe to call from every `inotify_init1`.
pub fn set_report_hook(f: ReportFn) {
    let _ = HOOK.set(f);
}

/// The registry, saying what its watches ask for between them. Under its lock.
pub fn set_wanted(wants: Wants) {
    WANTED.store(pack_wants(wants), Ordering::Relaxed);
}

/// The registry, for one more watch. Under its lock.
pub fn want_also(wants: Wants) {
    WANTED.fetch_or(pack_wants(wants), Ordering::Relaxed);
}

/// Single atomic load of both `(wanted(mask), wanted_by_name(mask))`, avoiding
/// a torn read between the two masks.
#[inline]
pub fn wanted_pair(mask: u32) -> (bool, bool) {
    let packed = WANTED.load(Ordering::Relaxed);
    ((packed as u32) & mask != 0, ((packed >> 32) as u32) & mask != 0)
}

/// Whether any watch asked for any of `mask` -- `IN_IGNORED` for "is there a
/// watch at all".
///
/// Read without a lock, on every write: a change should cost nothing measurable
/// when nobody is watching for it, and describing one takes a `stat` or two.
/// One that races the very first `inotify_add_watch` is one the watcher had not
/// asked about yet.
pub fn wanted(mask: u32) -> bool {
    wanted_pair(mask).0
}

/// Whether a watch on a directory asked for any of `mask`.
///
/// Only a directory's watch is told the name of what changed, and finding a
/// name from a description is what a change costs. A watch on a file is found
/// by the file: `tail -f` made every write in the guest, to whatever file, ask
/// the host for a path and `stat` the directory above it, until 2026-12-25.
pub fn wanted_by_name(mask: u32) -> bool {
    wanted_pair(mask).1
}

/// How many times a name was taken away or moved, or a file given another. See
/// [`name_era`].
static NAME_ERA: AtomicU64 = AtomicU64::new(0);

/// The VFS, once a rename, a `link`, an `unlink` or an `rmdir` is done and before it is
/// answered, whether or not anybody watches.
pub fn names_moved() {
    NAME_ERA.fetch_add(1, Ordering::Release);
}

/// While this number is the same, a file has the name it had, or the names. Whoever looks one
/// up to keep it asks for the number **first**: a rename that comes in between
/// then makes what was kept old, whichever name was found.
pub fn name_era() -> u64 {
    NAME_ERA.load(Ordering::Acquire)
}

/// Hand one change to whatever is watching.
///
/// # Why the indirection
///
/// The descriptor layer and the VFS produce these changes and the *syscalls*
/// consume them, so the direct call went downward-to-upward:
/// `crates/fs/fdobj` depended on `crates/kernel/inotifycalls`, which depends
/// on `crates/fs/poll`, which reaches `fs/fdobj` again — a cycle cargo
/// refuses, and it is a cycle because the dependency was pointing the wrong
/// way. The event model is a leaf crate, so the hook lives here and the layer
/// that owns the instances installs it.
///
/// Nothing is installed until the first `inotify_init1`, and nothing can be
/// watching before then, so a change before that is dropped rather than
/// queued.
pub fn report(change: &Change<'_>) {
    if let Some(f) = HOOK.get() {
        f(change);
    }
}
