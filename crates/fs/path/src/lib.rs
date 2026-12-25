//! Guest path resolution: the walk that turns a path the guest handed us into
//! a normalized absolute one, following symlinks as it goes.
//!
//! Reading the task's filesystem state was `fs/path.c`'s until 2026-09-05, on
//! the grounds that `current` was a `__thread` variable and the descriptors
//! behind it need `fs->lock` held while retained — "neither of which stable
//! Rust can reach". Both went: `crates/fs/generic`'s `normalize` owns the walk
//! and `current` is `crates/kernel/taskview`'s `thread_local!`.
//!
//! Everything here operates on bytes. A guest path is a NUL-terminated blob
//! with no declared encoding.

#![allow(non_camel_case_types, non_upper_case_globals, non_snake_case)]

mod walk;

// The shared Rust types and constants are re-exported by kernel-taskview.
use taskview::ffi;

use libc::c_int;

pub use walk::{MAX_PATH, ParentWrite, access, check_parent_writable};

/// What a path's last component is, before normalisation flattens it: Linux's
/// `LAST_NORM`, `LAST_DOT`, `LAST_DOTDOT` and `LAST_ROOT`.
///
/// The calls that make, remove or rename a name refuse the last three, each
/// with its own errno -- `do_rmdir`, for one:
///
/// ```c
/// switch (last_type) {
/// case LAST_DOTDOT: error = -ENOTEMPTY; goto exit3;
/// case LAST_DOT:    error = -EINVAL;    goto exit3;
/// case LAST_ROOT:   error = -EBUSY;     goto exit3;
/// }
/// ```
///
/// It is asked of the path as **written**, because normalising is exactly what
/// makes it invisible: `dir/.` normalises to `dir`, and this kernel then
/// removed `dir`, and renamed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Last {
    Name,
    Dot,
    DotDot,
    /// The root, however many slashes it was written with.
    Root,
}

/// The [`Last`] of a path as the guest wrote it. A trailing slash is not a
/// component.
pub fn last_component(path: &[u8]) -> Last {
    match path.split(|&b| b == b'/').rfind(|c| !c.is_empty()) {
        None => Last::Root,
        Some(b".") => Last::Dot,
        Some(b"..") => Last::DotDot,
        Some(_) => Last::Name,
    }
}

pub use walk::{Resolved, Scope};

/// Resolve `input` against `at`, following symlinks per `flags` -- the `N_*`
/// word the VFS passes.
///
/// `at` is the directory a relative path starts from, or `None` when there is
/// none. `root` is the task's own root: the floor `..` cannot climb past, and
/// what an absolute symlink target is resolved against. A result that would
/// not fit in `MAX_PATH` with its terminator is `ENAMETOOLONG`.
///
/// Safe, over slices. It was `path_normalize_walk`, taking three
/// `*const c_char`, an out-pointer to a `MAX_PATH` buffer and a nullable
/// `*mut c_int`, until 2026-09-29 -- a C-shaped adapter around [`walk`]'s
/// `resolve`, which never needed any of them.
pub fn normalize(
    at: Option<&[u8]>,
    root: &[u8],
    input: &[u8],
    flags: c_int,
) -> Result<Resolved, c_int> {
    normalize_scoped(at, root, input, flags, Scope::default())
}

/// [`normalize`], refusing what `scope` names: `openat2`'s `RESOLVE_*` flags.
/// Under `RESOLVE_IN_ROOT` the caller passes the starting directory as both
/// `at` and `root`.
pub fn normalize_scoped(
    at: Option<&[u8]>,
    root: &[u8],
    input: &[u8],
    flags: c_int,
    scope: Scope,
) -> Result<Resolved, c_int> {
    let last = if flags & ffi::N_NAME as c_int != 0 {
        walk::AtLast::Name
    } else if flags & ffi::N_SYMLINK_FOLLOW as c_int != 0 {
        walk::AtLast::Follow
    } else {
        walk::AtLast::Keep
    };
    // Three flags rather than one, because the *existence* answer comes before
    // the permission one and that ordering is observable -- see ParentWrite.
    let parent_dir_write = if flags & ffi::N_PARENT_DIR_WRITE_CREATE as c_int != 0 {
        walk::ParentWrite::IfMissing
    } else if flags & ffi::N_PARENT_DIR_WRITE_DELETE as c_int != 0 {
        walk::ParentWrite::IfPresent
    } else if flags & ffi::N_PARENT_DIR_WRITE as c_int != 0 {
        walk::ParentWrite::Always
    } else {
        walk::ParentWrite::No
    };
    let resolved = walk::resolve(at, root, input, last, parent_dir_write, scope)?;
    // The walk keeps its own result inside MAX_PATH; the check is here because
    // a caller copies it into a buffer of that size.
    if resolved.path.len() >= MAX_PATH {
        return Err(walk::ENAMETOOLONG);
    }
    Ok(resolved)
}

#[cfg(test)]
mod last_tests {
    use super::*;

    #[test]
    fn dot_and_dotdot_are_not_names() {
        for p in [&b"dir/."[..], b".", b"/a/b/.", b"dir/./"] {
            assert_eq!(last_component(p), Last::Dot, "{:?}", String::from_utf8_lossy(p));
        }
        for p in [&b"dir/.."[..], b"..", b"../"] {
            assert_eq!(last_component(p), Last::DotDot, "{:?}", String::from_utf8_lossy(p));
        }
    }

    #[test]
    fn slashes_alone_are_the_root() {
        assert_eq!(last_component(b"/"), Last::Root);
        assert_eq!(last_component(b"//"), Last::Root);
    }

    #[test]
    fn anything_else_is_a_name() {
        // A trailing slash is not a component; a name that merely begins with
        // a dot is a name; and a name is bytes.
        for p in [&b"dir"[..], b"/a/b/dir", b"dir/", b".hidden", b"...", b"a/..b", b"\xff/\xfe"] {
            assert_eq!(last_component(p), Last::Name, "{:?}", String::from_utf8_lossy(p));
        }
    }
}
