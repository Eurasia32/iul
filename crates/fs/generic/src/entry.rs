//! The name a call makes, takes away or moves, as against the file it leads
//! to: Linux's `filename_parentat` and the lookup of the last component after
//! it.
//!
//! `mkdir`, `mknod`, `symlink`, `link`, `unlink`, `rmdir` and `rename` are all
//! about an entry in a directory. A symlink there is the entry, so none of them
//! follows one, and a trailing slash does not change that -- it says "a
//! directory", which each call answers for itself. `mkdir` and `rmdir` followed
//! it until 2026-12-25, and a slash made every one of them: `rmdir(link)`
//! removed the directory the link pointed at, and `mkdir` of a dangling link
//! made the directory it named.

use super::*;
use path::Last;

pub(crate) struct Entry {
    pub path: PathBuf,
    /// What the last component is, as the caller wrote it.
    pub last: Last,
    /// Whether the caller wrote a slash after it.
    pub slash: bool,
    /// Whether there is one, when `parent` asked for a rule that depends on it.
    existed: Option<bool>,
}

impl Entry {
    /// `parent` is the write permission the call needs on the directory above
    /// the name, one of `N_PARENT_DIR_WRITE*`, or 0 to ask no question about it
    /// here.
    pub(crate) fn resolve(at: ffi::At<'_>, name: &CStr, parent: c_uint) -> Result<Entry, c_int> {
        let last = path::last_component(name.to_bytes());
        // `.`, `..` and `/` are not names in a directory, and every one of
        // these calls refuses them; whose directory would be asked about is
        // not a question with an answer.
        let parent = if last == Last::Name { parent } else { 0 };
        let resolved = crate::normalize::resolve(at, name.to_bytes(), (ffi::N_NAME | parent) as c_int)?;
        let mut path = PathBuf::new();
        path.set(&resolved.path)?;
        Ok(Entry {
            path,
            last,
            slash: name.to_bytes().last() == Some(&b'/'),
            existed: resolved.last_existed,
        })
    }

    /// For a call that makes something, which has asked with
    /// `N_PARENT_DIR_WRITE_CREATE`: is the name free? Linux's
    /// `filename_create`. A name spelled as a directory is free only to
    /// `mkdir`; to the others there is nothing there.
    pub(crate) fn free(&self, directory: bool) -> Result<(), c_int> {
        if self.last != Last::Name || self.existed == Some(true) {
            return Err(errno::EEXIST);
        }
        if self.slash && !directory {
            return Err(errno::ENOENT);
        }
        Ok(())
    }
}
