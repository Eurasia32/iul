//! Telling inotify what happened, from what a filesystem call has in hand: a
//! path on a mount, or a description.
//!
//! A watch is on a file (`inotify::Inode`), so an event names two: the file and
//! the directory its name is in. Looking those up is a `stat` or two, which is
//! why a caller asks [`inotify::wanted`] first; the usual answer is one load.

use inotify::{Change, File, Inode, Name};
use taskview::ffi;

/// The file `st` describes, which `mount`'s filesystem answered.
pub fn file_on(mount: &ffi::mount, st: &ffi::statbuf) -> File {
    File {
        // The device a guest's `stat` reports: see `mount::dev`.
        inode: Inode { ino: st.inode, dev: mount.dev() },
        is_dir: st.mode & ffi::S_IFMT == ffi::S_IFDIR,
    }
}

/// `path`, which is relative to `mount`, as a watch on the directory above it
/// knows it. The root of a mount is in no directory of it.
pub fn name_on<'a>(mount: &ffi::mount, path: &'a [u8]) -> Name<'a> {
    let Some(slash) = path.iter().rposition(|&b| b == b'/').filter(|_| path != b"/") else {
        return Name::NONE;
    };
    let dir = std::ffi::CString::new(&path[..slash]).ok();
    let st = dir.and_then(|dir| mount.fs?.stat(mount, &dir)?.ok());
    Name {
        dir: st.map(|st| file_on(mount, &st).inode),
        name: &path[slash + 1..],
    }
}

/// The file `fd` is open on was opened, read or closed (`IN_OPEN`, `IN_ACCESS`,
/// `IN_CLOSE_NOWRITE`), written (`IN_MODIFY`), had something other than
/// its contents changed (`IN_ATTRIB`), or is being closed after an open for
/// writing (`IN_CLOSE_WRITE`).
///
/// The name is the one the file has now, which the mount knows. It was the one
/// it was opened by, kept on every writable description for this.
pub fn fd_touched(fd: &ffi::fd, mask: u32) {
    if !inotify::wanted(mask) {
        return;
    }
    let (Some(mount), Some(inode)) = (fd.mount(), fd.inode()) else {
        return;
    };
    let mut buf = [0u8; ffi::MAX_PATH as usize + 1];
    // An `O_TMPFILE` file has no name to go by, and a removed one may not.
    let named = fd.unnamed.is_none() && mount.fs.is_some_and(|fs| fs.getpath(fd, &mut buf) >= 0);
    inotify::report(&Change::Touched {
        at: if named { name_on(mount, ffi::path_bytes(&buf)) } else { Name::NONE },
        file: File {
            inode: Inode { ino: inode.number, dev: mount.dev() },
            is_dir: u32::from(fd.type_) & ffi::S_IFMT == ffi::S_IFDIR,
        },
        mask,
    });
}
