//! Telling inotify what happened, from what a filesystem call has in hand: a
//! path on a mount, or a description.
//!
//! A watch is on a file (`inotify::Inode`), so an event names two: the file and
//! the directory its name is in. Looking those up is a `stat` or two, which is
//! why a caller asks [`inotify::wanted`] first; the usual answer is one load.
//! The name is only for a directory's watch, so before finding that out it asks
//! [`inotify::wanted_by_name`]. A program that writes a file writes it again, so
//! an open file remembers its name, until some name in the guest moves or goes.

use inotify::{Change, File, Inode, Name};
use std::sync::{Arc, PoisonError};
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

/// Notify that guest path mappings changed (e.g. bind mount/unmount or hook
/// change) so per-description cached inotify names are invalidated.
pub fn names_moved() {
    inotify::names_moved();
}

/// The file `fd` is open on was opened, read or closed (`IN_OPEN`, `IN_ACCESS`,
/// `IN_CLOSE_NOWRITE`), written (`IN_MODIFY`), had something other than
/// its contents changed (`IN_ATTRIB`), or is being closed after an open for
/// writing (`IN_CLOSE_WRITE`).
///
/// The name is the one this description has now ([`known_name`]).
pub fn fd_touched(fd: &ffi::fd, mask: u32) {
    let (any, by_name) = inotify::wanted_pair(mask);
    if !any {
        return;
    }
    let (Some(mount), Some(inode)) = (fd.mount(), fd.inode()) else {
        return;
    };
    // An `O_TMPFILE` file has no name to go by.
    let named = by_name && fd.unnamed.is_none();
    let known = named.then(|| known_name(fd, mount));
    inotify::report(&Change::Touched {
        at: known.as_deref().map_or(Name::NONE, |k| Name {
            dir: k.dir.map(|ino| Inode { ino, dev: mount.dev() }),
            name: &k.name,
        }),
        file: File {
            inode: Inode { ino: inode.number, dev: mount.dev() },
            is_dir: u32::from(fd.type_) & ffi::S_IFMT == ffi::S_IFDIR,
        },
        mask,
    });
}

/// The name of the file `fd` is open on, from the last time it was asked for if
/// no name has moved or gone since.
///
/// Asking is two calls to the host, `F_GETPATH` and a `stat` of the directory,
/// and until 2026-12-25 it was done on every write while any directory was
/// watched for them, which is how most file watchers work.
///
/// Kept on the open file description (`ffi::fd`) rather than shared `inode_data`
/// so two descriptions opened via different hard links (or one whose link was
/// unlinked while another remains) never overwrite or suppress each other's
/// directory watch events.
fn known_name(fd: &ffi::fd, mount: &ffi::mount) -> Arc<ffi::KnownName> {
    // Before looking: see `inotify::name_era`.
    let era = inotify::name_era();
    let slot = || fd.known_name.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(known) = slot().as_ref().filter(|k| k.era == era) {
        return Arc::clone(known);
    }
    let mut buf = [0u8; ffi::MAX_PATH as usize + 1];
    // A removed file may have none.
    let res = mount.fs.map_or(guest_errno::c_int_::ENOENT, |fs| fs.getpath(fd, &mut buf));
    let at = if res >= 0 { name_on(mount, ffi::path_bytes(&buf)) } else { Name::NONE };
    let known = Arc::new(ffi::KnownName { era, dir: at.dir.map(|d| d.ino), name: at.name.into() });
    // Cache resolved names and confirmed missing paths (`ENOENT` or empty path
    // on a successful `getpath`). Do not cache transient failures (e.g.
    // `ENAMETOOLONG`) or a name whose parent directory could not be stat'd.
    let cacheable = at.dir.is_some()
        || res == guest_errno::c_int_::ENOENT
        || (res >= 0 && at.name.is_empty());
    if cacheable {
        let mut guard = slot();
        if guard.as_ref().is_none_or(|k| k.era < era) {
            *guard = Some(Arc::clone(&known));
        }
    }
    known
}

#[cfg(test)]
mod tests {
    use super::*;
    use inotify::Wants;
    use std::ffi::{CStr, c_int};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A filesystem of one file, at [`PATH`], that counts what it is asked: on
    /// realfs and fakefs each of these is a call to the host.
    struct Counting;

    static ASKED: AtomicU32 = AtomicU32::new(0);
    static PATH: Mutex<Option<&str>> = Mutex::new(Some("/d/f"));
    static LINKS: AtomicU32 = AtomicU32::new(1);
    const DIR: u64 = 3;
    const FILE: u64 = 7;

    impl ffi::FsOps for Counting {
        fn name(&self) -> Option<&'static CStr> {
            None
        }
        fn magic(&self) -> u32 {
            0
        }
        fn getpath(&self, _: &ffi::fd, buf: &mut [u8]) -> c_int {
            ASKED.fetch_add(1, Ordering::Relaxed);
            match *PATH.lock().unwrap() {
                Some(path) => ffi::fill_path(buf, path.as_bytes()),
                None => guest_errno::c_int_::ENOENT,
            }
        }
        fn stat(&self, _: &ffi::mount, path: &CStr) -> Option<Result<ffi::statbuf, c_int>> {
            ASKED.fetch_add(1, Ordering::Relaxed);
            let nlink = LINKS.load(Ordering::Relaxed);
            Some(match path.to_str().unwrap() {
                "/d" => Ok(ffi::statbuf { inode: DIR, mode: ffi::S_IFDIR | 0o755, ..Default::default() }),
                "/d/gone" => Err(guest_errno::c_int_::ENOENT),
                "/d/taken" => Ok(ffi::statbuf { inode: FILE + 1, nlink, ..Default::default() }),
                _ => Ok(ffi::statbuf { inode: FILE, nlink, ..Default::default() }),
            })
        }
    }

    /// The directory, the name and the file of each change reported.
    static HEARD: Mutex<Vec<(Option<u64>, String, u64)>> = Mutex::new(Vec::new());

    fn hear(change: &Change<'_>) {
        let Change::Touched { at, file, .. } = change else {
            panic!("a write reported as {change:?}");
        };
        let name = String::from_utf8(at.name.to_vec()).unwrap();
        HEARD.lock().unwrap().push((at.dir.map(|d| d.ino), name, file.inode.ino));
    }

    /// What `act` had reported, and how many questions that took.
    fn told(act: impl FnOnce()) -> (Vec<(Option<u64>, String, u64)>, u32) {
        ASKED.store(0, Ordering::Relaxed);
        HEARD.lock().unwrap().clear();
        act();
        (std::mem::take(&mut *HEARD.lock().unwrap()), ASKED.load(Ordering::Relaxed))
    }

    fn wants(watches: &[(u64, u32)]) -> Wants {
        watches.iter().fold(Wants::default(), |all, &(ino, mask)| {
            all.and(Wants::of(File { inode: Inode { ino, dev: 1 }, is_dir: ino == DIR }, mask))
        })
    }

    /// One test, since what is wanted is the whole process's.
    #[test]
    fn a_write_looks_its_name_up_only_for_a_directorys_watch() {
        inotify::set_report_hook(hear);
        let mount = fs_mounttable::DetachedMount::leak(&Counting, 1);
        let mut fd = ffi::fd::with_ops(None);
        // Never published, so the reference is never given back: the mount is
        // for ever.
        fd.mount = mount.as_ptr();
        fd.type_ = ffi::S_IFREG as ffi::mode_t_;
        fd.inode = Some(std::sync::Arc::new(ffi::inode_data::new(FILE, None)));
        let write = || fd_touched(&fd, inotify::IN_MODIFY);

        inotify::set_wanted(Wants::default());
        assert_eq!(told(write), (vec![], 0), "nobody is watching");
        inotify::set_wanted(wants(&[(9, inotify::IN_CLOSE_WRITE), (DIR, inotify::IN_CREATE)]));
        assert_eq!(told(write), (vec![], 0), "nobody is watching for that");
        // `tail -f` of any file at all, and somebody else's watch for new files.
        inotify::set_wanted(wants(&[(9, inotify::IN_MODIFY), (DIR, inotify::IN_CREATE)]));
        assert_eq!(told(write), (vec![(None, String::new(), FILE)], 0), "a file's watch needs no name");
        inotify::set_wanted(wants(&[(DIR, inotify::IN_MODIFY)]));
        assert_eq!(told(write), (vec![(Some(DIR), "f".into(), FILE)], 2), "a directory's does");

        // And then it is known, until a name moves.
        let named = |name: &str| (Some(DIR), String::from(name), FILE);
        assert_eq!(told(|| (0..10).for_each(|_| write())), (vec![named("f"); 10], 0));
        *PATH.lock().unwrap() = Some("/d/g");
        inotify::names_moved();
        assert_eq!(told(|| (0..10).for_each(|_| write())), (vec![named("g"); 10], 2));

        // Two descriptions sharing the same inode keep independent cached names:
        // writing a live hardlink first and an unlinked/empty-path description
        // second (or vice versa) never pollutes the other description.
        let mut fd2 = ffi::fd::with_ops(None);
        fd2.mount = mount.as_ptr();
        fd2.type_ = ffi::S_IFREG as ffi::mode_t_;
        fd2.inode = fd.inode.clone();
        LINKS.store(2, Ordering::Relaxed);
        inotify::names_moved();
        *PATH.lock().unwrap() = Some("/d/g");
        assert_eq!(told(|| fd_touched(&fd, inotify::IN_MODIFY)), (vec![named("g")], 2));
        *PATH.lock().unwrap() = Some("/d/h");
        assert_eq!(told(|| fd_touched(&fd2, inotify::IN_MODIFY)), (vec![named("h")], 2));
        // Both are now cached independently (0 host calls on repeat).
        assert_eq!(
            told(|| {
                fd_touched(&fd, inotify::IN_MODIFY);
                fd_touched(&fd2, inotify::IN_MODIFY);
            }),
            (vec![named("g"), named("h")], 0)
        );
        // Unlinked/empty-path fd1 does not suppress live hardlink fd2.
        LINKS.store(1, Ordering::Relaxed);
        inotify::names_moved();
        *PATH.lock().unwrap() = Some("");
        assert_eq!(told(|| fd_touched(&fd, inotify::IN_MODIFY)), (vec![(None, String::new(), FILE)], 1));
        *PATH.lock().unwrap() = Some("/d/h");
        assert_eq!(told(|| fd_touched(&fd2, inotify::IN_MODIFY)), (vec![named("h")], 2));
        // Reverse order: live fd2 cached first, then unlinked fd1 still reports its own path.
        inotify::names_moved();
        *PATH.lock().unwrap() = Some("/d/g");
        assert_eq!(told(|| fd_touched(&fd2, inotify::IN_MODIFY)), (vec![named("g")], 2));
        *PATH.lock().unwrap() = Some("/d/gone");
        assert_eq!(told(|| fd_touched(&fd, inotify::IN_MODIFY)), (vec![named("gone")], 2));
        // Or goes: that there is none is remembered as well.
        *PATH.lock().unwrap() = None;
        inotify::names_moved();
        assert_eq!(told(|| (0..10).for_each(|_| write())), (vec![(None, String::new(), FILE); 10], 1));
        inotify::set_wanted(Wants::default());
    }
}
