//! Where a guest's file is on the host, for a native program that opens it.
//!
//! # Resolved as the guest would resolve it
//!
//! A guest path means something only through the task's root, its symlinks and
//! its mounts, and the walk that knows all three is `crates/fs/generic`'s. So
//! that is asked for the name's end, and the mount that holds it for the host
//! directory it keeps its files in ([`Place`]).
//!
//! Until 2026-12-25 the path was joined to the root *mount*'s source as it
//! stood. Four things came of it. `/../../x` left the guest's root, and named a
//! file of the host's. A `chroot` -- which is how an embedder gives each session
//! a system of its own -- was not looked at, so a program run in one opened the
//! machine's files, the other systems' among them. A symlink in a fakefs is a
//! regular file holding its target, and the program was given that text to
//! read, or to write over. And a path on any other mount named what the root had
//! underneath it.
//!
//! What is left open is time: the guest can put a link where a file was between
//! this answer and the program's `open`.

use super::*;
use fs_mounttable::MountRef;

/// The end of a guest path: the mount that holds it, and what the mount calls
/// it. The file need not exist, so that it can name one a program will make.
///
/// It holds the mount, as an open file would.
pub(super) struct Place {
    mount: MountRef,
    /// Empty for the mount's own root, and begins with a slash otherwise.
    within: Vec<u8>,
}

impl Place {
    /// Where the calling task's `path` leads, or the walk's errno: a directory
    /// on the way is missing, say, or is not one.
    pub(super) fn of(path: &[u8]) -> Result<Place, c_int> {
        let follow = ffi::N_SYMLINK_FOLLOW as c_int;
        let mut path = fs_generic::normalize::resolve(ffi::At::Pwd, path, follow)?.path;
        path.push(0);
        let mount = fs_mounttable::find_mount_and_trim_path(&mut path);
        path.truncate(ffi::path_bytes(&path).len());
        Ok(Place { mount, within: path })
    }

    /// The directory it is in, which for a mount's root is itself.
    pub(super) fn parent(mut self) -> Place {
        self.within.truncate(self.within.iter().rposition(|&b| b == b'/').unwrap_or(0));
        self
    }

    /// The host's file, if the host has one: a realfs and a fakefs keep theirs in
    /// a host directory, and no other filesystem here does.
    pub(super) fn host(&self) -> Option<PathBuf> {
        if let Some(host) = self.bound() {
            return Some(host);
        }
        self.mount.root()?;
        Some(under(Path::new(OsStr::from_bytes(self.mount.source.to_bytes())), &self.within))
    }

    /// Where a bind mount of the embedder's sends it, or its translate hook.
    fn bound(&self) -> Option<PathBuf> {
        fs_fake::fakefs_rs_mount_db(&self.mount)?;
        let (host, _) = fs_fake::translate(&self.mount, &CString::new(&*self.within).ok()?)?;
        Some(PathBuf::from(std::ffi::OsString::from_vec(host)))
    }

    /// The database that names its files, and what they are called there, for a
    /// file the host has and the guest may not see yet. None on a realfs, where
    /// the host's files are the guest's, and none under a bind mount, whose rows
    /// are made as they are looked at.
    pub(super) fn database(&self) -> Option<(&fakedb::Db, &[u8])> {
        let db = fs_fake::fakefs_rs_mount_db(&self.mount)?;
        self.bound().is_none().then_some((db, &*self.within))
    }

    pub(super) fn is(&self, other: &Place) -> bool {
        std::ptr::eq(&*self.mount, &*other.mount) && self.within == other.within
    }
}

/// `dir` and an absolute path of the guest's below it.
fn under(dir: &Path, path: &[u8]) -> PathBuf {
    match path.strip_prefix(b"/").unwrap_or(path) {
        b"" => dir.to_owned(),
        rest => dir.join(OsStr::from_bytes(rest)),
    }
}

/// Whether an argument is a path that means one file to the guest and another,
/// or none, to the host: an absolute one, and one that climbs.
///
/// A relative path that does not climb is the working directory's, which the
/// program runs in. A URL is not a path: ffmpeg is routinely given one.
fn is_path(arg: &[u8]) -> bool {
    !contains(arg, b"://") && (arg.starts_with(b"/") || arg.split(|&b| b == b'/').any(|part| part == b".."))
}

/// What an in-process handler is given for `arg`, which calls the host's own
/// `open`. `None` when it names a file the host does not have, such as one on a
/// tmpfs or in `/proc`.
pub(super) fn argument(arg: &[u8]) -> Option<Vec<u8>> {
    if !is_path(arg) {
        return Some(arg.to_vec());
    }
    let mut host = match Place::of(arg) {
        Ok(place) => device(arg).unwrap_or_else(|| place.host())?,
        // It names nothing, or was no path in the first place. The same nothing
        // under the guest's root, and not whatever the host has by that name.
        Err(_) => under(&host_root()?, &lexically(arg)?),
    }
    .into_os_string()
    .into_vec();
    // `rsync` is told something by it.
    if arg.ends_with(b"/") && !host.ends_with(b"/") {
        host.push(b'/');
    }
    Some(host)
}

/// The host's own node for a device the guest has at `path`, or `Some(None)`
/// for a device the host has no equal of. A fakefs keeps an empty file where a
/// node is, so its host path reads as nothing and keeps what is written.
fn device(path: &[u8]) -> Option<Option<PathBuf>> {
    let mut st = ffi::statbuf::default();
    let path = CString::new(path).ok()?;
    if fs_generic::generic_statat(ffi::At::Pwd, &path, &mut st, true) < 0 || st.mode & ffi::S_IFMT != ffi::S_IFCHR {
        return None;
    }
    let mem = |minor: u32| st.rdev == u64::from(ffi::MEM_MAJOR << 8 | minor);
    let host = [
        (ffi::DEV_NULL_MINOR, "/dev/null"),
        (ffi::DEV_ZERO_MINOR, "/dev/zero"),
        (ffi::DEV_RANDOM_MINOR, "/dev/random"),
        (ffi::DEV_URANDOM_MINOR, "/dev/urandom"),
    ];
    Some(host.into_iter().find(|&(minor, _)| mem(minor)).map(|(_, host)| host.into()))
}

/// `path` from the guest's root by its spelling alone, `..` stopping there.
fn lexically(path: &[u8]) -> Option<Vec<u8>> {
    let mut whole = Vec::new();
    if !path.starts_with(b"/") {
        whole = guest_cwd()?;
        whole.push(b'/');
    }
    whole.extend_from_slice(path);
    bindpath::normalize_bytes(&whole, ffi::MAX_PATH as usize)
}

/// The calling task's working directory, as the guest would name it.
fn guest_cwd() -> Option<Vec<u8>> {
    let (pwd, root) = taskview::with_current_fs(|fs| fs.pwd_and_root())?;
    let name = |fd: &ffi::fd| {
        let mut buf = vec![0u8; ffi::MAX_PATH as usize + 1];
        (fs_generic::generic_getpath(fd, &mut buf) >= 0).then(|| ffi::path_bytes(&buf).to_vec())
    };
    let root = match root {
        Some(root) => name(&root)?,
        None => b"/".to_vec(),
    };
    Some(fsinfo::relative_to_root(&name(&*pwd?)?, &root))
}

/// The host directory the calling task's `/` is, `chroot` and all.
pub(super) fn host_root() -> Option<PathBuf> {
    Place::of(b"/").ok()?.host()
}

/// The host directory the calling task's working directory is, which a native
/// program is started in. By its open descriptor, so that a directory renamed
/// since is still the one.
pub(super) fn host_cwd() -> Option<PathBuf> {
    let pwd = taskview::with_current_fs(|fs| fs.pwd()).flatten()?;
    let path = rustix::fs::getpath(pwd.host()?).ok()?;
    Some(PathBuf::from(std::ffi::OsString::from_vec(path.into_bytes())))
}
