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

/// What an in-process handler is given for `arg`, which calls the host's own
/// `open`. `None` when it names a file the host does not have, such as one on a
/// tmpfs or in `/proc`, or one that only the host would find by it.
///
/// As it was typed, if the host finds the guest's file by that in the working
/// directory, or finds nothing as the guest does: most arguments are not paths,
/// and a path that needs no change is what the program prints. Otherwise as the
/// host path of the file.
///
/// Until 2026-12-26 a relative argument was looked at if it had a `..` in it and
/// at no other time. `ln -s /etc/passwd l; mytool l` opened the host's file on a
/// realfs and the text of the link on a fakefs, an `x://../..` climbed out of the
/// root, and `sed 's/../X/'` was given a path for a script.
pub(super) fn argument(arg: &[u8]) -> Option<Vec<u8>> {
    if arg.is_empty() {
        return Some(Vec::new());
    }
    if let Some((lead, path)) = in_file_url(arg) {
        return in_url(lead, path);
    }
    let given = file(arg, false)?;
    // What an option holds is the program's own to say. But `-l` after a `--`, and to many
    // programs after the first argument that is none, is a file; and if it is a link to
    // somewhere else, what the program makes of it cannot be told from here.
    (!arg.starts_with(b"-") || given == arg).then_some(given)
}

/// [`argument`], of `path` in a `file:` URL that begins with `lead`.
///
/// None that two programs read differently. `file://x/y` is `/y` of the host `x` to one and
/// `/x/y` to another. And to some, `%` begins the code of a character and `?` and `#` end the
/// path: a file `/l?` beside a link `/l` was a way to what the link leads to. In the answer
/// as in the question, since a link's target may have any of them. (`curl` 8.14 reads all
/// three so, and ffmpeg none.)
fn in_url(lead: &[u8], path: &[u8]) -> Option<Vec<u8>> {
    let plain = |path: &[u8]| !path.iter().any(|b| matches!(b, b'%' | b'?' | b'#' | b'\\') || b.is_ascii_control());
    if lead.len() == b"file:/".len() || !plain(path) {
        return None;
    }
    let host = file(path, true).filter(|host| plain(host))?;
    Some([lead, &host].concat())
}

/// [`argument`], of a path.
fn file(arg: &[u8], in_url_path: bool) -> Option<Vec<u8>> {
    let here = if arg.starts_with(b"/") {
        None
    } else {
        Some(Place::of(b".").ok()?.host()?)
    };
    let typed = here.as_deref().map(|here| under(here, arg));
    let host = match Place::of(arg) {
        Ok(place) => {
            let host = device(arg).unwrap_or_else(|| place.host())?;
            if !climbs(arg) && typed.as_deref().is_some_and(|typed| same(typed, &host)) {
                return Some(arg.to_vec());
            }
            host
        }
        // It names nothing, or nothing that is for this guest to see. The same nothing
        // under the guest's mount; or, if the host has something there, a link that leads
        // out of it or a mount with no host directory, no answer.
        Err(_) => {
            // Non-path text with a slash (e.g. `https://...`, `s/../X/`): when neither the
            // guest nor the host has anything at its first component, leave it untouched.
            // Disabled for `file:` URLs whose path component is always a path and may
            // otherwise carry lexical `..` segments that a URL parser folds past the root.
            if !in_url_path && let Some(here) = here.as_deref() {
                let first = arg.split(|&b| b == b'/').find(|part| !matches!(*part, b"" | b"."));
                let stops = first.is_some_and(|name| {
                    name != b".."
                        && arg.len() > name.len()
                        && !guest_exists(name)
                        && here.join(OsStr::from_bytes(name)).symlink_metadata().is_err()
                });
                if stops {
                    return Some(arg.to_vec());
                }
            }
            let host = unresolved_host(&lexically(arg)?)?;
            if !climbs(arg) && typed.as_deref().is_some_and(|typed| same_unresolved(typed, &host)) {
                return Some(arg.to_vec());
            }
            host
        }
    };
    let mut host = host.into_os_string().into_vec();
    // `rsync` is told something by it.
    if arg.ends_with(b"/") && !host.ends_with(b"/") {
        host.push(b'/');
    }
    Some(host)
}

/// Resolve a lexically normalized guest path that `Place::of` could not walk by
/// anchoring it at the deepest existing guest ancestor mount and checking that no
/// existing host ancestor along the path escapes that mount's host root.
fn unresolved_host(lexical: &[u8]) -> Option<PathBuf> {
    let mut split = lexical.len();
    let (base, base_canon, tail) = loop {
        let prefix = if split == 0 { b"/" as &[u8] } else { &lexical[..split] };
        if let Ok(place) = Place::of(prefix) {
            let base = place.host()?;
            if let Ok(base_canon) = base.canonicalize() {
                break (base, base_canon, &lexical[split..]);
            }
        }
        if split == 0 {
            return None;
        }
        split = lexical[..split].iter().rposition(|&b| b == b'/').unwrap_or(0);
    };
    let host = under(&base, tail);
    if host.symlink_metadata().is_ok() {
        return None;
    }
    let mut cur = host.parent();
    while let Some(ancestor) = cur {
        if ancestor.symlink_metadata().is_ok() {
            let canon = ancestor.canonicalize().ok()?;
            if !canon.starts_with(&base_canon) {
                return None;
            }
            break;
        }
        cur = ancestor.parent();
    }
    Some(host)
}

/// Canonicalize the deepest existing ancestor of a nonexistent host path and pair it
/// with the remaining nonexistent suffix. Returns `None` if `path` exists or its deepest
/// existing ancestor is a dangling symlink.
fn canonical_unresolved(path: &Path) -> Option<(PathBuf, Vec<std::ffi::OsString>)> {
    if path.symlink_metadata().is_ok() {
        return None;
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    while cur.symlink_metadata().is_err() {
        suffix.push(cur.file_name()?.to_os_string());
        cur = cur.parent()?;
    }
    let canon = cur.canonicalize().ok()?;
    Some((canon, suffix))
}

fn same_unresolved(a: &Path, b: &Path) -> bool {
    canonical_unresolved(a).is_some_and(|a| canonical_unresolved(b) == Some(a))
}

/// Whether `name` exists in the guest's working directory (including mount points,
/// bind mounts, translate hooks, and symlinks without following the final link).
fn guest_exists(name: &[u8]) -> bool {
    let Ok(c) = CString::new(name) else {
        return false;
    };
    let mut st = ffi::statbuf::default();
    fs_generic::generic_statat(ffi::At::Pwd, &c, &mut st, false) == 0
}

/// The path in a `file:` URL, which names a file of the host's as a path does, and what
/// is before it. In capitals too: a scheme has none of its own.
pub(super) fn in_file_url(arg: &[u8]) -> Option<(&[u8], &[u8])> {
    let (scheme, rest) = arg.split_at_checked(b"file:".len())?;
    if !scheme.eq_ignore_ascii_case(b"file:") {
        return None;
    }
    let slashes = rest.iter().take_while(|&&b| b == b'/').count();
    Some(arg.split_at(scheme.len() + slashes.saturating_sub(1)))
}

fn climbs(path: &[u8]) -> bool {
    path.split(|&b| b == b'/').any(|part| part == b"..")
}

/// Whether two host paths lead to one file, or to one place where there is none yet.
fn same(a: &Path, b: &Path) -> bool {
    let place = |path: &Path| match path.canonicalize() {
        Ok(path) => Some(path),
        // A link that leads nowhere is not a place where there is nothing.
        Err(_) if path.symlink_metadata().is_ok() => None,
        Err(_) => Some(path.parent()?.canonicalize().ok()?.join(path.file_name()?)),
    };
    place(a).is_some_and(|a| place(b) == Some(a))
}

/// The host's own node for a device the guest has at `path`, or `Some(None)`
/// for a device the host has no equal of. A fakefs keeps an empty file where a
/// node is, so its host path reads as nothing and keeps what is written.
fn device(path: &[u8]) -> Option<Option<PathBuf>> {
    let mut st = ffi::statbuf::default();
    let path = CString::new(path).ok()?;
    if fs_generic::generic_statat(ffi::At::Pwd, &path, &mut st, true) < 0 {
        return None;
    }
    match st.mode & ffi::S_IFMT {
        ffi::S_IFBLK => return Some(None),
        ffi::S_IFCHR => {}
        _ => return None,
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
    let bases = taskview::with_current_fs(|fs| fs.bases())?;
    let name = |fd: &ffi::fd| {
        let mut buf = vec![0u8; ffi::MAX_PATH as usize + 1];
        (fs_generic::generic_getpath(fd, &mut buf) >= 0).then(|| ffi::path_bytes(&buf).to_vec())
    };
    let root = match bases.root {
        Some(_) if bases.root_is_top => b"/".to_vec(),
        Some(root) => name(&root)?,
        None => b"/".to_vec(),
    };
    Some(fsinfo::relative_to_root(&name(&*bases.pwd?)?, &root))
}

/// The host directory the calling task's `/` is, `chroot` and all.
pub(super) fn host_root() -> Option<PathBuf> {
    Place::of(b"/").ok()?.host()
}

/// The calling task's working directory, if it is a host directory, for a native
/// program to run in. By its open descriptor, so that a directory renamed since
/// is still the one.
pub(super) fn host_pwd() -> Option<fs_fdobj::Owned> {
    let pwd = taskview::with_current_fs(|fs| fs.pwd()).flatten()?;
    pwd.host().is_some().then_some(pwd)
}
