//! Generic mutation, attribute, directory, and seek operations.

use super::*;

pub fn generic_renameat(
    src_at: ffi::At<'_>,
    src_name: &CStr,
    dst_at: ffi::At<'_>,
    dst_name: &CStr,
    flags: c_uint,
) -> c_int {
    let mut src = match Entry::resolve(src_at, src_name, 0) {
        Ok(e) => e,
        Err(e) => return e,
    };
    let mut dst = match Entry::resolve(dst_at, dst_name, 0) {
        Ok(e) => e,
        Err(e) => return e,
    };
    let (src_full, dst_full) = (src.path.clone_buf(), dst.path.clone_buf());
    let mount = Mount::of(&mut src.path);
    let dst_mount = Mount::of(&mut dst.path);
    let what = match may_rename(&mount, &src, &src_full, &dst_mount, &dst, &dst_full, flags) {
        Ok(Some(what)) => what,
        Ok(None) => return 0,
        Err(e) => return e,
    };
    let err = mount
            .fs()
            .rename(
mount.get(), src.path.as_cstr(), dst.path.as_cstr(), flags);
    if err >= 0 {
        inotify::names_moved();
    }
    if err >= 0 && inotify::wanted(inotify::IN_IGNORED) {
        let from = name_on(mount.get(), src.path.bytes());
        let to = name_on(mount.get(), dst.path.bytes());
        let moved = file_on(mount.get(), &what.src);
        // An exchange moves *both* names, so vfs_rename calls fsnotify_move
        // twice, the second in the opposite direction and with its own cookie.
        // A watcher pairing by cookie sees two complete moves rather than one
        // move and two unpaired halves.
        let exchange = flags & ffi::RENAME_EXCHANGE_ != 0;
        let replaced = what.dst.filter(|_| !exchange).map(|st| last_name(&mount, &st));
        inotify::report(&inotify::Change::Moved { from, to, file: moved, replaced });
        if exchange && let Some(st) = &what.dst {
            let file = file_on(mount.get(), st);
            inotify::report(&inotify::Change::Moved { from: to, to: from, file, replaced: None });
        }
    }
    err
}

/// What a rename is about to move, and what it finds in its place.
struct Renamed {
    src: ffi::statbuf,
    dst: Option<ffi::statbuf>,
}

/// Whether the two names may be renamed, in the order Linux's `do_renameat2`
/// asks. `src` and `dst` are relative to their mounts and the two `_full` paths
/// are the guest's. `Ok(None)` is a rename that has nothing to do.
///
/// Measured by `fs_conformance`'s `last-component` and `rename-kinds`, and by
/// `path_probe`.
fn may_rename(
    mount: &Mount,
    src: &Entry,
    src_full: &PathBuf,
    dst_mount: &Mount,
    dst: &Entry,
    dst_full: &PathBuf,
    flags: c_uint,
) -> Result<Option<Renamed>, c_int> {
    if mount.as_ptr() != dst_mount.as_ptr() {
        return Err(errno::EXDEV);
    }
    let exchange = flags & ffi::RENAME_EXCHANGE_ != 0;
    let noreplace = flags & ffi::RENAME_NOREPLACE_ != 0;
    // `.`, `..` and `/` cannot be moved or replaced: `rename("dir/.", "x")`
    // moved `dir`.
    if src.last != path::Last::Name {
        return Err(errno::EBUSY);
    }
    if dst.last != path::Last::Name {
        return Err(if noreplace { errno::EEXIST } else { errno::EBUSY });
    }
    if fs_mounttable::contains_mount_point(src_full.as_cstr()) {
        return Err(errno::EBUSY);
    }
    // Before either name is looked for.
    if mount.get().read_only() {
        return Err(errno::EROFS);
    }
    let src_stat = mount.stat(&src.path)?;
    let dst_stat = mount.stat(&dst.path);
    if noreplace && dst_stat.is_ok() {
        return Err(errno::EEXIST);
    }
    // A trailing slash is a claim that the name is a directory: what is moved
    // has to be one, whichever of the two it was written on. An exchange moves
    // both, so there each name answers for itself.
    let is_dir = |st: &ffi::statbuf| is(st.mode, S_IFDIR);
    let slash_on_the_source = src.slash || dst.slash && !exchange;
    if slash_on_the_source && !is_dir(&src_stat) || exchange && dst.slash && !is_dir(&dst_stat?) {
        return Err(errno::ENOTDIR);
    }
    // One name twice, or two names of one file: POSIX has rename do nothing
    // and say it did, so both names stay and no watcher hears of a move. The
    // filesystems know it too, under their own locks, but only this can say so
    // for a host whose rename does otherwise.
    //
    // Two names need two links, and a directory has no second one. The same
    // file at another spelling without that is `readme` found by asking for
    // `README`, on a host volume that ignores case, and renaming it is how the
    // spelling is changed.
    let one_file = dst_stat.is_ok_and(|st| (st.dev, st.inode) == (src_stat.dev, src_stat.inode));
    let linked_twice = !is_dir(&src_stat) && src_stat.nlink > 1;
    if one_file && (src.path.bytes() == dst.path.bytes() || linked_twice) {
        return Ok(None);
    }
    // The source leaves its directory and a name goes into the destination's,
    // so **both** parents need write permission -- the destination either way,
    // because replacing an existing name changes that directory too.
    for name in [src_full, dst_full] {
        path::check_parent_writable(name.bytes(), path::ParentWrite::Always)?;
    }
    // Both ends: the source leaves its directory, and an existing destination is
    // removed from its own. sticky_check answers Ok for a destination that does
    // not exist yet, which is the common case.
    sticky_check(src_full)?;
    sticky_check(dst_full)?;
    // Linux's `may_delete`: only a directory replaces a directory, and only an
    // empty one is replaced, which the filesystem knows.
    if !exchange && let Ok(st) = &dst_stat {
        match (is_dir(&src_stat), is_dir(st)) {
            (true, false) => return Err(errno::ENOTDIR),
            (false, true) => return Err(errno::EISDIR),
            _ => {}
        }
    }
    Ok(Some(Renamed { src: src_stat, dst: dst_stat.ok() }))
}

pub fn symlink_at(
    target: &CStr,
    at: ffi::At<'_>,
    link_name: &CStr,
) -> c_int {
    let mut link = match new_name(at, link_name, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mount = Mount::of(&mut link);
    // Stored verbatim rather than walked: it means whatever it means when
    // the guest follows it.
    let err = mount.fs().symlink(
mount.get(), target, link.as_cstr());
    if err >= 0 {
        notify_made(mount.get(), &link, false);
    }
    err
}

/// `iul.h`'s `generic_symlinkat`, which is [`symlink_at`] with the base converted.
///
/// **The conversion belongs here and at the other two declarations in that
/// header, and nowhere else.** `iul.h` says
/// `#define AT_PWD (struct fd *) -2` and declares this parameter as
/// `struct fd *at`, so an [`ffi::At`] in *this* signature would be an ABI
/// break: the enum's niche is null, so an embedder's `-2` would read as a
/// descriptor at address -2. No gate would catch that —
/// `tools/extern-signatures.py` compares arity and deliberately not types.
///
/// # Safety
/// As [`generic_openat`], and `at` is `AT_PWD`, a live description or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn generic_symlinkat(
    target: *const c_char,
    at: *mut ffi::fd,
    link: *const c_char,
) -> c_int {
    // SAFETY: the caller's contract.
    let Some(at) = (unsafe { ffi::At::from_raw(at) }) else {
        return errno::EBADF;
    };
    // SAFETY: the caller's contract, as declared in `iul.h`.
    let (target, link) = unsafe { (CStr::from_ptr(target), CStr::from_ptr(link)) };
    symlink_at(target, at, link)
}


/// The path of a name about to be made: free, and in a directory the caller
/// may write.
pub(crate) fn new_name(at: ffi::At<'_>, name: &CStr, directory: bool) -> Result<PathBuf, c_int> {
    let entry = Entry::resolve(at, name, ffi::N_PARENT_DIR_WRITE_CREATE)?;
    entry.free(directory)?;
    Ok(entry.path)
}

pub fn mknod_at(
    at: ffi::At<'_>,
    name: &CStr,
    mode: u16,
    dev: u32,
) -> c_int {
    let m = mode as u32;
    if is(m, S_IFDIR) || is(m, S_IFLNK) {
        return errno::EINVAL;
    }
    // CAP_MKNOD, which is in the set setfsuid drops.
    if !capable(taskview::caps::CAP_MKNOD) && (is(m, S_IFBLK) || is(m, S_IFCHR)) {
        return errno::EPERM;
    }
    let mut path = match new_name(at, name, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mount = Mount::of(&mut path);
    let err = mount.fs().mknod(
mount.get(), path.as_cstr(), mode, dev);
    if err >= 0 {
        notify_made(mount.get(), &path, false);
    }
    err
}

/// `iul.h`'s `generic_mknodat`, which is [`mknod_at`] with the base converted.
///
/// **The conversion belongs here and at the other two declarations in that
/// header, and nowhere else.** `iul.h` says
/// `#define AT_PWD (struct fd *) -2` and declares this parameter as
/// `struct fd *at`, so an [`ffi::At`] in *this* signature would be an ABI
/// break: the enum's niche is null, so an embedder's `-2` would read as a
/// descriptor at address -2. No gate would catch that —
/// `tools/extern-signatures.py` compares arity and deliberately not types.
///
/// # Safety
/// As [`generic_openat`], and `at` is `AT_PWD`, a live description or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn generic_mknodat(
    at: *mut ffi::fd,
    path: *const c_char,
    mode: u16,
    dev: u32,
) -> c_int {
    // SAFETY: the caller's contract.
    let Some(at) = (unsafe { ffi::At::from_raw(at) }) else {
        return errno::EBADF;
    };
    // SAFETY: the caller's contract, as declared in `iul.h`.
    mknod_at(at, unsafe { CStr::from_ptr(path) }, mode, dev)
}


pub fn generic_setattrat(
    at: ffi::At<'_>,
    name: &CStr,
    attr: ffi::Attr,
    follow_links: bool,
) -> c_int {
    let mut path = match normalize(at, name, symlink_flag(follow_links)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mount = Mount::of(&mut path);
    let stat = match mount.stat(&path) {
        Ok(st) => st,
        Err(e) => return e,
    };
    // `truncate` says what a directory is before it asks about the mount.
    if mount.get().read_only() && !(matches!(attr, ffi::Attr::Size(_)) && is(stat.mode, S_IFDIR)) {
        return errno::EROFS;
    }
    // A symlink's mode is not changed, by anyone: Linux's `notify_change`
    // answers EOPNOTSUPP before it asks who the caller is, since 6.6. Only a
    // walk that did not follow reaches one -- `fchmodat2(AT_SYMLINK_NOFOLLOW)`
    // -- and realfs would otherwise `lchmod` the host's link.
    if matches!(attr, ffi::Attr::Mode(_)) && is(stat.mode & S_IFMT, S_IFLNK) {
        return guest_errno::c_int_::EOPNOTSUPP;
    }
    let attr = match fs_perm::setattr_check(&stat, attr) {
        Ok(attr) => attr,
        Err(e) => return e,
    };
    // `truncate(2)` of a running program is ETXTBSY: Linux's
    // `do_sys_truncate` takes write access on the inode after the permission
    // check and before the truncation, the same as an `open(O_WRONLY)` would.
    // There is no descriptor here to take it through, so the count is asked
    // by number and nothing is held -- a program that starts between the
    // question and the truncation is the race Linux's window has too.
    if matches!(attr, ffi::Attr::Size(_))
        && is(stat.mode & S_IFMT, S_IFREG)
        && fs_inode::inode_writers_of(mount.get(), stat.inode) < 0
    {
        return errno::ETXTBSY;
    }
    // A truncation to the size the file already has changes nothing, and that
    // includes the timestamps: `ext4_setattr` does its work under
    // `if (attr->ia_size != inode->i_size)`, so `truncate(f, its own size)`
    // leaves `mtime` alone. It moved both `mtime` and `ctime` here, because the
    // host's `truncate` was called regardless -- which makes a build system
    // rebuild for a file nobody changed. Measured by `filetime_probe`.
    //
    // The checks above still run: whether the caller may truncate at all, and
    // whether the file is being executed, are questions with the same answer
    // either way, and Linux asks them before it compares the sizes.
    // The set-id bits and the file capability go first, even for a size the
    // file already has: `do_truncate` asks `notify_change` for
    // `ATTR_KILL_PRIV` whatever the size, and `killpriv_probe` measured it.
    if matches!(attr, ffi::Attr::Size(_)) {
        let err = super::killpriv::remove_privs_at(&mount, &path, stat, follow_links);
        if err < 0 {
            return err;
        }
    }
    if let ffi::Attr::Size(size) = attr
        && is(stat.mode & S_IFMT, S_IFREG)
        && u64::try_from(size) == Ok(stat.size)
    {
        // Told all the same: `notify_change` ran.
        notify_touched(&mount, &path, inotify::IN_MODIFY);
        return 0;
    }
    let reduced = fs_perm::mode_after_chown(&stat).filter(|_| matches!(attr, ffi::Attr::Owner(_)));
    let err = mount.fs().setattr(
mount.get(), path.as_cstr(), attr);
    if err >= 0 && matches!(attr, ffi::Attr::Owner(_)) {
        // A change of ownership takes the set-id bits with it, and the file's
        // capabilities (`ATTR_KILL_PRIV`, measured). Best effort: the
        // ownership change is done, and failing here would report the wrong
        // operation.
        if !is(stat.mode & S_IFMT, S_IFDIR) {
            let remove = ffi::XattrCall::Remove { name: c"security.capability" };
            mount.fs().xattr(mount.get(), path.as_cstr(), remove, follow_links);
        }
        if let Some(reduced) = reduced {
            // A mode, where it was written through the union's `size` arm --
            // right only because both start at offset 0 on a little-endian
            // machine. The mode bits fit: `mode_after_chown` only clears.
            let mode_attr = ffi::Attr::Mode(reduced as ffi::mode_t_);
            mount.fs().setattr(mount.get(), path.as_cstr(), mode_attr);
        }
    }
    if err >= 0 {
        if !matches!(attr, ffi::Attr::Size(_)) {
            fs_inode::privs_changed_at(mount.get(), stat.inode);
        }
        if let Some(what) = event_of(attr, reduced.is_some()) {
            notify_touched(&mount, &path, what);
        }
    }
    err
}

/// What a watcher hears of a change that was made: Linux's `fsnotify_change`. Of
/// `chown(-1, -1)` nothing, unless the mode lost its set-id bits (`mode_lost`): only the
/// change time is another (measured).
pub fn event_of(attr: ffi::Attr, mode_lost: bool) -> Option<u32> {
    match attr {
        ffi::Attr::Size(_) => Some(inotify::IN_MODIFY),
        ffi::Attr::Owner(to) if to.is_nobody() && !mode_lost => None,
        ffi::Attr::Owner(_) | ffi::Attr::Mode(_) => Some(inotify::IN_ATTRIB),
    }
}

pub(crate) fn symlink_flag(follow: bool) -> c_int {
    (if follow {
        ffi::N_SYMLINK_FOLLOW
    } else {
        ffi::N_SYMLINK_NOFOLLOW
    }) as c_int
}

pub fn generic_utime(
    at: ffi::At<'_>,
    name: &CStr,
    atime: ffi::timespec,
    mtime: ffi::timespec,
    follow_links: bool,
) -> c_int {
    let mut path = match normalize(at, name, symlink_flag(follow_links)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mount = Mount::of(&mut path);
    if let Err(e) = mount.writable(&path) {
        return e;
    }
    let err = mount
            .fs()
            .utime(
mount.get(), path.as_cstr(), atime, mtime, follow_links);
    if err >= 0 {
        notify_touched(&mount, &path, inotify::IN_ATTRIB);
    }
    err
}

pub fn generic_readlinkat(
    at: ffi::At<'_>,
    name: &CStr,
    buf: &mut [u8],
) -> isize {
    let mut path = match normalize(at, name, ffi::N_SYMLINK_NOFOLLOW as c_int) {
        Ok(p) => p,
        Err(e) => return e as isize,
    };
    let mount = Mount::of(&mut path);
    mount.fs().readlink(
mount.get(), path.as_cstr(), buf)
}

pub fn mkdir_at(
    at: ffi::At<'_>,
    name: &CStr,
    mode: u16,
) -> c_int {
    let mut path = match new_name(at, name, true) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mount = Mount::of(&mut path);
    let err = mount.fs().mkdir(
mount.get(), path.as_cstr(), mode);
    if err >= 0 {
        notify_made(mount.get(), &path, false);
    }
    err
}

/// `iul.h`'s `generic_mkdirat`, which is [`mkdir_at`] with the base converted.
///
/// **The conversion belongs here and at the other two declarations in that
/// header, and nowhere else.** `iul.h` says
/// `#define AT_PWD (struct fd *) -2` and declares this parameter as
/// `struct fd *at`, so an [`ffi::At`] in *this* signature would be an ABI
/// break: the enum's niche is null, so an embedder's `-2` would read as a
/// descriptor at address -2. No gate would catch that —
/// `tools/extern-signatures.py` compares arity and deliberately not types.
///
/// # Safety
/// As [`generic_openat`], and `at` is `AT_PWD`, a live description or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn generic_mkdirat(
    at: *mut ffi::fd,
    path: *const c_char,
    mode: u16,
) -> c_int {
    // SAFETY: the caller's contract.
    let Some(at) = (unsafe { ffi::At::from_raw(at) }) else {
        return errno::EBADF;
    };
    // SAFETY: the caller's contract, as declared in `iul.h`.
    mkdir_at(at, unsafe { CStr::from_ptr(path) }, mode)
}


pub fn generic_rmdirat(at: ffi::At<'_>, name: &CStr) -> c_int {
    let entry = match Entry::resolve(at, name, ffi::N_PARENT_DIR_WRITE_DELETE) {
        Ok(e) => e,
        Err(e) => return e,
    };
    match entry.last {
        path::Last::Name => {}
        path::Last::Dot => return errno::EINVAL,
        path::Last::DotDot => return errno::ENOTEMPTY,
        path::Last::Root => return errno::EBUSY,
    }
    let mut path = entry.path;
    if fs_mounttable::contains_mount_point(path.as_cstr()) {
        return errno::EBUSY;
    }
    if let Err(e) = sticky_check(&path) {
        return e;
    }
    let mount = Mount::of(&mut path);
    let watched = doomed(&mount, &path);
    let err = mount.fs().rmdir(
mount.get(), path.as_cstr());
    if err >= 0 {
        inotify::names_moved();
        notify_removed(&mount, &path, watched);
    }
    err
}

/// The file position arithmetic every mount that has a position shares.
///
/// The caller holds `fd`'s lock.
pub fn generic_seek(fd: &ffi::fd, off: i64, whence: c_int, size: usize) -> c_int {
    let current = fd.offset();
    let new = match whence as u32 {
        ffi::LSEEK_SET => {
            // The check the other two whences already made. Without it a
            // negative offset was stored, and because `offset` was unsigned it
            // became a very large one: lseek(fd, -4096, SEEK_SET) on tmpfs
            // *succeeded*, returned -4096, and left every later read and write
            // addressing 0xfffffffffffff000. Only offsets in [-4095, -1] looked
            // like failures, and only because libc reads that range as an errno.
            off
        }
        ffi::LSEEK_CUR => match current.checked_add(off) {
            Some(n) => n,
            None => return errno::EINVAL,
        },
        ffi::LSEEK_END => match (size as i64).checked_add(off) {
            Some(n) => n,
            None => return errno::EINVAL,
        },
        _ => return errno::EINVAL,
    };
    if new < 0 {
        return errno::EINVAL;
    }
    fd.set_offset(new);
    0
}
