//! Working-directory, chroot, and umask operations.

use super::*;

// ---------------------------------------------------------------------------
// Where the task is
// ---------------------------------------------------------------------------

pub fn sys_getcwd(buf_addr: u64, size: u64) -> Result<i64, Errno> {
    strace!("getcwd({buf_addr:#x}, {size:#x})");
    // Both with a reference taken, and the lock released before generic_getpath
    // is called: that dispatches into a filesystem's own getpath, and holding
    // fs->lock across a call into an arbitrary mount is how lock-order
    // inversions get made.
    let (wd, root_fd) = with_context(fsinfo::FsInfo::pwd_and_root);

    let mut pwd = [0u8; MAX_PATH + 1];
    let mut root = [0u8; MAX_PATH + 1];
    // **Both sides ask the same question now.** These were
    // `generic_getpath(as_ptr_or_null(&..))`, and the second was guarded by
    // `root_fd.is_some()` while the first was not -- but `generic_getpath`
    // dereferences its argument on the first line and always did, so a task
    // with no working directory would have read through a null. It takes a
    // borrow, so the `Option` has to be opened, and the asymmetry could not
    // survive being written down.
    //
    // A task with no working directory is not something this kernel makes --
    // `become_first_process` sets one and `chdir` replaces it -- so `ENOENT`
    // here is Linux's answer for a cwd that no longer resolves rather than a
    // case anything reaches.
    let Some(wd_fd) = wd.as_deref() else {
        return Err(Errno::ENOENT);
    };
    let mut err = fs_generic::generic_getpath(wd_fd, &mut pwd);
    if err >= 0
        && let Some(root_dir) = root_fd.as_deref()
    {
        err = fs_generic::generic_getpath(root_dir, &mut root);
    }
    // Both released here, by going out of scope, on this path and the `?` below.
    drop((wd, root_fd));
    done(err)?;

    let out = fsinfo::relative_to_root(ffi::path_bytes(&pwd), ffi::path_bytes(&root));
    // The terminator counts, as it does on Linux: getcwd answers the length of
    // the string *including* the NUL, and ERANGE when the buffer cannot hold
    // that much.
    let needed = out.len() + 1;
    if needed > size as usize {
        return Err(Errno::ERANGE);
    }
    let mut with_nul = out;
    with_nul.push(0);
    strace!(" {:?}", String::from_utf8_lossy(&with_nul[..needed - 1]));
    if GuestMem.write(buf_addr, &with_nul) != 0 {
        return Err(Errno::EFAULT);
    }
    Ok(needed as i64)
}

/// A directory to become the working directory or the root.
///
/// Refused unless it *is* a directory: `chdir` to a regular file is `ENOTDIR`,
/// and the open below would otherwise succeed and leave the task resolving
/// relative paths against a file.
///
/// And unless the caller may **search** it. Reading it is another matter, so
/// this opens it `O_PATH`, which asks nothing: opened for reading, a home
/// directory of mode 0711 could not be entered and one of 0444 could.
fn open_dir(path: &Path) -> Result<fs_fdobj::Owned, Errno> {
    // Open once with `O_PATH | O_DIRECTORY` so symlink resolution, `ENOENT`,
    // and full `S_IFMT == S_IFDIR` (`ENOTDIR`) checks happen atomically on the
    // exact descriptor we then verify search permission on (avoiding TOCTOU).
    let dir = fs_generic::generic_openat(
        ffi::At::Pwd,
        path.as_cstr(),
        (ffi::O_PATH_ | ffi::O_DIRECTORY_) as c_int,
        0,
    )?;
    may_search(&dir)?;
    Ok(dir)
}

/// Whether the caller may search the directory `dir` is open on, as it is now:
/// what the descriptor was opened for says nothing about that.
///
/// By the descriptor, since a directory that was removed can still be entered.
/// Only filesystems that override `FsOps::permits_despite_mode` (such as
/// procfs) may grant search access when the mode bits refuse it.
fn may_search(dir: &ffi::fd) -> Result<(), Errno> {
    let Some(mount) = dir.mount() else {
        return Ok(());
    };
    let Some(fs) = mount.fs else {
        return Ok(());
    };
    let Some(st_res) = fs.fstat(dir) else {
        return Ok(());
    };
    let st = st_res.map_err(Errno::from_negative_or_eio)?;
    match fs_perm::access_check(&st, ffi::AC_X as c_int) {
        Ok(()) => Ok(()),
        Err(e) => {
            let mut buf = [0u8; ffi::MAX_PATH as usize + 1];
            if fs.getpath(dir, &mut buf) >= 0
                && let Ok(path) = std::ffi::CStr::from_bytes_until_nul(&buf)
                && fs.permits_despite_mode(mount, path, ffi::AC_X as c_int)
            {
                return Ok(());
            }
            Err(Errno::from_negative_or_eio(e))
        }
    }
}

pub fn sys_chdir(path_addr: u64) -> Result<(), Errno> {
    let path = Path::read(path_addr)?;
    strace!("chdir({:?})", path.as_str());
    let dir = open_dir(&path)?;
    with_context(|fs| fs.chdir(dir));
    Ok(())
}

pub fn sys_fchdir(f: c_int) -> Result<(), Errno> {
    strace!("fchdir({f})");
    let dir = fs_fdobj::f_get(f).ok_or(Errno::EBADF)?;
    // It has to *be* a directory. This took any descriptor and answered 0, so
    // `fchdir` on `/dev/null` or on a regular file reported success and left the
    // working directory pointing at a file -- after which every relative path
    // resolved against something that cannot be walked. `chdir` could not do
    // this, because it resolves a path and the walk refuses; `fchdir` skips the
    // walk, which is the whole point of it.
    if dir.type_ as u32 & ffi::S_IFMT != ffi::S_IFDIR {
        return Err(Errno::ENOTDIR);
    }
    may_search(&dir)?;
    // f_get's reference belongs to the syscall and is released when it returns,
    // so the context needs one of its own.
    with_context(|fs| fs.chdir(dir.retain()));
    Ok(())
}

pub fn sys_chroot(path_addr: u64) -> Result<(), Errno> {
    // CAP_SYS_CHROOT on Linux. Unchecked, this was not only a missing rule: an
    // unprivileged process being able to chroot is the classic way *out* of a
    // chroot -- make a subdirectory, chroot into it, and `..` walks past the
    // old root. A confinement this kernel can be asked to apply could be undone
    // by the process it was applied to.
    //
    // After the path, as `ksys_chroot` has it: a name that is not there is
    // ENOENT for everybody.
    let path = Path::read(path_addr)?;
    strace!("chroot({:?})", path.as_str());
    let dir = open_dir(&path)?;
    if !taskview::capable(taskview::caps::CAP_SYS_CHROOT) {
        return Err(Errno::EPERM);
    }
    with_context(|fs| fs.chroot(dir));
    Ok(())
}

/// The **previous** umask, and it cannot fail: every mode word is a legal
/// answer, which is why Linux gives this no error return either.
pub fn sys_umask(mask: c_uint) -> u32 {
    strace!("umask({mask:#o})");
    with_context(|fs| fs.set_umask(mask))
}

