//! File-operation callbacks for memfd descriptors.

use std::ffi::c_int;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use taskview::ffi::{self, FdOps as _};

use super::rules::{chmod_refused, may_be_written, mmap_refused, truncate_refused, write_refused};
use guest_errno::c_int_::{EBADF, EINVAL, EIO, ENFILE, ENOENT, EPERM};
use guest_errno::{Errno, isize_};

use super::{Open, seal, size_of, state};

/// `fstat`: the host file's, with the owner this memfd records.
pub(super) fn memfd_fstat(fd: &ffi::fd) -> Result<ffi::statbuf, c_int> {
    let mut out = realfs::realfs_fstat(fd)?;
    if let Some(m) = state(fd) {
        out.uid = m.uid.load(Ordering::Relaxed);
        out.gid = m.gid.load(Ordering::Relaxed);
    }
    Ok(out)
}

pub(super) fn mode_of(fd: &ffi::fd) -> Result<u32, Errno> {
    Ok((super::host_stat(fd)?.st_mode & 0o7777) as u32)
}

/// Whether the description was opened for this: the host's descriptor is open
/// for both whatever its own flags say, so it does not refuse for it.
fn allows(fd: &ffi::fd, writing: bool) -> bool {
    match fd.flags() & ffi::O_ACCMODE_ {
        ffi::O_RDONLY_ => !writing,
        ffi::O_WRONLY_ => writing,
        _ => true,
    }
}

pub(super) fn memfd_read(fd: &ffi::fd, buf: &mut [u8]) -> isize {
    let Some(open) = fd.fs_data::<Open>() else {
        return isize_::EBADF;
    };
    let _turn = open.turn();
    let at = fd.offset();
    let n = memfd_pread(fd, buf, at);
    fd.set_offset(at + n.max(0) as i64);
    n
}

pub(super) fn memfd_pread(fd: &ffi::fd, buf: &mut [u8], off: i64) -> isize {
    if !allows(fd, false) {
        return isize_::EBADF;
    }
    realfs::realfs_pread(fd, buf, off)
}

pub(super) fn memfd_write(fd: &ffi::fd, buf: &[u8]) -> isize {
    let Some(open) = fd.fs_data::<Open>() else {
        return isize_::EBADF;
    };
    let _turn = open.turn();
    // Serialize writes against O_APPEND so EOF lookup and write are atomic
    // across all descriptions of this memfd.
    let _append = open.file.append_lock.lock().unwrap_or_else(|e| e.into_inner());
    let at = if fd.flags() & ffi::O_APPEND_ != 0 {
        match size_of(fd) {
            Ok(size) => size,
            Err(_) => return isize_::EIO,
        }
    } else {
        fd.offset()
    };
    let n = pwrite_locked(fd, buf, at);
    if n > 0 {
        fd.set_offset(at + n as i64);
    }
    n
}

pub(super) fn memfd_pwrite(fd: &ffi::fd, buf: &[u8], off: i64) -> isize {
    let _append = state(fd).map(|m| m.append_lock.lock().unwrap_or_else(|e| e.into_inner()));
    let at = if fd.flags() & ffi::O_APPEND_ != 0 {
        match size_of(fd) {
            Ok(size) => size,
            Err(_) => return isize_::EIO,
        }
    } else {
        off
    };
    pwrite_locked(fd, buf, at)
}

fn pwrite_locked(fd: &ffi::fd, buf: &[u8], off: i64) -> isize {
    if !allows(fd, true) {
        return isize_::EBADF;
    }
    if let Some(m) = state(fd) {
        let seals = m.seals.load(Ordering::Acquire);
        if seals & (seal::WRITE | seal::FUTURE_WRITE | seal::GROW) != 0 {
            let Ok(size) = size_of(fd) else {
                return isize_::EIO;
            };
            if write_refused(seals, off, buf.len(), size) {
                return isize_::EPERM;
            }
        }
    }
    realfs::realfs_pwrite(fd, buf, off)
}

/// `SEEK_DATA` and `SEEK_HOLE` are the host's to answer: the file is its.
pub(super) fn memfd_lseek(fd: &ffi::fd, off: i64, whence: c_int) -> i64 {
    let Some(open) = fd.fs_data::<Open>() else {
        return i64::from(EBADF);
    };
    let _turn = open.turn();
    let to = match whence as u32 {
        ffi::LSEEK_SET => Some(off),
        ffi::LSEEK_CUR => fd.offset().checked_add(off),
        ffi::LSEEK_END => match size_of(fd) {
            Ok(size) => size.checked_add(off),
            Err(e) => return e.as_i64(),
        },
        ffi::LSEEK_DATA | ffi::LSEEK_HOLE => match realfs::REALFS_FDOPS.lseek(fd, off, whence) {
            at if at < 0 => return at,
            at => Some(at),
        },
        _ => None,
    };
    match to {
        Some(to) if to >= 0 => {
            fd.set_offset(to);
            to
        }
        _ => i64::from(EINVAL),
    }
}

/// `FIONREAD`: how much there is after the position, which the host does not
/// know. The rest is its.
pub(super) fn memfd_ioctl(fd: &ffi::fd, cmd: c_int, arg: ffi::IoctlArg<'_>) -> c_int {
    if cmd as u32 != ffi::FIONREAD_ {
        return realfs::REALFS_FDOPS.ioctl(fd, cmd, arg);
    }
    let (Ok(size), ffi::IoctlArg::Buf(out)) = (size_of(fd), arg) else {
        return EINVAL;
    };
    out.copy_from_slice(&(size.wrapping_sub(fd.offset()) as i32).to_le_bytes());
    0
}

/// `open("/proc/<pid>/fd/<n>")` of a memfd, which is how one is handed on
/// read-only, run by `execve` and loaded by `dlopen`: the same file, seals and
/// all, from its start.
pub(super) fn memfd_reopen(fd: &ffi::fd, flags: c_int) -> Result<ffi::FdOwned, c_int> {
    let open = fd.fs_data::<Open>().ok_or(EBADF)?;
    let host = fd.host().ok_or(EIO)?;
    let host = host.try_clone_to_owned().map_err(|_| ENFILE)?;
    let mut new = fs_fdobj::another_of(fd, flags)?;
    new.real_fd = Some(host);
    new.set_fs_data(Open::of(Arc::clone(&open.file)));
    Ok(new.into_owned())
}

pub(super) unsafe fn memfd_mmap(fd: &ffi::fd,
    mem: *mut ffi::mem,
    start: ffi::page_t,
    pages: ffi::pages_t,
    offset: i64,
    prot: c_int,
    flags: c_int,
) -> c_int {
    let Some(m) = state(fd) else {
        return unsafe { realfs::map::realfs_mmap(fd, mem, start, pages, offset, prot, flags) };
    };
    let shared = flags as u32 & ffi::MMAP_SHARED != 0;
    let writable = prot as u32 & ffi::P_WRITE != 0;
    let seals = m.seals.load(Ordering::Acquire);
    if mmap_refused(seals, shared, writable) {
        return EPERM;
    }
    let err = unsafe { realfs::map::realfs_mmap(fd, mem, start, pages, offset, prot, flags) };
    if err >= 0 && shared {
        m.shared_maps.fetch_add(1, Ordering::AcqRel);
        if may_be_written(seals, allows(fd, true)) {
            m.writable_maps.fetch_add(1, Ordering::AcqRel);
        }
    }
    err
}

pub(super) fn memfd_fsetattr(fd: &ffi::fd, attr: ffi::Attr) -> c_int {
    let Some(m) = state(fd) else {
        return realfs::realfs_fsetattr(fd, attr);
    };
    let seals = m.seals.load(Ordering::Acquire);
    match attr {
        ffi::Attr::Size(size) => {
            let Ok(now) = size_of(fd) else {
                return EIO;
            };
            if truncate_refused(seals, size, now) {
                return EPERM;
            }
        }
        ffi::Attr::Mode(mode) => {
            let Ok(old) = mode_of(fd) else {
                return EIO;
            };
            if chmod_refused(seals, old, u32::from(mode)) {
                return EPERM;
            }
        }
        // The owner is this crate's, not the host file's.
        ffi::Attr::Owner(to) => {
            if let Some(mode) = to.mode {
                let err = realfs::realfs_fsetattr(fd, ffi::Attr::Mode(mode));
                if err < 0 {
                    return err;
                }
            }
            if let Some(uid) = to.uid {
                m.uid.store(uid, Ordering::Relaxed);
            }
            if let Some(gid) = to.gid {
                m.gid.store(gid, Ordering::Relaxed);
            }
            return 0;
        }
    }
    realfs::realfs_fsetattr(fd, attr)
}

pub(super) fn memfd_close(fd: &mut ffi::fd) -> c_int {
    // The `Memfd` goes with the description.
    realfs::realfs_close(fd)
}

/// `/memfd:<name> (deleted)`, which is what Linux's `/proc/<pid>/fd` says, or
/// the kernel file's own name in its place.
pub(super) fn memfd_getpath(fd: &ffi::fd, buf: &mut [u8]) -> c_int {
    let Some(m) = state(fd) else {
        return ENOENT;
    };
    let mut path = Vec::with_capacity(m.path.len() + 10);
    path.extend_from_slice(&m.path);
    path.extend_from_slice(b" (deleted)");
    ffi::fill_path(buf, &path)
}
