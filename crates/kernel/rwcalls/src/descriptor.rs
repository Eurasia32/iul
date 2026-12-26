//! Descriptor operation dispatch and positional I/O fallbacks.

use super::*;

// ---------------------------------------------------------------------------
// The descriptor-level operations
// ---------------------------------------------------------------------------

/// One read through the descriptor's own operation.
///
/// A filesystem may implement `read`, or only `pread` — in which case the file
/// position is applied here and advanced afterwards.
pub(crate) fn fd_read(fd: &Fd, buf: &mut [u8]) -> i64 {
    if !opened_for(fd, false) {
        return guest_errno::i64_::EBADF;
    }
    let (ops, caps) = (fd.driver(), fd.caps());
    let res = if caps.read {
        ops.read(fd, buf) as i64
    } else if caps.read_at {
        let off = fd.offset();
        let res = ops.pread(fd, buf, off) as i64;
        if res > 0 && caps.seek {
            ops.lseek(fd, res, ffi::LSEEK_CUR as c_int);
        }
        res
    } else {
        return no_method(fd, false);
    };
    was_read(fd, res)
}

/// What a driver's read answered, once whoever is watching the file has been
/// told: `IN_ACCESS`, which a read at the end is not.
pub(crate) fn was_read(fd: &ffi::fd, res: i64) -> i64 {
    if res > 0 {
        fs_fdobj::watch::fd_touched(fd, inotify::IN_ACCESS);
    }
    res
}

/// What to answer when the descriptor's file has no `read` or `write` method.
///
/// Linux separates two cases and this used to answer `EBADF` for both:
///
/// - not open for it — `f_mode` has no `FMODE_READ`/`FMODE_WRITE` — is `EBADF`;
/// - open for it, but the file has no such method, is `EINVAL`.
///
/// The second is every anonymous descriptor: an epoll set, an inotify instance,
/// a timerfd. `evfd_probe` measures it on the timerfd, where a `write` is
/// `EINVAL` on a real kernel and was `EBADF` here — which sends a caller looking
/// at a descriptor that is perfectly good.
///
/// The **first** is why this reads the access mode rather than answering
/// `EINVAL` unconditionally, which was the first version of this fix. A
/// directory is opened `O_RDONLY` and `crates/fs/devpts` has neither a `write`
/// nor a `pwrite`, so writing to one would have become `EINVAL` where Linux
/// says `EBADF`. A fix whose own blast radius is every descriptor type needs
/// the distinction the kernel it is copying makes.
pub(crate) fn no_method(fd: &Fd, writing: bool) -> i64 {
    if opened_for(fd, writing) {
        guest_errno::i64_::EINVAL
    } else {
        guest_errno::i64_::EBADF
    }
}

/// Whether the guest opened the description to read, or to write: Linux's
/// `FMODE_READ` and `FMODE_WRITE`, which `vfs_read` and `vfs_write` ask before
/// anything else.
///
/// The host was left to ask it of a file until 2026-12-26. A `write` that it then
/// refused had taken the set-id bits off the file first, as a write does: whoever
/// could read a set-user-ID program could make it an ordinary one. And the host's
/// descriptor may be one for more than the guest's (`O_RDONLY | O_TRUNC`).
pub(crate) fn opened_for(fd: &ffi::fd, writing: bool) -> bool {
    if fd.is_path_only() {
        return false;
    }
    match fd.flags() & ffi::O_ACCMODE_ {
        ffi::O_RDWR_ => true,
        ffi::O_WRONLY_ => writing,
        ffi::O_RDONLY_ => !writing,
        _ => false,
    }
}

pub(crate) fn fd_write(fd: &Fd, buf: &[u8]) -> i64 {
    if !opened_for(fd, true) {
        return guest_errno::i64_::EBADF;
    }
    let (ops, caps) = (fd.driver(), fd.caps());
    if let Err(e) = remove_privs(fd, buf) {
        return e;
    }
    let res = if caps.write {
        ops.write(fd, buf) as i64
    } else if caps.write_at {
        let off = fd.offset();
        let res = ops.pwrite(fd, buf, off) as i64;
        if res > 0 && caps.seek {
            ops.lseek(fd, res, ffi::LSEEK_CUR as c_int);
        }
        res
    } else {
        return no_method(fd, true);
    };
    wrote(fd, res)
}

/// What a driver's write answered, once whoever is watching the file has been
/// told: every write goes through here, the positional ones and the copies
/// too, which said nothing until 2026-12-25.
pub(crate) fn wrote(fd: &ffi::fd, res: i64) -> i64 {
    if res > 0 {
        fs_fdobj::watch::fd_touched(fd, inotify::IN_MODIFY);
    }
    res
}

/// Linux's `file_remove_privs`, which a write of nothing does not reach: its
/// `generic_write_checks` returns first. See `crates/fs/generic`'s
/// `killpriv`.
pub(crate) fn remove_privs(fd: &ffi::fd, buf: &[u8]) -> Result<(), i64> {
    match buf.is_empty() {
        true => Ok(()),
        false => match fs_generic::remove_privs(fd) {
            0 => Ok(()),
            e => Err(e as i64),
        },
    }
}

/// Positional I/O on a descriptor whose filesystem may not implement it.
///
/// A file with no `pread` is read by seeking, reading and seeking back, which
/// is what `pread` has always had to do here. What was missing is the case
/// where there is no `lseek` either: an eventfd, a socket, a signalfd, a
/// timerfd and an inotify descriptor all have `read` and neither of the other
/// two, so `sys_pread` called through a null function pointer —
/// `pread(eventfd(0,0), b, 8, 0)` from an unprivileged guest killed the
/// emulator. A descriptor with no position to seek to has no positional read
/// either: the answer is `ESPIPE`.
///
/// The caller holds `fd->lock`. The seek-read-seek sequence is only atomic
/// against another syscall on the same descriptor while it is held.
pub(crate) fn pread_at(fd: &Fd, buf: &mut [u8], off: i64) -> i64 {
    fd_pread_slice(fd, buf, off)
}

// `fd_pread` was exported here for `sendfile`, `splice` and `copy_file_range`
// while those were C; they are this crate's now and call `pread_at`, and
// nothing else ever did. The export and its prototype in `fs/fd.h` went on
// 2026-09-04.
pub(crate) fn fd_pread_slice(fd: &ffi::fd, buf: &mut [u8], off: i64) -> i64 {
    was_read(fd, pread_untold(fd, buf, off))
}

/// The same for a caller that says once itself that the file was read.
pub(crate) fn pread_untold(fd: &ffi::fd, buf: &mut [u8], off: i64) -> i64 {
    if fd.is_path_only() {
        return guest_errno::i64_::EBADF;
    }
    let ops = crate::driver(fd);
    let caps = ops.caps();
    // What has no position is `ESPIPE` whatever non-O_PATH mode it was opened
    // for, as on Linux.
    if !has_position(fd, caps, false) {
        return guest_errno::i64_::ESPIPE;
    }
    if !opened_for(fd, false) {
        return guest_errno::i64_::EBADF;
    }
    if caps.read_at {
        return ops.pread(fd, buf, off) as i64;
    }
    let saved = ops.lseek(fd, 0, ffi::LSEEK_CUR as c_int);
    if saved < 0 {
        return saved;
    }
    let moved = ops.lseek(fd, off, ffi::LSEEK_SET as c_int);
    if moved < 0 {
        return moved;
    }
    let res = ops.read(fd, buf) as i64;
    // Restoring cannot fail: EBADF and ESPIPE are ruled out by the seek that
    // just succeeded, EOVERFLOW does not apply to LSEEK_SET, and `saved` came
    // from the file so it is not negative.
    let back = ops.lseek(fd, saved, ffi::LSEEK_SET as c_int);
    debug_assert!(back >= 0);
    res
}

/// Whether `fd` can be read, or written, at an offset. Pipes, named FIFOs, and
/// sockets never have a seekable position (even when backed by realfs/fakefs
/// whose `Caps::FILE` advertises `seek`).
pub(crate) fn has_position(fd: &ffi::fd, caps: ffi::Caps, writing: bool) -> bool {
    let kind = u32::from(fd.type_) & ffi::S_IFMT;
    if kind == ffi::S_IFIFO || kind == ffi::S_IFSOCK {
        return false;
    }
    if writing { caps.write_at || caps.seek && caps.write } else { caps.read_at || caps.seek && caps.read }
}

pub(crate) fn pwrite_at(fd: &Fd, buf: &[u8], off: i64) -> i64 {
    fd_pwrite_slice(fd, buf, off)
}

/// Positional write through a descriptor whose filesystem may not implement
/// it, for `crates/kernel/fdattr`'s `fallocate` zero-fill. A Rust call: it was
/// a `#[no_mangle]` export with a prototype in `fs/fd.h` for as long as
/// `fallocate` was C, and kept both for four days after it was not.
///
/// The caller holds `fd->lock`: the seek-write-seek fallback is only atomic
/// against another syscall on the same descriptor while it is held.
pub fn fd_pwrite(fd: &ffi::fd, buf: &[u8], off: i64) -> isize {
    fd_pwrite_slice(fd, buf, off) as isize
}

pub(crate) fn fd_pwrite_slice(fd: &ffi::fd, buf: &[u8], off: i64) -> i64 {
    wrote(fd, pwrite_untold(fd, buf, off))
}

/// [`fd_pwrite_slice`] without emitting `IN_MODIFY`, for transfers that emit
/// `IN_ACCESS` on the source before `IN_MODIFY` on the destination once bytes
/// have actually moved.
pub(crate) fn pwrite_untold(fd: &ffi::fd, buf: &[u8], off: i64) -> i64 {
    if fd.is_path_only() {
        return guest_errno::i64_::EBADF;
    }
    let ops = crate::driver(fd);
    let caps = ops.caps();
    if !has_position(fd, caps, true) {
        return guest_errno::i64_::ESPIPE;
    }
    if !opened_for(fd, true) {
        return guest_errno::i64_::EBADF;
    }
    if let Err(e) = remove_privs(fd, buf) {
        return e;
    }
    if caps.write_at {
        return ops.pwrite(fd, buf, off) as i64;
    }
    let saved = ops.lseek(fd, 0, ffi::LSEEK_CUR as c_int);
    if saved < 0 {
        return saved;
    }
    let moved = ops.lseek(fd, off, ffi::LSEEK_SET as c_int);
    if moved < 0 {
        return moved;
    }
    let res = ops.write(fd, buf) as i64;
    let back = ops.lseek(fd, saved, ffi::LSEEK_SET as c_int);
    debug_assert!(back >= 0);
    res
}
