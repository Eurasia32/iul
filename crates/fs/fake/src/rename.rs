//! Rename operations for fakefs paths and metadata rows.

use std::ffi::{CStr, c_int};

use crate::{
    EBUSY, EINVAL, EIO, ENOENT, EROFS, EXDEV, fakefs_paths_changed_pub, ffi,
    inspect_bind_pair, is_hook_root, mount_db, point_refusal, translate,
};

// ------------------------------------------------------------------ rename

/// The guest's `RENAME_EXCHANGE`.
const RENAME_EXCHANGE: u32 = 1 << 1;

/// # Safety
///
/// `mount` is live with a `fakefs` database; both paths are NUL-terminated.
pub fn fakefs_rs_rename(mount: &ffi::mount,
    src: &CStr,
    dst: &CStr,
    flags: u32,
) -> c_int {
    // RENAME_EXCHANGE was EINVAL here until 2026-11-11 -- Linux's answer for a
    // flag a filesystem does not implement, and true of fakefs alone: realfs
    // and tmpfs swap, so `fsat_probe` answered 0 on `-r` and EINVAL on `-f`.
    //
    // The metadata is a table of path blobs and a rename is a *prefix
    // substitution* over it, so an exchange is three of them through a
    // temporary prefix inside the write transaction (`Tx::exchange`). The two
    // conditions that made it worth refusing are both answered: the temporary
    // prefix starts with a NUL, which no guest path holds, and neither path
    // may be under the other -- refused here, before any row moves, with the
    // EINVAL Linux gives that exchange.
    let exchange = flags & RENAME_EXCHANGE != 0;
    if exchange
        && (fakedb::is_under(src.to_bytes(), dst.to_bytes()) || fakedb::is_under(dst.to_bytes(), src.to_bytes()))
    {
        return EINVAL;
    }

    let (src_c, dst_c) = (src, dst);
    // RENAME_NOREPLACE goes to the host, whose own atomic create-if-absent is
    // the one that runs. The guest's flags and Darwin's use the same names for
    // different numbers, which is why the translation is realfs's and not
    // written out again here.
    let Some(host_flags) = realfs::rename_flags(flags) else {
        return EINVAL;
    };
    // Both are absolute host paths, so the directory they are relative to is
    // never read.
    let host_rename = |a: &[u8], b: &[u8]| -> c_int {
        use rustix::fs::{CWD, renameat, renameat_with};
        let r = if host_flags.is_empty() {
            renameat(CWD, a, CWD, b)
        } else {
            renameat_with(CWD, a, CWD, b, host_flags)
        };
        r.map_or_else(crate::rx_err, |()| 0)
    };

    // Single-lock snapshot of both endpoints avoids TOCTOU between mount-point
    // checks and host paths, and runs before the embedder hook so table
    // read-only / mount-point / holds_point rules are never bypassed.
    // Order matches Linux: mount-point refusal (EROFS if parent mount is RO,
    // else EBUSY) before EXDEV, and EROFS on a read-only mount before EBUSY for
    // a directory holding a nested mount.
    let (src_info, dst_info, same_mount) = inspect_bind_pair(mount, src_c, dst_c);
    if let Some(e) = point_refusal(&src_info).or_else(|| point_refusal(&dst_info)) {
        return e;
    }
    if src_info.read_only || dst_info.read_only {
        return EROFS;
    }
    // Nor a directory with a mount below it. On Linux the mount goes along; the
    // table here names its point by path, so what was read-only under the old
    // name would not be under the new one. `EBUSY`, as `generic_renameat` says
    // for a mount in the mount table.
    if src_info.holds_point || (exchange && dst_info.holds_point) {
        return EBUSY;
    }

    // Embedder hook routes have no meta.db rows; reject moves of a hook mount
    // root itself (EBUSY) before cross-boundary EXDEV.
    if bindmount::bindmount_has_translate_hook() {
        let (src_h, dst_h) = (translate(mount, src_c), translate(mount, dst_c));
        let is_h = |r: &Option<(Vec<u8>, bool)>| matches!(r, Some((_, true)));
        if is_h(&src_h) || is_h(&dst_h) {
            if (is_h(&src_h) && is_hook_root(mount, src_c))
                || (is_h(&dst_h) && is_hook_root(mount, dst_c))
            {
                return EBUSY;
            }
            if is_h(&src_h) != is_h(&dst_h) {
                return EXDEV;
            }
            fakefs_paths_changed_pub();
            let (Some((a, true)), Some((b, true))) = (&src_h, &dst_h) else {
                unreachable!();
            };
            let err = host_rename(a, b);
            if err < 0 {
                return err;
            }
            record_rename(dst_c);
            return 0;
        }
    }

    if !same_mount {
        return EXDEV;
    }

    // A rename moves guest paths, including those of directories somebody has
    // open, so the cached directory paths are stale from here on. Bumped
    // before the work rather than after: a reader that races this is entitled
    // to either answer, but not to one from before the bump that it caches
    // afterwards.
    fakefs_paths_changed_pub();

    let db = mount_db(mount);
    let mut tx = db.write();
    if !tx.sound() {
        tx.rollback();
        return EIO;
    }
    let via_bind = src_info.host_path.is_some();
    // Two names of one file: the host's rename does nothing and answers 0, and
    // moving the row all the same left the source a host file with no row --
    // not there to the guest, and in the way of making it again.
    // `RENAME_NOREPLACE` still fails with `EEXIST` when `dst` exists.
    let inode = tx.path_inode(src_c.to_bytes());
    if !tx.sound() {
        tx.rollback();
        return EIO;
    }
    if !via_bind && inode == 0 {
        tx.rollback();
        return ENOENT;
    }
    let over = tx.path_inode(dst_c.to_bytes());
    if !tx.sound() {
        tx.rollback();
        return EIO;
    }
    if inode != 0 && inode == over {
        tx.rollback();
        if flags & ffi::RENAME_NOREPLACE_ != 0 {
            return guest_errno::c_int_::EEXIST;
        }
        return 0;
    }
    let written = if exchange {
        tx.exchange(src_c.to_bytes(), dst_c.to_bytes())
    } else {
        tx.rename(src_c.to_bytes(), dst_c.to_bytes())
    };
    // Before the host's names move, or the file would be at one the guest cannot see.
    if !written {
        tx.rollback();
        return EIO;
    }
    let err = match (src_info.host_path.as_deref(), dst_info.host_path.as_deref()) {
        (Some(a), Some(b)) => host_rename(a, b),
        _ => realfs::realfs_rename(mount, src, dst, flags),
    };
    if err < 0 {
        tx.rollback();
        return err;
    }
    if !tx.commit() {
        // The host's file goes back to where its row still is. What it replaced is gone.
        match (src_info.host_path.as_deref(), dst_info.host_path.as_deref()) {
            (Some(a), Some(b)) => host_rename(b, a),
            _ => realfs::realfs_rename(mount, dst, src, flags),
        };
        return EIO;
    }
    if via_bind {
        record_rename(dst_c);
    }
    // The last name of the file that was there has gone, as an unlink's does.
    if over != 0 && !exchange {
        fs_inode::inode_check_orphaned(mount, over);
    }
    0
}

fn record_rename(path: &CStr) {
    fakechange::record_change(path, ffi::FAKEFS_CHANGE_OP_RENAME as c_int);
}
