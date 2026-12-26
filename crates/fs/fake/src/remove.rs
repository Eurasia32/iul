//! Unlink and rmdir operations for fakefs.

use std::ffi::{CStr, OsStr, c_int};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::{
    EBUSY, EISDIR, ENOENT, ENOTDIR, EROFS, ensure_inode, ffi, inspect_bind, is_hook_root,
    mount_db, point_refusal, translate,
};

// ------------------------------------------------------------- removal

/// `unlink` and `rmdir` are the same function with a different host call, and
/// were two copies of it.
///
/// The order matters and is the same in both: the host name goes first and the
/// row second, inside a transaction opened before either. A row removed while
/// the host name is still there is a file the guest cannot see and cannot
/// delete; a host name removed while the row is still there is a row pointing
/// at nothing.
///
/// `mount` is a fakefs: [`mount_db`] panics on anything else.
fn remove(mount: &ffi::mount,
    path: &CStr,
    what: Remove,
) -> c_int {
    let path_c = path;
    // Single-lock snapshot closes the TOCTOU between checking mount-point
    // status and obtaining the translated host path, and runs before the
    // embedder hook so table read-only / mount-point rules are never bypassed.
    let info = inspect_bind(mount, path_c);
    if let Some(e) = point_refusal(&info) {
        if e == EBUSY {
            let is_dir = info
                .host_path
                .as_deref()
                .and_then(|h| std::fs::metadata(Path::new(OsStr::from_bytes(h))).ok())
                .map(|m| m.is_dir())
                .unwrap_or_else(|| {
                    mount_db(mount)
                        .lookup_path(path_c.to_bytes())
                        .is_some_and(|(st, _)| (st.mode & libc::S_IFMT as u32) == libc::S_IFDIR as u32)
                });
            return match what {
                Remove::Unlink if is_dir => EISDIR,
                Remove::Rmdir if !is_dir => ENOTDIR,
                _ => EBUSY,
            };
        }
        return e;
    }
    if info.read_only {
        return EROFS;
    }

    // Embedder hook routes have no meta.db row; still protect a hook mount root
    // from being removed on the host.
    if bindmount::bindmount_has_translate_hook()
        && let Some((host, true)) = translate(mount, path_c)
    {
        if is_hook_root(mount, path_c) {
            let is_dir = Path::new(OsStr::from_bytes(&host)).is_dir();
            return match what {
                Remove::Unlink if is_dir => EISDIR,
                Remove::Rmdir if !is_dir => ENOTDIR,
                _ => EBUSY,
            };
        }
        if let Err(e) = what.host(&host) {
            return e;
        }
        record_unlink(path_c);
        return 0;
    }

    let via_bind = info.host_path.is_some();
    // A path under a bind mount may have no row yet -- the host tree is
    // grafted in rather than copied -- and removing a name with no row would
    // leave the database with nothing to take out.
    if via_bind {
        ensure_inode(mount, path_c);
    }

    let db = mount_db(mount);
    let mut tx = db.write();
    if !tx.sound() {
        tx.rollback();
        return crate::EIO;
    }
    // For non-bind paths, require a meta.db row before touching the host so a
    // case-variant spelling on APFS cannot unlink an untracked graft symlink.
    if !via_bind && tx.path_inode(path_c.to_bytes()) == 0 {
        let sound = tx.sound();
        tx.rollback();
        return if sound { ENOENT } else { crate::EIO };
    }
    let err = match info.host_path.as_deref() {
        Some(host) => what.host(host).err().unwrap_or(0),
        None => what.realfs(mount, path),
    };
    // A row whose host file is gone goes too, or nothing could ever take the name away: a
    // full disk or the app's end came between the two when it was removed.
    if err < 0 && err != ENOENT {
        tx.rollback();
        return err;
    }
    if err == ENOENT {
        let stale = tx.path_stat(path_c.to_bytes());
        if !tx.sound() {
            tx.rollback();
            return crate::EIO;
        }
        let Some((row, ino)) = stale else {
            tx.rollback();
            return err;
        };
        if row.mode & libc::S_IFMT as u32 == libc::S_IFDIR as u32 {
            tx.delete_tree(path_c.to_bytes());
        } else {
            tx.unlink(path_c.to_bytes());
        }
        if tx.commit() && ino != 0 {
            fs_inode::inode_check_orphaned(mount, ino);
        }
        return err;
    }
    let ino = tx.unlink(path_c.to_bytes());
    if !tx.commit() {
        return crate::EIO;
    }
    if via_bind {
        record_unlink(path_c);
    }
    // The last name for this inode may have gone, in which case whatever holds
    // it open is told.
    if ino != 0 {
        fs_inode::inode_check_orphaned(mount, ino);
    }
    0
}

/// Tells the embedder's change ring that this guest path was removed.
fn record_unlink(path: &CStr) {
    fakechange::record_change(path, ffi::FAKEFS_CHANGE_OP_UNLINK as c_int);
}

pub fn fakefs_rs_unlink(mount: &ffi::mount, path: &CStr) -> c_int {
    remove(mount, path, Remove::Unlink)
}

pub fn fakefs_rs_rmdir(mount: &ffi::mount, path: &CStr) -> c_int {
    remove(mount, path, Remove::Rmdir)
}

/// Which of the two removals, at the host and through realfs. Two function
/// pointers until 2026-10-01, one of them `libc::unlink` or `libc::rmdir`
/// called in an `unsafe` block with errno read back afterwards.
#[derive(Clone, Copy)]
enum Remove {
    Unlink,
    Rmdir,
}

impl Remove {
    /// The host name itself, for a bind-mounted path.
    fn host(self, path: &[u8]) -> Result<(), c_int> {
        let r = match self {
            Remove::Unlink => rustix::fs::unlink(path),
            Remove::Rmdir => rustix::fs::rmdir(path),
        };
        r.map_err(|e| kernel_errno::raised(e.raw_os_error()))
    }

    fn realfs(self, mount: &ffi::mount, path: &CStr) -> c_int {
        match self {
            Remove::Unlink => realfs::realfs_unlink(mount, path),
            Remove::Rmdir => realfs::realfs_rmdir(mount, path),
        }
    }
}
