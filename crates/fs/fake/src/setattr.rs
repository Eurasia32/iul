//! Metadata mutation for fakefs files and descriptors.

use std::ffi::{CStr, c_int};
use std::os::unix::ffi::OsStrExt;

use crate::{
    EIO, ENOENT, EROFS, ensure_inode, ffi, is_under_bind_mount,
    fd_db, is_under_readonly_bind_mount, mount_db, opened_read_only, translate,
};

// ----------------------------------------------------------------- setattr

/// What this attribute changes, applied to a `meta.db` row.
///
/// `attr_size` is not one of them: realfs owns the size and `meta.db` stores
/// none. Both callers route it away before reaching here, so arriving is an
/// internal invariant — and it used to be a `die()`, which turned a missed
/// route into an aborted application rather than a size set on the host and
/// recorded nowhere.
fn apply(iul: &mut fakedb::IulStat, attr: ffi::Attr) -> bool {
    match attr {
        ffi::Attr::Owner(to) => {
            iul.uid = to.uid.unwrap_or(iul.uid);
            iul.gid = to.gid.unwrap_or(iul.gid);
            if let Some(mode) = to.mode {
                let fmt = libc::S_IFMT as u32;
                iul.mode = (iul.mode & fmt) | (u32::from(mode) & !fmt);
            }
        }
        ffi::Attr::Mode(mode) => {
            let fmt = libc::S_IFMT as u32;
            iul.mode = (iul.mode & fmt) | (u32::from(mode) & !fmt);
        }
        ffi::Attr::Size(_) => return false,
    }
    true
}

/// Whether the row says already what this attribute would make it say.
///
/// `tar`, `cp -p` and `install` tell every file they have made whose it is, and it is
/// theirs. It was a write transaction that wrote the row as it was.
fn says_so_already(iul: fakedb::IulStat, attr: ffi::Attr) -> bool {
    let mut then = iul;
    apply(&mut then, attr) && then == iul
}

/// What a hook-routed path does instead, and what an `fsetattr` with no row
/// does: apply the change to the host and accept that ownership will not take.
///
/// A `chown` here is a silent success rather than an error. The emulator runs
/// as an ordinary user, so the host refuses it with `EPERM` — and `realfs`
/// swallows that for the same reason, so refusing here would make fakefs the
/// only mount where `chown` fails.
fn host_setattr(attr: ffi::Attr, apply_mode: impl FnOnce(u32) -> c_int) -> c_int {
    match attr {
        ffi::Attr::Mode(mode) => apply_mode(mode.into()),
        ffi::Attr::Owner(ffi::Owner { mode: Some(mode), .. }) => apply_mode(mode.into()),
        _ => 0,
    }
}

/// # Safety
///
/// `mount` is live with a `fakefs` database and `path` is NUL-terminated.
pub fn fakefs_rs_setattr(mount: &ffi::mount,
    path: &CStr,
    attr: ffi::Attr,
) -> c_int {
    let path_c = path;
    if is_under_readonly_bind_mount(mount, path_c) {
        return EROFS;
    }

    // A hook-routed path has no meta.db row, so the change goes to the host.
    if let Some((host, true)) = translate(mount, path_c) {
        let host = std::path::Path::new(std::ffi::OsStr::from_bytes(&host));
        if let ffi::Attr::Size(size) = attr {
            // `truncate(2)` by path rather than an open and `set_len`: opening
            // a FIFO for writing waits for a reader, and truncating one is an
            // answer, not a wait.
            let Ok(c) = std::ffi::CString::new(host.as_os_str().as_bytes()) else {
                return ENOENT;
            };
            return realfs::host_truncate_path(&c, size);
        }
        return host_setattr(attr, |mode| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(host, std::fs::Permissions::from_mode(mode))
                .map_or_else(crate::io_err, |()| 0)
        });
    }

    // realfs owns the size.
    if let ffi::Attr::Size(_) = attr {
        return realfs::realfs_setattr(mount, path, attr);
    }

    let db = mount_db(mount);
    if let Some(err) = write_row(db, path_c, attr) {
        return err;
    }
    // No row. A path under a bind mount gets one made and the change applied
    // to it; anything else does not exist.
    if !is_under_bind_mount(mount, path_c) {
        return ENOENT;
    }
    if ensure_inode(mount, path_c) == 0 {
        return ENOENT;
    }
    write_row(db, path_c, attr).unwrap_or(ENOENT)
}

/// One write transaction around the read-modify-write. `None` when there is no
/// row for the path.
///
/// **One transaction, with the read inside it.** This read the row in one
/// transaction, committed, and opened a second to write it back — so two
/// threads changing the same inode both read the old struct and the second
/// overwrote the first's field. It was split because writing inside a *read*
/// transaction leaves the update to an implicit upgrade that can sit BUSY
/// against another writer; `write()` is `begin immediate`, which takes the
/// write lock up front, so there is no upgrade to wait for.
fn write_row(db: &fakedb::Db, path: &CStr, attr: ffi::Attr) -> Option<c_int> {
    if db.path_stat_now(path.to_bytes()).is_some_and(|(iul, _)| says_so_already(iul, attr)) {
        return Some(0);
    }
    let mut tx = db.write();
    if !tx.sound() {
        tx.rollback();
        return Some(EIO);
    }
    let (mut iul, inode) = match tx.path_stat(path.to_bytes()) {
        Some(pair) => pair,
        None => {
            let sound = tx.sound();
            tx.rollback();
            return if sound { None } else { Some(EIO) };
        }
    };
    apply(&mut iul, attr);
    tx.inode_write_stat(inode, &iul);
    // EIO rather than 0: the update went back, so the mode the caller asked
    // for is not the mode the file has, and a chmod that reports success and
    // changed nothing is worse than one that fails.
    Some(if tx.commit() { 0 } else { EIO })
}

/// Panics on a descriptor whose mount is not a fakefs, which only a table
/// wired to the wrong filesystem can hand it.
pub fn fakefs_rs_fsetattr(fd: &ffi::fd, attr: ffi::Attr) -> c_int {
    // The read-only check belongs here too, not only in setattr: this path took
    // the descriptor's word for it and handed attr_size straight to realfs, so
    // an ftruncate through a descriptor opened before the mount was marked
    // read-only went through.
    if opened_read_only(fd) {
        return EROFS;
    }
    if let ffi::Attr::Size(_) = attr {
        return realfs::realfs_fsetattr(fd, attr);
    }

    let (db, inode) = (fd_db(fd), fd.fake_inode);
    if db.inode_stat_now(inode).is_some_and(|iul| says_so_already(iul, attr)) {
        return 0;
    }
    let mut tx = db.write();
    if !tx.sound() {
        tx.rollback();
        return EIO;
    }
    let Some(mut iul) = tx.inode_stat(inode) else {
        let sound = tx.sound();
        tx.rollback();
        if !sound {
            return EIO;
        }
        // No row: this descriptor was opened on a hook-routed path, whose
        // inode is the host's and is never stored. The change goes to the
        // host descriptor.
        return host_setattr(attr, |mode| {
            let Some(host) = fd.host() else {
                return EIO;
            };
            rustix::fs::fchmod(host, rustix::fs::Mode::from_raw_mode(mode as libc::mode_t))
                .map_or_else(crate::rx_err, |()| 0)
        });
    };
    apply(&mut iul, attr);
    tx.inode_write_stat(inode, &iul);
    // Checked, as setattr's is. This one was missed: an fchmod through a
    // descriptor whose transaction went back reported success and left the
    // mode where it was.
    if tx.commit() { 0 } else { EIO }
}
