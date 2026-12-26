//! Telling a file what it is already writes nothing to `meta.db`, and replacing one
//! leaves nothing of it there.
//!
//! `tar`, `cp -p` and `install` give every file they have made its owner, its group and
//! its mode, which are mostly what it has. Each was a write transaction: the row as it
//! was, appended to the log, with the file locks around it.
//!
//! Its own test binary: see `mount_registry.rs` for why.

use asbestos_gadgets as _;
use iul as _;

use fs_fake::{fakefs, fakefs_rs_mount_db};
use std::ffi::{CString, c_int};
use taskview::ffi;

#[test]
fn an_attribute_a_file_has_is_not_written_again() {
    let base = std::env::temp_dir().join(format!("iul-unchanged-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let c = |s: &std::path::Path| CString::new(s.to_str().unwrap()).unwrap();
    assert_eq!(fakedb::db::create_at(&c(&base)), Ok(()));
    // SAFETY: `fakefs` is a static table and the path is NUL-terminated.
    assert_eq!(unsafe { kernel_boot::mount_root(&fakefs, c(&base.join("data")).as_ptr()) }, 0);
    assert_eq!(kernel_boot::become_first_process(), 0);

    let flags = (ffi::O_CREAT_ | ffi::O_RDWR_) as c_int;
    let fd = fs_generic::generic_openat(ffi::At::Pwd, c"/file", flags, 0o640).unwrap_or_else(|e| panic!("{}", e.as_c_int()));
    let mount = fs_mounttable::mount_find(c"/file");
    let db = fakefs_rs_mount_db(&mount).expect("the root is a fakefs");
    let is = || db.lookup_path(b"/file").expect("its row").0;
    let made = is();
    assert_eq!((made.mode & 0o7777, made.uid, made.gid), (0o640, 0, 0));

    // A transaction that wrote anything is longer than none in the log, which nothing
    // has made SQLite fold into the database yet.
    let log = || std::fs::metadata(base.join("meta.db-wal")).expect("the log").len();
    let writes = |attr: ffi::Attr| {
        let before = log();
        assert_eq!(fakefs.0.setattr(&mount, c"/file", attr), 0);
        let by_path = log();
        assert_eq!(fakefs.0.fsetattr(&fd, attr), 0);
        (by_path != before, log() != by_path)
    };
    let owner = |uid, gid| ffi::Attr::Owner(ffi::Owner { uid, gid, mode: None });
    for same in [owner(Some(0), None), owner(None, Some(0)), owner(Some(0), Some(0)), owner(None, None), ffi::Attr::Mode(0o640)] {
        assert_eq!(writes(same), (false, false));
        assert_eq!(is(), made);
    }
    // And one that is another is written, once.
    assert_eq!(writes(ffi::Attr::Mode(0o600)), (true, false));
    assert_eq!(writes(owner(Some(1000), Some(100))), (true, false));
    assert_eq!((is().mode, is().uid, is().gid), (made.mode & !0o777 | 0o600, 1000, 100));
    assert_eq!(writes(owner(None, Some(7))), (true, false));
    assert_eq!((is().uid, is().gid), (1000, 7), "the one that is not named stays");
    drop(fd);

    // What a file is replaced by is how most programs save one. The row of the one that
    // was there goes when nobody has it open, and not before.
    let make = |path: &std::ffi::CStr| fs_generic::generic_openat(ffi::At::Pwd, path, flags, 0o600).unwrap_or_else(|e| panic!("{}", e.as_c_int()));
    for open in [false, true] {
        let was = db.lookup_inode(b"/file");
        let held = open.then(|| make(c"/file"));
        drop(make(c"/saved"));
        assert_eq!(fakefs.0.rename(&mount, c"/saved", c"/file", 0), 0);
        assert_ne!(db.lookup_inode(b"/file"), was);
        assert_eq!(db.lookup_stat(was).is_some(), open);
        drop(held);
        assert_eq!(db.lookup_stat(was), None);
    }
    let _ = std::fs::remove_dir_all(&base);
}
