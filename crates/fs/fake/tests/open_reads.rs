//! Opening a file that is there asks `meta.db` and does not write to it.
//!
//! Every `open` took a write transaction -- `begin immediate`, a lookup and a
//! commit, with the connection locked throughout -- to cover the one that has
//! to make a row. Ending a transaction empties the lookup cache, so an open
//! also cost the next walk of every path its answers, and a program that opens
//! files, which is every program, had no cache.
//!
//! Its own test binary: see `mount_registry.rs` for why.

use asbestos_gadgets as _;
use iul as _;

use fs_fake::{fakefs, fakefs_rs_mount_db};
use std::ffi::{CString, c_int};
use taskview::ffi;

fn open(path: &str, flags: u32) -> Result<fs_fdobj::Owned, c_int> {
    let path = CString::new(path).unwrap();
    fs_generic::generic_openat(ffi::At::Pwd, &path, flags as c_int, 0o600).map_err(|e| e.as_c_int())
}

#[test]
fn opening_a_file_that_is_there_leaves_the_lookup_cache_alone() {
    let base = std::env::temp_dir().join(format!("iul-open-reads-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let c = |s: &std::path::Path| CString::new(s.to_str().unwrap()).unwrap();
    assert_eq!(fakedb::db::create_at(&c(&base)), Ok(()));
    // SAFETY: `fakefs` is a static table and the path is NUL-terminated.
    assert_eq!(unsafe { kernel_boot::mount_root(&fakefs, c(&base.join("data")).as_ptr()) }, 0);
    assert_eq!(kernel_boot::become_first_process(), 0);

    assert_eq!(fs_generic::mkdir_at(ffi::At::Pwd, c"/dir", 0o755), 0);
    drop(open("/dir/file", ffi::O_CREAT_ | ffi::O_RDWR_).expect("made"));
    let mount = fs_mounttable::mount_find(c"/dir/file");
    let db = fakefs_rs_mount_db(&mount).expect("the root is a fakefs");

    let look = |path: &[u8]| db.lookup_path(path).is_some();
    for flags in [
        ffi::O_RDONLY_,
        ffi::O_RDWR_,
        ffi::O_WRONLY_ | ffi::O_APPEND_,
        // The file is there, so there is nothing to make.
        ffi::O_CREAT_ | ffi::O_RDWR_,
    ] {
        assert!(look(b"/dir") && look(b"/dir/file") && !look(b"/absent"));
        let cached = db.cache_len();
        assert!(cached >= 3);
        let fd = open("/dir/file", flags).unwrap_or_else(|e| panic!("flags {flags:#x}: {e}"));
        assert!(db.cache_len() >= cached, "open with {flags:#x} left {} of {cached} answers", db.cache_len());
        drop(fd);
    }

    // The one that writes: a file that was not there gets a row, and what the
    // cache said about it goes.
    assert!(!look(b"/dir/new"));
    drop(open("/dir/new", ffi::O_CREAT_ | ffi::O_RDWR_).expect("made"));
    let (stat, inode) = db.lookup_path(b"/dir/new").expect("its row");
    assert_eq!(stat.mode & 0o7777, 0o600);
    assert_ne!(inode, 0);
    // And a file the host has with no row is still not there to the guest.
    std::fs::write(base.join("data/dir/ghost"), b"").unwrap();
    assert_eq!(open("/dir/ghost", ffi::O_RDONLY_).err(), Some(guest_errno::c_int_::ENOENT));

    let _ = std::fs::remove_dir_all(&base);
}
