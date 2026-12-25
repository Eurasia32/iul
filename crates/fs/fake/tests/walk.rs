//! What a path walk asks of the names on its way is answered by `meta.db`, and by the host
//! only where the host has a say.
//!
//! A path of six names was six `fstatat`s for the mode of each, and `meta.db` has that. It
//! is what the host's part of a `find` and a `tar` was mostly made of.
//!
//! Its own test binary: see `mount_registry.rs` for why.

use asbestos_gadgets as _;
use iul as _;

use fs_fake::{fakefs, fakefs_bind_mount};
use guest_errno::c_int_::ENOENT;
use std::ffi::{CStr, CString};
use taskview::ffi;

const PWD: ffi::At<'static> = ffi::At::Pwd;

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

#[test]
fn a_walk_asks_the_host_only_about_what_is_the_hosts() {
    let base = std::env::temp_dir().join(format!("iul-walk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (root, bound) = (base.join("root"), base.join("bound"));
    for d in [&root, &bound.join("in")] {
        std::fs::create_dir_all(d).unwrap();
    }
    assert_eq!(fakedb::db::create_at(&c(root.to_str().unwrap())), Ok(()));
    // SAFETY: `fakefs` is a static table and the path is NUL-terminated.
    assert_eq!(unsafe { kernel_boot::mount_root(&fakefs, c(root.join("data").to_str().unwrap()).as_ptr()) }, 0);
    assert_eq!(kernel_boot::become_first_process(), 0);

    let mount = fs_mounttable::mount_find(c"/");
    let walk = |p: &CStr| fakefs.0.stat_on_the_way(&mount, p).expect("it can say");
    let stat = |p: &CStr| fakefs.0.stat(&mount, p).expect("it can say");
    let of = |s: ffi::statbuf| (s.mode, s.uid, s.gid);

    assert_eq!(fs_generic::mkdir_at(PWD, c"/d", 0o711), 0);
    assert_eq!(fakefs.0.setattr(&mount, c"/d", ffi::Attr::Uid(1000)), 0);
    assert_eq!(fs_generic::symlink_at(c"d", PWD, c"/l"), 0);
    for path in [c"", c"/d", c"/l"] {
        assert_eq!(walk(path).map(of), stat(path).map(of), "{path:?}");
    }
    assert_eq!(walk(c"/d").map(of), Ok((ffi::S_IFDIR | 0o711, 1000, 0)));
    assert_eq!(walk(c"/d/none").err(), Some(ENOENT));

    // With the host's directory out of the way, only what asks the host notices.
    std::fs::rename(root.join("data/d"), base.join("away")).unwrap();
    assert_eq!(stat(c"/d").err(), Some(ENOENT));
    assert_eq!(walk(c"/d").map(of), Ok((ffi::S_IFDIR | 0o711, 1000, 0)));

    // What is under a bind mount comes and goes without `meta.db` hearing of it.
    assert_eq!(fs_generic::mkdir_at(PWD, c"/m", 0o755), 0);
    let host = c(bound.canonicalize().unwrap().to_str().unwrap());
    // SAFETY: two NUL-terminated paths.
    assert_eq!(unsafe { fakefs_bind_mount(c"/m".as_ptr(), host.as_ptr(), false) }, 0);
    assert!(walk(c"/m/in").is_ok());
    std::fs::remove_dir(bound.join("in")).unwrap();
    assert_eq!(walk(c"/m/in").err(), Some(ENOENT));

    let _ = std::fs::remove_dir_all(&base);
}
