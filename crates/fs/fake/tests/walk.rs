//! What a path walk asks of the names on its way is answered by `meta.db`, and by the host
//! only where the host has a say.
//!
//! A path of six names was six `fstatat`s for the mode of each, and `meta.db` has that. It
//! is what the host's part of a `find` and a `tar` was mostly made of. And a name that is
//! looked up in a directory was one `fcntl` for what the directory is called.
//!
//! Its own test binary: see `mount_registry.rs` for why.

use asbestos_gadgets as _;
use iul as _;

use fs_fake::{fakefs, fakefs_bind_mount, fakefs_bind_unmount, fakefs_rs_mount_db};
use guest_errno::c_int_::ENOENT;
use std::ffi::{CStr, CString, c_int};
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
    let db = fakefs_rs_mount_db(&mount).expect("the root is a fakefs");
    let walk = |p: &CStr| fakefs.0.stat_on_the_way(&mount, p).expect("it can say");
    let stat = |p: &CStr| fakefs.0.stat(&mount, p).expect("it can say");
    let of = |s: ffi::statbuf| (s.mode, s.uid, s.gid);

    assert_eq!(fs_generic::mkdir_at(PWD, c"/d", 0o711), 0);
    assert_eq!(fakefs.0.setattr(&mount, c"/d", ffi::Attr::Owner(ffi::Owner { uid: Some(1000), gid: None, mode: None })), 0);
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

    // Such a name is free: what makes one is told that it is there only if it is.
    assert_eq!(fs_generic::mkdir_at(PWD, c"/d", 0o700), 0);
    assert_eq!(stat(c"/d").map(|s| s.mode), Ok(ffi::S_IFDIR | 0o700));
    // Replacing a missing directory clears any stale subtree rows under it.
    assert_eq!(fs_generic::mkdir_at(PWD, c"/d/sub", 0o700), 0);
    std::fs::remove_dir_all(root.join("data/d")).unwrap();
    assert_eq!(fs_generic::mkdir_at(PWD, c"/d", 0o755), 0);
    assert_eq!(walk(c"/d/sub").err(), Some(ENOENT));
    let create = (ffi::O_CREAT_ | ffi::O_WRONLY_) as c_int;
    // Direct O_CREAT over a missing symlink replaces the stale row without ELOOP.
    assert_eq!(fs_generic::symlink_at(c"d", PWD, c"/stale_link"), 0);
    std::fs::remove_file(root.join("data/stale_link")).unwrap();
    drop(fs_generic::generic_openat(PWD, c"/stale_link", create, 0o600).unwrap_or_else(|e| panic!("{}", e.as_c_int())));
    assert_eq!(stat(c"/stale_link").map(|s| s.mode), Ok(ffi::S_IFREG | 0o600));
    std::fs::remove_file(root.join("data/l")).unwrap();
    // And what removes one takes away what is left of it.
    assert!(db.lookup_path(b"/l").is_some());
    assert_eq!(fs_generic::generic_unlinkat(PWD, c"/l"), ENOENT);
    assert!(db.lookup_path(b"/l").is_none());
    drop(fs_generic::generic_openat(PWD, c"/l", create, 0o600).unwrap_or_else(|e| panic!("{}", e.as_c_int())));

    // And what a directory that is open is called, for as long as it is.
    let called = |fd: &ffi::fd| {
        let mut buf = [0u8; 256];
        assert_eq!(fs_generic::generic_getpath(fd, &mut buf), 0);
        String::from_utf8(ffi::path_bytes(&buf).to_vec()).unwrap()
    };
    let open = |p: &CStr| fs_generic::generic_openat(PWD, p, ffi::O_RDONLY_ as c_int, 0).unwrap_or_else(|e| panic!("{p:?}: {}", e.as_c_int()));
    assert_eq!(fs_generic::mkdir_at(PWD, c"/up", 0o755), 0);
    assert_eq!(fs_generic::mkdir_at(PWD, c"/up/in", 0o755), 0);
    let (top, up, inner) = (open(c"/"), open(c"/up"), open(c"/up/in"));
    std::fs::rename(root.join("data/up"), base.join("up")).unwrap();
    assert_eq!((called(&top), called(&up), called(&inner)), ("/".into(), "/up".into(), "/up/in".into()));
    std::fs::rename(base.join("up"), root.join("data/up")).unwrap();
    assert_eq!(fs_generic::generic_renameat(PWD, c"/up", PWD, c"/moved", 0), 0);
    assert_eq!((called(&up), called(&inner)), ("/moved".into(), "/moved/in".into()));
    // Another at the old name is another.
    assert_eq!(fs_generic::mkdir_at(PWD, c"/up", 0o755), 0);
    assert_eq!((called(&up), called(&open(c"/up"))), ("/moved".into(), "/up".into()));

    // What is under a bind mount comes and goes without `meta.db` hearing of it.
    assert_eq!(fs_generic::mkdir_at(PWD, c"/m", 0o755), 0);
    let host = c(bound.canonicalize().unwrap().to_str().unwrap());
    // SAFETY: two NUL-terminated paths.
    assert_eq!(unsafe { fakefs_bind_mount(c"/m".as_ptr(), host.as_ptr(), false) }, 0);
    assert!(walk(c"/m/in").is_ok());
    let jail = open(c"/m");
    std::fs::remove_dir(bound.join("in")).unwrap();
    assert_eq!(walk(c"/m/in").err(), Some(ENOENT));

    // A task whose root is there has no place to be while the mount is gone, and has its
    // root again when it is back.
    let root_of = |fs: &fsinfo::FsInfo| {
        let mut buf = [0u8; 256];
        assert_eq!(fs_generic::normalize::root_path_of(&fs.bases(), &mut buf), 0);
        (String::from_utf8(ffi::path_bytes(&buf).to_vec()).unwrap(), fs.bases().root_is_top)
    };
    let of_task = |f: &dyn Fn(&fsinfo::FsInfo) -> (String, bool)| taskview::with_current_fs(f).unwrap();
    assert_eq!(of_task(&root_of), ("/".into(), true));
    taskview::with_current_fs(|fs| fs.chroot(jail)).unwrap();
    assert_eq!(of_task(&root_of), ("/m".into(), false));
    // SAFETY: NUL-terminated paths.
    assert_eq!(unsafe { fakefs_bind_unmount(c"/m".as_ptr()) }, 0);
    assert!(!of_task(&root_of).1);
    assert_eq!(unsafe { fakefs_bind_mount(c"/m".as_ptr(), host.as_ptr(), false) }, 0);
    assert_eq!(of_task(&root_of), ("/m".into(), false));

    let _ = std::fs::remove_dir_all(&base);
}
