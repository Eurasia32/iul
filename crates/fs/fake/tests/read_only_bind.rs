//! A bind mount is a mount: read-only means every change, and a hard link does
//! not cross its edge.
//!
//! A guest runs as root and bypasses the mode bits, so `read_only` holds only
//! where an operation asks about it. `link` asked about the destination alone,
//! so a file under a read-only mount could be given a second name outside it
//! and written through that; `utimensat` and the two extended-attribute calls
//! did not ask at all. Linux answers `EXDEV` for the first -- two mounts, even
//! of one filesystem -- and `EROFS` for the others.
//!
//! Its own test binary: see `mount_registry.rs` for why.

use asbestos_gadgets as _;
use iul as _;

use fs_fake::{fakefs, fakefs_bind_mount};
use guest_errno::c_int_::{EROFS, EXDEV};
use std::ffi::{CString, c_int};
use std::path::Path;
use taskview::ffi;

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn bind(guest: &str, host: &Path, read_only: bool) {
    let host = host.canonicalize().unwrap();
    // SAFETY: two NUL-terminated paths.
    let r = unsafe { fakefs_bind_mount(c(guest).as_ptr(), c(host.to_str().unwrap()).as_ptr(), read_only) };
    assert_eq!(r, 0, "binding {guest}");
}

const PWD: ffi::At<'static> = ffi::At::Pwd;

fn link(a: &str, b: &str) -> c_int {
    fs_generic::generic_linkat(PWD, &c(a), PWD, &c(b), false)
}

fn rename(a: &str, b: &str) -> c_int {
    fs_generic::generic_renameat(PWD, &c(a), PWD, &c(b), 0)
}

fn utime(path: &str, sec: i64) -> c_int {
    let t = ffi::timespec { tv_sec: sec, tv_nsec: 0 };
    fs_generic::generic_utime(PWD, &c(path), t, t, true)
}

fn setxattr(path: &str) -> isize {
    fs_generic::generic_xattr(PWD, &c(path), ffi::XattrCall::Set { name: c"user.iul", value: b"1", flags: 0 }, true)
}

fn open(path: &str, flags: u32) -> fs_fdobj::Owned {
    fs_generic::generic_openat(PWD, &c(path), flags as c_int, 0o644)
        .unwrap_or_else(|e| panic!("open {path}: {}", e.as_c_int()))
}

#[test]
fn a_read_only_bind_mount_refuses_every_change() {
    let base = std::env::temp_dir().join(format!("iul-ro-bind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (root, ro, rw) = (base.join("root"), base.join("ro"), base.join("rw"));
    for d in [&root, &ro, &rw] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(ro.join("doc"), b"original").unwrap();
    std::fs::write(rw.join("doc"), b"writable").unwrap();
    assert_eq!(fakedb::db::create_at(&c(root.to_str().unwrap())), Ok(()));
    let data = c(root.join("data").to_str().unwrap());
    // SAFETY: `fakefs` is a static table and the path is NUL-terminated.
    assert_eq!(unsafe { kernel_boot::mount_root(&fakefs, data.as_ptr()) }, 0);
    assert_eq!(kernel_boot::become_first_process(), 0);
    bind("/ro", &ro, true);
    bind("/rw", &rw, false);
    fs_generic::mkdir_at(PWD, c"/tmp", 0o755);

    let before = std::fs::metadata(ro.join("doc")).unwrap().modified().unwrap();

    // A second name for the file, outside the mount that says it may not be
    // written: into the fakefs, and into a writable bind mount.
    assert_eq!(link("/ro/doc", "/tmp/out"), EXDEV);
    assert_eq!(link("/ro/doc", "/rw/out"), EXDEV);
    assert!(!root.join("data/tmp/out").exists() && !rw.join("out").exists());
    // In the other direction it is the destination that is read-only, and
    // between writable ones it is still two mounts.
    assert_eq!(link("/rw/doc", "/ro/in"), EROFS);
    assert_eq!(link("/rw/doc", "/tmp/out"), EXDEV);
    assert_eq!(rename("/rw/doc", "/tmp/out"), EXDEV);
    // Within one mount a link is a link.
    assert_eq!(link("/rw/doc", "/rw/again"), 0);
    assert_eq!(std::fs::read(rw.join("again")).unwrap(), b"writable");

    // What a file has besides its bytes, by path.
    assert_eq!(utime("/ro/doc", 1), EROFS);
    assert_eq!(setxattr("/ro/doc"), EROFS as isize);
    let remove = ffi::XattrCall::Remove { name: c"user.iul" };
    assert_eq!(fs_generic::generic_xattr(PWD, c"/ro/doc", remove, true), EROFS as isize);

    // And through a descriptor, which opening the file to read is enough for.
    let fd = open("/ro/doc", ffi::O_RDONLY_);
    let set = ffi::XattrCall::Set { name: c"user.iul", value: b"1", flags: 0 };
    assert_eq!(fs_generic::generic_fxattr(&fd, set), EROFS as isize);
    let fs = fd.mount().and_then(|m| m.fs).expect("a fakefs file has a mount");
    assert_eq!(fs.fsetattr(&fd, ffi::Attr::Mode(0o600)), EROFS);
    assert_eq!(fs.futime(&fd, None, None, true), Some(EROFS));
    drop(fd);

    // Non-UTF-8 paths under a read-only bind mount must not fail open.
    let non_utf8 = CString::new(b"/ro/\xff".to_vec()).unwrap();
    let err = fs_generic::generic_openat(
        PWD,
        &non_utf8,
        (ffi::O_CREAT_ | ffi::O_RDWR_) as c_int,
        0o644,
    )
    .err()
    .map(|e| e.as_c_int());
    assert_eq!(err, Some(EROFS));

    // Case-folding volumes (default macOS/iOS APFS): uppercase spelling must
    // still hit the read-only bind mount and nested read-only mount.
    let nested_ro = base.join("nested_ro");
    std::fs::create_dir_all(&nested_ro).unwrap();
    std::fs::write(nested_ro.join("inner"), b"locked").unwrap();
    bind("/rw/ro_sub", &nested_ro, true);
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let case_insensitive = unsafe {
        libc::pathconf(c(root.to_str().unwrap()).as_ptr(), libc::_PC_CASE_SENSITIVE) == 0
    };
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let case_insensitive = false;
    if case_insensitive {
        let ro_open = fs_generic::generic_openat(
            PWD,
            c"/RO/doc",
            (ffi::O_RDWR_ | ffi::O_CREAT_) as c_int,
            0o644,
        )
        .err()
        .map(|e| e.as_c_int());
        assert_eq!(ro_open, Some(EROFS));
        assert_eq!(setxattr("/RO/doc"), EROFS as isize);
        assert_eq!(fs_generic::generic_unlinkat(PWD, c"/RO/doc"), EROFS);
        let nested_open = fs_generic::generic_openat(
            PWD,
            c"/rw/RO_SUB/inner",
            ffi::O_RDWR_ as c_int,
            0o644,
        )
        .err()
        .map(|e| e.as_c_int());
        assert_eq!(nested_open, Some(EROFS));
        assert_eq!(link("/rw/RO_SUB/inner", "/rw/pwn"), EXDEV);
    }

    // Mounting a second fakefs (like /dev/shm) must neither clear the root's
    // bind mounts nor expose the root's /ro under /second/ro.
    let second = base.join("second");
    std::fs::create_dir_all(second.join("data")).unwrap();
    assert_eq!(fakedb::db::create_at(&c(second.to_str().unwrap())), Ok(()));
    fs_generic::mkdir_at(PWD, c"/second", 0o755);
    assert_eq!(
        fs_mount::mount(fakefs.0, &c(second.join("data").to_str().unwrap()), c"/second", c"", 0),
        Ok(())
    );
    // Root's /ro is still enforced.
    assert_eq!(utime("/ro/doc", 1), EROFS);
    // /second/ro does not alias root's /ro bind mount.
    assert_eq!(fs_generic::mkdir_at(PWD, c"/second/ro", 0o755), 0);
    let second_fd = open("/second/ro/own", ffi::O_CREAT_ | ffi::O_RDWR_);
    drop(second_fd);
    assert!(!ro.join("own").exists());

    assert_eq!(std::fs::read(ro.join("doc")).unwrap(), b"original");
    assert_eq!(std::fs::metadata(ro.join("doc")).unwrap().modified().unwrap(), before);
    assert_eq!(std::fs::read_dir(&ro).unwrap().count(), 1);

    // Reading an attribute is not a change, and neither is any of it under the
    // writable one.
    let mut out = [0u8; 8];
    let get = ffi::XattrCall::Get { name: c"user.iul", out: &mut out };
    assert_ne!(fs_generic::generic_xattr(PWD, c"/ro/doc", get, true), EROFS as isize);
    assert_eq!(utime("/rw/doc", 1), 0);
    assert_eq!(setxattr("/rw/doc"), 0);
    let fd = open("/rw/doc", ffi::O_RDONLY_);
    let set = ffi::XattrCall::Set { name: c"user.iul", value: b"2", flags: 0 };
    assert_eq!(fs_generic::generic_fxattr(&fd, set), 0);
    assert_eq!(fs.fsetattr(&fd, ffi::Attr::Mode(0o600)), 0);
    drop(fd);

    let _ = std::fs::remove_dir_all(&base);
}
