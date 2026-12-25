//! The name a bind mount is at is not the guest's to take away.
//!
//! Everything under a bind mount is translated to the host, the mount's own
//! name included, so `rmdir` of it was an `rmdir` of the embedder's directory.
//! A rename of a directory above it was carried out, and left the mount table
//! naming a path the mount was no longer at: what was read-only there was not
//! asked about at the new one.
//!
//! The answers are Linux's, measured on 7.4 -- but for the rename from above,
//! which Linux allows because the mount goes along. It cannot here, and says
//! `EBUSY` as it does for a mount made with `mount(2)`.
//!
//! Its own test binary: see `mount_registry.rs` for why.

use asbestos_gadgets as _;
use iul as _;

use fs_fake::{fakefs, fakefs_bind_mount, fakefs_bind_unmount};
use guest_errno::c_int_::{EBUSY, EISDIR, ENOENT, ENOTDIR, EROFS};
use std::ffi::{CString, c_int};
use std::path::Path;
use taskview::ffi;

const PWD: ffi::At<'static> = ffi::At::Pwd;
const RENAME_EXCHANGE: u32 = 1 << 1;

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn bind(guest: &str, host: &Path, read_only: bool) {
    let host = host.canonicalize().unwrap();
    // SAFETY: two NUL-terminated paths.
    let r = unsafe { fakefs_bind_mount(c(guest).as_ptr(), c(host.to_str().unwrap()).as_ptr(), read_only) };
    assert_eq!(r, 0, "binding {guest}");
}

fn mkdir(path: &str) {
    assert_eq!(fs_generic::mkdir_at(PWD, &c(path), 0o755), 0, "mkdir {path}");
}

fn rmdir(path: &str) -> c_int {
    fs_generic::generic_rmdirat(PWD, &c(path))
}

fn unlink(path: &str) -> c_int {
    fs_generic::generic_unlinkat(PWD, &c(path))
}

fn rename(a: &str, b: &str) -> c_int {
    fs_generic::generic_renameat(PWD, &c(a), PWD, &c(b), 0)
}

fn rename_flags(a: &str, b: &str, flags: u32) -> c_int {
    fs_generic::generic_renameat(PWD, &c(a), PWD, &c(b), flags)
}

#[test]
fn a_mount_point_stays_and_so_does_what_it_shows() {
    let base = std::env::temp_dir().join(format!("iul-bind-points-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (root, empty, ro, inner, nested, file_host) = (
        base.join("root"),
        base.join("empty"),
        base.join("ro"),
        base.join("inner"),
        base.join("nested"),
        base.join("bound-file"),
    );
    for d in [&root, &empty, &ro.join("in"), &ro.join("sub/in"), &inner, &nested] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(ro.join("doc"), b"original").unwrap();
    std::fs::write(&file_host, b"file-bind").unwrap();
    assert_eq!(fakedb::db::create_at(&c(root.to_str().unwrap())), Ok(()));
    let data = c(root.join("data").to_str().unwrap());
    // SAFETY: `fakefs` is a static table and the path is NUL-terminated.
    assert_eq!(unsafe { kernel_boot::mount_root(&fakefs, data.as_ptr()) }, 0);
    assert_eq!(kernel_boot::become_first_process(), 0);
    mkdir("/mnt");
    mkdir("/mnt/empty");
    mkdir("/dir");
    bind("/mnt/empty", &empty, false);
    bind("/mnt/ro", &ro, true);
    bind("/mnt/ro/in", &inner, false);
    bind("/mnt/ro/sub/in", &nested, false);
    bind("/mnt/file", &file_host, false);

    let mut wrong = Vec::new();
    let mut check = |what: &str, got: c_int, want: c_int| {
        if got != want {
            // Said at once as well: what a wrong answer has done to the tree
            // may end the test before its last line.
            eprintln!("{what}: {got}, wanted {want}");
            wrong.push(format!("{what}: {got}, wanted {want}"));
        }
    };
    check("rmdir of a mount point", rmdir("/mnt/empty"), EBUSY);
    check("and the host's directory", i32::from(empty.is_dir()), 1);
    std::fs::create_dir_all(&empty).unwrap();
    check("rmdir of a read-only one", rmdir("/mnt/ro"), EBUSY);
    check("rmdir of one inside a read-only mount", rmdir("/mnt/ro/in"), EROFS);
    check("unlink of a mount point", unlink("/mnt/empty"), EISDIR);
    check("unlink of a mount point inside read-only mount", unlink("/mnt/ro/in"), EROFS);
    check("unlink of a file mount point", unlink("/mnt/file"), EBUSY);
    check("rmdir of a file mount point", rmdir("/mnt/file"), ENOTDIR);
    check("rename of a file mount point", rename("/mnt/file", "/mnt/file2"), EBUSY);
    check("rename of a mount point", rename("/mnt/empty", "/mnt/other"), EBUSY);
    check("rename onto a mount point", rename("/dir", "/mnt/empty"), EBUSY);
    check("rename of the directory above", rename("/mnt", "/moved"), EBUSY);
    check("rename exchange with mount point", rename_flags("/dir", "/mnt/empty", RENAME_EXCHANGE), EBUSY);
    check("rename exchange with directory above mount", rename_flags("/dir", "/mnt", RENAME_EXCHANGE), EBUSY);
    check("rename dir holding nested mount inside ro mount", rename("/mnt/ro/sub", "/mnt/ro/sub2"), EROFS);
    // Where that left a read-only file, if it was carried out.
    let through = fs_generic::generic_openat(PWD, c"/moved/ro/doc", ffi::O_WRONLY_ as c_int, 0);
    check("a read-only file through a new name", i32::from(through.is_ok()), 0);
    drop(through);

    // Case-folding volumes (default macOS/iOS APFS): uppercase spelling cannot
    // delete or overwrite a bind mount's graft symlink or move its parent.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let case_insensitive = unsafe {
        libc::pathconf(c(root.to_str().unwrap()).as_ptr(), libc::_PC_CASE_SENSITIVE) == 0
    };
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let case_insensitive = false;
    if case_insensitive {
        check("unlink uppercase mount point", unlink("/mnt/EMPTY"), EISDIR);
        check("rmdir uppercase mount point", rmdir("/mnt/EMPTY"), EBUSY);
        check("rename onto uppercase mount point", rename("/dir", "/mnt/EMPTY"), EBUSY);
        check("rename uppercase parent above mount", rename("/MNT", "/moved"), ENOENT);
        check("graft symlink survived uppercase attacks", i32::from(empty.is_dir()), 1);
    }

    // A second fakefs (such as /dev/shm) must not be blocked by the root's
    // bind mounts when creating/removing identically named directories.
    let second = base.join("second");
    std::fs::create_dir_all(second.join("data")).unwrap();
    assert_eq!(fakedb::db::create_at(&c(second.to_str().unwrap())), Ok(()));
    mkdir("/second");
    assert_eq!(
        fs_mount::mount(fakefs.0, &c(second.join("data").to_str().unwrap()), c"/second", c"", 0),
        Ok(())
    );
    mkdir("/second/mnt");
    check("rmdir /second/mnt is not blocked by root /mnt", rmdir("/second/mnt"), 0);

    // What is under a mount is the guest's as before, and so is the point once
    // the mount is gone.
    mkdir("/mnt/empty/sub");
    check("rmdir under a mount", rmdir("/mnt/empty/sub"), 0);
    check("which is a rmdir on the host", i32::from(empty.join("sub").exists()), 0);
    // SAFETY: a NUL-terminated path.
    check("unmounting", unsafe { fakefs_bind_unmount(c"/mnt/empty".as_ptr()) }, 0);
    check("then the stashed directory is an ordinary one", rmdir("/mnt/empty"), 0);
    check("and the host's directory is still there", i32::from(empty.is_dir()), 1);

    // Embedder translate hook root cannot be removed or renamed away either.
    let hooked = base.join("hooked");
    std::fs::create_dir_all(&hooked).unwrap();
    static HOOK_TARGET: std::sync::OnceLock<CString> = std::sync::OnceLock::new();
    let _ = HOOK_TARGET.set(c(hooked.canonicalize().unwrap().to_str().unwrap()));
    unsafe extern "C" fn hook(
        path: *const std::ffi::c_char,
        _ctx: u64,
        out: *mut std::ffi::c_char,
        out_size: usize,
    ) -> bool {
        let p = unsafe { std::ffi::CStr::from_ptr(path) }.to_bytes();
        let Some(rest) = p.strip_prefix(b"/hooked") else { return false };
        if !rest.is_empty() && !rest.starts_with(b"/") {
            return false;
        }
        let base = HOOK_TARGET.get().unwrap().as_bytes();
        let total = base.len() + rest.len();
        if total + 1 > out_size {
            return false;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(base.as_ptr(), out.cast::<u8>(), base.len());
            std::ptr::copy_nonoverlapping(rest.as_ptr(), out.cast::<u8>().add(base.len()), rest.len());
            *out.cast::<u8>().add(total) = 0;
        }
        true
    }
    fs_fake::fakefs_set_path_translate_hook(Some(hook));
    check("rmdir of a hook mount root", rmdir("/hooked"), EBUSY);
    check("unlink of a hook mount root", unlink("/hooked"), EISDIR);
    check("rename of a hook mount root", rename("/hooked", "/moved_hook"), EBUSY);
    check("hooked host dir survived", i32::from(hooked.is_dir()), 1);
    fs_fake::fakefs_set_path_translate_hook(None);

    let _ = std::fs::remove_dir_all(&base);
    assert!(wrong.is_empty(), "{wrong:#?}");
}
