//! What changes a file, or where a process is, asks the right permission.
//!
//! - `ftruncate` and `fallocate` through a descriptor opened for reading
//!   changed the file on tmpfs: whoever could read one could empty it.
//! - `open(O_RDONLY | O_TRUNC)` empties the file on Linux, and wants write
//!   permission for it. It did neither.
//! - `chdir` wanted read permission where Linux wants search, and `fchdir`
//!   none.
//!
//! Usage: write_access <directory to work in>. The parts about permission run
//! at uid 1000, and need a mount that keeps owners: realfs shows the host's.

use guest_tests::{Harness, check, cpath, sys};

const FALLOC_KEEP_SIZE: i32 = 1;
const FALLOC_PUNCH_HOLE: i32 = 2;
const FALLOC_ZERO_RANGE: i32 = 0x10;

fn put(path: &str, mode: u32) {
    let _ = std::fs::remove_file(path);
    std::fs::write(path, b"hello").unwrap();
    unsafe { libc::chmod(cpath(path).as_ptr(), mode) };
}

fn text(path: &str) -> String {
    // Its mode may not let us read it.
    let c = cpath(path);
    let mode = stat(path).st_mode;
    unsafe { libc::chmod(c.as_ptr(), 0o600) };
    let got = std::fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_else(|e| e.to_string());
    unsafe { libc::chmod(c.as_ptr(), mode & 0o7777) };
    got
}

fn stat(path: &str) -> libc::stat {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    unsafe { libc::stat(cpath(path).as_ptr(), &mut st) };
    st
}

fn open(path: &str, flags: i32) -> i32 {
    unsafe { libc::open(cpath(path).as_ptr(), flags, 0o644) }
}

/// 0, or the errno.
fn errno_of(r: i32) -> i32 {
    if r < 0 { sys::errno() } else { 0 }
}

/// Opened and closed: 0, or the errno.
fn try_open(path: &str, flags: i32) -> i32 {
    let fd = open(path, flags);
    let e = errno_of(fd);
    if fd >= 0 {
        sys::close(fd);
    }
    e
}

fn t_descriptor(h: &mut Harness, dir: &str) {
    h.group("a descriptor opened for reading");
    let f = format!("{dir}/f");
    for (name, flags, truncate) in [("O_RDONLY", libc::O_RDONLY, libc::EINVAL), ("O_PATH", libc::O_PATH, libc::EBADF)] {
        put(&f, 0o666);
        let fd = open(&f, flags);
        for size in [0, 2, 10] {
            let e = errno_of(unsafe { libc::ftruncate(fd, size) });
            check!(h, e == truncate, "{name}: ftruncate to {size}: {e}");
        }
        for (what, mode, at, len) in [
            ("longer", 0, 0, 100),
            ("within it", 0, 0, 2),
            ("KEEP_SIZE", FALLOC_KEEP_SIZE, 0, 100),
            ("PUNCH_HOLE", FALLOC_KEEP_SIZE | FALLOC_PUNCH_HOLE, 0, 3),
            ("ZERO_RANGE", FALLOC_ZERO_RANGE, 1, 3),
        ] {
            let e = errno_of(unsafe { libc::fallocate(fd, mode, at, len) });
            check!(h, e == libc::EBADF, "{name}: fallocate {what}: {e}");
        }
        // Asked before that.
        let e = errno_of(unsafe { libc::fallocate(fd, 0, 0, 0) });
        check!(h, e == if flags == libc::O_PATH { libc::EBADF } else { libc::EINVAL }, "{name}: of nothing: {e}");
        let got = text(&f);
        check!(h, got == "hello", "{name}: and the file is as it was: {got:?}");
        sys::close(fd);
    }
    // One for writing does.
    let fd = open(&f, libc::O_WRONLY);
    let (t, a) = unsafe { (libc::ftruncate(fd, 3), libc::fallocate(fd, 0, 0, 4)) };
    let got = text(&f);
    check!(h, t == 0 && a == 0 && got == "hel\0", "O_WRONLY: {t} {a} {got:?}");
    sys::close(fd);

    let d = open(dir, libc::O_RDONLY | libc::O_DIRECTORY);
    let e = errno_of(unsafe { libc::fallocate(d, 0, 0, 1) });
    check!(h, e == libc::EBADF, "fallocate of a directory: {e}");
    sys::close(d);
    let mut p = [0i32; 2];
    unsafe { libc::pipe(p.as_mut_ptr()) };
    let e = errno_of(unsafe { libc::fallocate(p[1], 0, 0, 1) });
    check!(h, e == libc::ESPIPE, "of a pipe: {e}");
    let null = open("/dev/null", libc::O_RDWR);
    let e = errno_of(unsafe { libc::fallocate(null, 0, 0, 1) });
    check!(h, e == libc::ENODEV, "of a device: {e}");
    for fd in [p[0], p[1], null] {
        sys::close(fd);
    }
}

/// What a descriptor was opened for comes before everything but a negative offset: before
/// the caller's memory, and before a write takes the set-id bits off the file. Until
/// 2026-12-26 a `write` that was refused had done that, so whoever could read a
/// set-user-ID program could make it an ordinary one.
fn t_mode(h: &mut Harness, dir: &str) {
    h.group("a descriptor that was not opened for it");
    let (a, b) = (format!("{dir}/a"), format!("{dir}/b"));
    put(&a, 0o4755);
    put(&b, 0o644);
    let (ro, wo) = (open(&a, libc::O_RDONLY), open(&b, libc::O_WRONLY));
    let append = open(&b, libc::O_WRONLY | libc::O_APPEND);
    let folder = open(dir, libc::O_RDONLY);
    let mut p = [0i32; 2];
    unsafe { libc::pipe(p.as_mut_ptr()) };
    unsafe { libc::write(p[1], b"piped".as_ptr().cast(), 5) };
    let x = b"x".as_ptr().cast::<libc::c_void>();
    let bad = 8 as *mut libc::c_void;
    let null = std::ptr::null_mut::<libc::c_void>();
    let e = |r: isize| if r < 0 { sys::errno() } else { 0 };
    let one = libc::iovec { iov_base: x.cast_mut(), iov_len: 1 };
    let copy = |i, o, n| e(unsafe { libc::copy_file_range(i, null.cast(), o, null.cast(), n, 0) });
    let splice = |i, o| e(unsafe { libc::splice(i, null.cast(), o, null.cast(), 3, 0) });
    let send = |o, i, n| e(unsafe { libc::sendfile(o, i, null.cast(), n) });
    const EBADF: i32 = libc::EBADF;
    for (what, got, want) in unsafe {
        [
            ("write", e(libc::write(ro, x, 1)), EBADF),
            ("write of nothing", e(libc::write(ro, x, 0)), EBADF),
            ("write from nowhere", e(libc::write(ro, bad, 1)), EBADF),
            ("read into nowhere", e(libc::read(wo, bad, 1)), EBADF),
            ("writev", e(libc::writev(ro, &one, 1)), EBADF),
            ("writev of nothing there", e(libc::writev(ro, bad.cast(), 1)), EBADF),
            ("readv of nothing there", e(libc::readv(wo, bad.cast(), 1)), EBADF),
            ("pwrite", e(libc::pwrite(ro, x, 1, 0)), EBADF),
            ("pwritev", e(libc::pwritev(ro, &one, 1, 0)), EBADF),
            ("pread", e(libc::pread(wo, bad, 1, 0)), EBADF),
            ("pread of a pipe's write end", e(libc::pread(p[1], bad, 1, 0)), libc::ESPIPE),
            ("pwrite of a pipe's read end", e(libc::pwrite(p[0], x, 1, 0)), libc::ESPIPE),
            ("pread before the start", e(libc::pread(wo, bad, 1, -1)), libc::EINVAL),
            ("preadv before the start", e(libc::preadv(wo, bad.cast(), 1, -5)), libc::EINVAL),
            ("sendfile from it", send(wo, wo, 3), EBADF),
            ("sendfile to it", send(ro, ro, 3), EBADF),
            ("sendfile of nothing to it", send(ro, ro, 0), EBADF),
            ("sendfile to one that appends", send(append, ro, 3), libc::EINVAL),
            ("copy_file_range from it", copy(wo, wo, 3), EBADF),
            ("copy_file_range to it", copy(ro, ro, 0), EBADF),
            ("copy_file_range to one that appends", copy(ro, append, 3), EBADF),
            ("copy_file_range to a directory", copy(wo, folder, 3), libc::EISDIR),
            ("splice to it", splice(p[0], ro), EBADF),
            ("splice from it", splice(wo, p[1]), EBADF),
            ("splice from a pipe's write end", splice(p[1], wo), EBADF),
            ("splice to one that appends", splice(p[0], append), libc::EINVAL),
        ]
    } {
        check!(h, got == want, "{what}: {got}, wanted {want}");
    }
    let mode = stat(&a).st_mode & 0o7777;
    check!(h, mode == 0o4755, "and none of it was a write to the file: {mode:o}");
    check!(h, text(&a) == "hello" && text(&b) == "hello", "which has what it had: {:?} {:?}", text(&a), text(&b));
    for fd in [ro, wo, append, folder, p[0], p[1]] {
        sys::close(fd);
    }
    for f in [&a, &b] {
        let _ = std::fs::remove_file(f);
    }
}

fn t_open(h: &mut Harness, dir: &str) {
    h.group("O_RDONLY | O_TRUNC");
    let f = format!("{dir}/f");
    put(&f, 0o666);
    let fd = open(&f, libc::O_RDONLY | libc::O_TRUNC);
    let size = stat(&f).st_size;
    check!(h, fd >= 0 && size == 0, "empties it: {fd} {size}");
    let e = errno_of(unsafe { libc::write(fd, b"x".as_ptr().cast(), 1) } as i32);
    check!(h, e == libc::EBADF, "and is for reading all the same: {e}");
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_ACCMODE;
    check!(h, flags == libc::O_RDONLY, "as F_GETFL says: {flags}");
    sys::close(fd);
    let _ = std::fs::remove_file(&f);
    let e = try_open(&f, libc::O_RDONLY | libc::O_TRUNC | libc::O_CREAT);
    check!(h, e == 0 && stat(&f).st_size == 0, "of a new file: {e}");
    let e = try_open(dir, libc::O_RDONLY | libc::O_TRUNC);
    check!(h, e == libc::EISDIR, "of a directory: {e}");
    let e = try_open("/dev/null", libc::O_RDONLY | libc::O_TRUNC);
    check!(h, e == 0, "of a device: {e}");
    // Running, like a write to it.
    let copy = format!("{dir}/me");
    let _ = std::fs::remove_file(&copy);
    std::fs::copy("/proc/self/exe", &copy).unwrap();
    let mut child = std::process::Command::new(&copy).arg("sleep").stdout(std::process::Stdio::piped()).spawn().unwrap();
    std::io::Read::read(child.stdout.as_mut().unwrap(), &mut [0; 1]).unwrap();
    let size = stat(&copy).st_size;
    let e = try_open(&copy, libc::O_RDONLY | libc::O_TRUNC);
    check!(h, e == libc::ETXTBSY && stat(&copy).st_size == size, "of a running program: {e}");
    let _ = child.kill();
    let _ = child.wait();
    // Only while it is being emptied: a reader does not keep it from running.
    let held = open(&copy, libc::O_RDONLY | libc::O_TRUNC);
    std::fs::copy("/proc/self/exe", &copy).unwrap();
    let ran = std::process::Command::new(&copy).arg("exit").status();
    check!(h, held >= 0 && ran.as_ref().is_ok_and(|s| s.success()), "run while one is open: {held} {ran:?}");
    sys::close(held);
    let _ = std::fs::remove_file(&copy);
}

fn t_permission(h: &mut Harness, dir: &str) {
    h.group("permission to empty a file");
    let f = format!("{dir}/theirs");
    put(&f, 0o444);
    let e = try_open(&f, libc::O_RDONLY | libc::O_TRUNC);
    let got = text(&f);
    check!(h, e == libc::EACCES && got == "hello", "that can only be read: {e} {got:?}");
    put(&f, 0o222);
    let e = try_open(&f, libc::O_RDONLY | libc::O_TRUNC);
    check!(h, e == libc::EACCES, "that can only be written: {e}");
    let _ = std::fs::remove_file(&f);
    let e = try_open(&f, libc::O_RDONLY | libc::O_TRUNC | libc::O_CREAT | libc::O_EXCL);
    check!(h, e == 0, "that is ours to make: {e}");

    h.group("permission to enter a directory");
    let sub = format!("{dir}/sub");
    let c = cpath(&sub);
    let _ = std::fs::create_dir(&sub);
    let home = open("/", libc::O_PATH | libc::O_DIRECTORY);
    for (mode, want) in [(0o111, 0), (0o444, libc::EACCES), (0o666, libc::EACCES), (0o000, libc::EACCES), (0o755, 0)] {
        unsafe { libc::chmod(c.as_ptr(), 0o700) };
        let r = open(&sub, libc::O_RDONLY | libc::O_DIRECTORY);
        let p = open(&sub, libc::O_PATH | libc::O_DIRECTORY);
        unsafe { libc::chmod(c.as_ptr(), mode) };
        let e = errno_of(unsafe { libc::chdir(c.as_ptr()) });
        check!(h, e == want, "{mode:03o}: chdir: {e}");
        for (name, fd) in [("O_RDONLY", r), ("O_PATH", p)] {
            unsafe { libc::fchdir(home) };
            let e = errno_of(unsafe { libc::fchdir(fd) });
            check!(h, e == want, "{mode:03o}: fchdir of an {name} one: {e}");
            sys::close(fd);
        }
        unsafe { libc::fchdir(home) };
    }
    // What it is comes before whether it may be opened.
    unsafe { libc::chmod(c.as_ptr(), 0) };
    let e = try_open(&sub, libc::O_WRONLY);
    check!(h, e == libc::EISDIR, "a directory opened for writing without permission: {e}");
    put(&f, 0);
    let e = try_open(&f, libc::O_RDONLY | libc::O_DIRECTORY);
    check!(h, e == libc::ENOTDIR, "a file opened as a directory without permission: {e}");
    let e = errno_of(unsafe { libc::chroot(cpath(&format!("{dir}/none")).as_ptr()) });
    check!(h, e == libc::ENOENT, "chroot to nothing: {e}");
    let e = errno_of(unsafe { libc::chroot(c"/".as_ptr()) });
    check!(h, e == libc::EPERM, "chroot: {e}");
    sys::close(home);
    unsafe { libc::chmod(c.as_ptr(), 0o700) };
}

fn main() {
    let arg = std::env::args().nth(1).expect("usage: write_access <directory>");
    if arg == "exit" {
        return;
    }
    if arg == "sleep" {
        println!("up");
        std::thread::sleep(std::time::Duration::from_secs(20));
        return;
    }
    let dir = &arg;
    let mut h = Harness::new();
    std::fs::create_dir_all(dir).unwrap();
    unsafe { libc::chmod(cpath(dir).as_ptr(), 0o777) };
    t_descriptor(&mut h, dir);
    t_open(&mut h, dir);
    t_mode(&mut h, dir);
    let _ = std::fs::remove_file(format!("{dir}/f"));
    unsafe {
        if libc::geteuid() == 0 {
            libc::setgroups(0, std::ptr::null());
            libc::setresgid(1000, 1000, 1000);
            libc::setresuid(1000, 1000, 1000);
        }
    }
    let probe = format!("{dir}/owner");
    put(&probe, 0o600);
    if stat(&probe).st_uid == unsafe { libc::geteuid() } {
        t_permission(&mut h, dir);
    } else {
        println!("  this mount does not keep owners: the parts about permission are not run");
    }
    std::process::exit(h.finish());
}
