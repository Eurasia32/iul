//! `/proc/self/fd/<n>` leads to the file a descriptor is open on, whatever has
//! become of its name.
//!
//! The link was followed by its text until 2026-12-25 unless it was no path at
//! all, so a memfd was looked for as `/memfd:x (deleted)` and an unlinked file
//! under the name it had had -- where something else may be by now. Opening a
//! memfd again is how one is handed on read-only, run and `dlopen`ed.
//!
//! An unlinked file is a case for the mount that keeps its own files: pass a
//! directory on a tmpfs. A file of the host's cannot be opened again there.

use guest_tests::{Harness, check, cpath, sys};

fn link(fd: i32) -> std::ffi::CString {
    cpath(&format!("/proc/self/fd/{fd}"))
}

fn open(path: &std::ffi::CStr, flags: i32) -> i32 {
    sys::clear_errno();
    unsafe { libc::open(path.as_ptr(), flags) }
}

fn read(fd: i32) -> Vec<u8> {
    let mut b = [0u8; 64];
    let n = unsafe { libc::read(fd, b.as_mut_ptr().cast(), b.len()) };
    b[..n.max(0) as usize].to_vec()
}

fn write(fd: i32, bytes: &[u8]) -> isize {
    sys::clear_errno();
    unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) }
}

fn position(fd: i32) -> i64 {
    unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) }
}

fn inode(path: &std::ffi::CStr) -> (u64, u64) {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::stat(path.as_ptr(), &mut st) };
    if r == 0 { (st.st_dev as u64, st.st_ino as u64) } else { (0, 0) }
}

fn fd_inode(fd: i32) -> (u64, u64) {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    unsafe { libc::fstat(fd, &mut st) };
    (st.st_dev as u64, st.st_ino as u64)
}

/// Everything another description of `fd`'s file has of its own and shares.
/// The file holds `contents` and `fd` is at its end.
fn another(h: &mut Harness, fd: i32, contents: &[u8]) {
    let path = link(fd);
    check!(h, inode(&path) == fd_inode(fd), "stat through the link is the file");
    let ro = open(&path, libc::O_RDONLY);
    check!(h, ro >= 0, "opening it for reading: errno {}", sys::errno());
    if ro < 0 {
        return;
    }
    check!(h, fd_inode(ro) == fd_inode(fd), "is the same file");
    let end = contents.len() as i64;
    check!(h, position(ro) == 0 && position(fd) == end, "at a position of its own: {} and {}", position(ro), position(fd));
    let got = read(ro);
    check!(h, got == contents, "and reads it from the start: {:?}", String::from_utf8_lossy(&got));
    check!(h, position(fd) == end, "which moves only its own: {}", position(fd));
    check!(h, write(ro, b"x") == -1 && sys::errno() == libc::EBADF, "it does not write: errno {}", sys::errno());

    let wo = open(&path, libc::O_WRONLY | libc::O_APPEND);
    check!(h, write(wo, b"!") == 1, "another appends: errno {}", sys::errno());
    let mut b = [0u8; 1];
    sys::clear_errno();
    let r = unsafe { libc::read(wo, b.as_mut_ptr().cast(), 1) };
    check!(h, r == -1 && sys::errno() == libc::EBADF, "and does not read: {r} errno {}", sys::errno());
    check!(h, read(ro) == b"!", "which the first sees, being at the end");
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    check!(h, flags & libc::O_APPEND == 0, "O_APPEND is the one's that asked for it");
    check!(h, write(fd, b"?") == 1 && position(fd) == end + 1, "so the first writes where it is");
    check!(h, unsafe { libc::pread(fd, b.as_mut_ptr().cast(), 1, end) } == 1 && b == *b"?", "over the byte that was appended");

    let emptied = open(&path, libc::O_RDWR | libc::O_TRUNC);
    check!(h, emptied >= 0 && unsafe { libc::lseek(fd, 0, libc::SEEK_END) } == 0, "O_TRUNC empties it");
    write(fd, b"again");
    let emptied_ro = open(&path, libc::O_RDONLY | libc::O_TRUNC);
    check!(h, emptied_ro >= 0 && unsafe { libc::lseek(fd, 0, libc::SEEK_END) } == 0, "and so it does opened to be read");
    check!(h, open(&path, libc::O_RDONLY | libc::O_DIRECTORY) == -1 && sys::errno() == libc::ENOTDIR, "O_DIRECTORY is ENOTDIR");
    for fd in [ro, wo, emptied, emptied_ro] {
        unsafe { libc::close(fd) };
    }
}

fn t_memfd(h: &mut Harness) {
    h.group("a memfd");
    let make = |name: &std::ffi::CStr| unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), 2) as i32 };
    let fd = make(c"reopened");
    check!(h, write(fd, b"contents") == 8, "a memfd with something in it");
    let mut left = 0i32;
    unsafe { libc::lseek(fd, 3, libc::SEEK_SET) };
    let r = unsafe { libc::ioctl(fd, libc::FIONREAD as _, &mut left) };
    check!(h, r == 0 && left == 5, "FIONREAD is what is left after the position: {left}");
    check!(h, unsafe { libc::lseek(fd, -4, libc::SEEK_END) } == 4 && read(fd) == b"ents", "SEEK_END and a read");
    check!(h, unsafe { libc::lseek(fd, -1, libc::SEEK_SET) } == -1 && position(fd) == 8, "a refused seek moves nothing");
    another(h, fd, b"contents");
    unsafe { libc::close(fd) };

    // The seals are the file's: one set through either holds for both.
    let fd = make(c"sealed");
    write(fd, b"sealed");
    let ro = open(&link(fd), libc::O_RDWR);
    check!(h, unsafe { libc::fcntl(ro, 1033, 8) } == 0, "F_SEAL_WRITE through another description: errno {}", sys::errno());
    check!(h, write(fd, b"x") == -1 && sys::errno() == libc::EPERM, "holds for the first: errno {}", sys::errno());
    check!(h, unsafe { libc::fcntl(fd, 1034) } == 8, "which says so");
    let ro2 = open(&link(fd), libc::O_RDONLY);
    let map = |fd, prot| unsafe { libc::mmap(std::ptr::null_mut(), 4096, prot, libc::MAP_SHARED, fd, 0) };
    check!(h, map(ro2, libc::PROT_READ) != libc::MAP_FAILED, "a sealed one maps read-only");
    sys::clear_errno();
    check!(h, map(ro2, libc::PROT_READ | libc::PROT_WRITE) == libc::MAP_FAILED, "and not to be written");
    for fd in [fd, ro, ro2] {
        unsafe { libc::close(fd) };
    }

    // What a peer has mapped to read does not keep it from being sealed, and what could
    // be written does, whatever else has been mapped and has gone.
    let fd = make(c"mapped");
    write(fd, b"mapped");
    let ro = open(&link(fd), libc::O_RDONLY);
    let seal = |fd, seals: i32| if unsafe { libc::fcntl(fd, 1033, seals) } == 0 { 0 } else { sys::errno() };
    let unmap = |at| unsafe { libc::munmap(at, 4096) };
    let writable = map(fd, libc::PROT_READ | libc::PROT_WRITE);
    check!(h, seal(fd, 8) == libc::EBUSY, "F_SEAL_WRITE with a writable mapping");
    check!(h, seal(fd, 16) == 0, "F_SEAL_FUTURE_WRITE with one: errno {}", sys::errno());
    let later = map(fd, libc::PROT_READ);
    check!(h, later != libc::MAP_FAILED && unmap(later) == 0, "a mapping made after that, and gone");
    check!(h, seal(fd, 8) == libc::EBUSY, "F_SEAL_WRITE with the writable one still there");
    // Which stays writable: closed and opened again. One made since is not to be opened.
    let protect = |at, prot| unsafe { libc::mprotect(at, 4096, prot) };
    let (r, rw) = (libc::PROT_READ, libc::PROT_READ | libc::PROT_WRITE);
    let again = protect(writable, r) == 0 && protect(writable, rw) == 0;
    check!(h, again, "mprotect of it to read and back: errno {}", sys::errno());
    let later = map(fd, r);
    check!(h, protect(later, rw) == -1 && sys::errno() == libc::EACCES, "and of a later one: errno {}", sys::errno());
    unmap(later);
    unmap(writable);
    let read_only = map(ro, libc::PROT_READ);
    check!(h, read_only != libc::MAP_FAILED, "a mapping by a read-only description");
    check!(h, seal(fd, 8) == 0, "F_SEAL_WRITE with that: errno {}", sys::errno());
    unmap(read_only);
    for fd in [fd, ro] {
        unsafe { libc::close(fd) };
    }

    // A program in one, by its name in /proc: `runc` runs itself so.
    let fd = make(c"program");
    let me = std::fs::read("/proc/self/exe").expect("this program");
    let mut at = 0;
    while at < me.len() {
        let n = unsafe { libc::write(fd, me[at..].as_ptr().cast(), me.len() - at) };
        if n <= 0 {
            break;
        }
        at += n as usize;
    }
    let ro = open(&link(fd), libc::O_RDONLY);
    unsafe { libc::close(fd) };
    let status = std::process::Command::new(format!("/proc/self/fd/{ro}"));
    let status = { status }.arg("run").status();
    check!(h, status.as_ref().is_ok_and(|s| s.code() == Some(42)), "a program in a memfd runs by its name: {status:?}");
    unsafe { libc::close(ro) };
}

fn t_unlinked(h: &mut Harness, dir: &str) {
    h.group("an unlinked file");
    let path = cpath(&format!("{dir}/reopen-me"));
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC, 0o600) };
    check!(h, write(fd, b"the first") == 9, "a file at a name");
    // With its name it is opened by it, as ever.
    let named = open(&link(fd), libc::O_RDONLY);
    check!(h, named >= 0 && read(named) == b"the first", "opens again while it has one");
    unsafe { libc::unlink(path.as_ptr()) };
    std::fs::write(format!("{dir}/reopen-me"), b"the second").expect("another file at the name");
    another(h, fd, b"the first");
    unsafe {
        libc::unlink(path.as_ptr());
        libc::close(fd);
        libc::close(named);
    }
}

fn main() {
    let arg = std::env::args().nth(1);
    if arg.as_deref() == Some("run") {
        std::process::exit(42);
    }
    let mut h = Harness::new();
    t_memfd(&mut h);
    if let Some(dir) = arg {
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        t_unlinked(&mut h, &dir);
    }
    std::process::exit(h.finish());
}
