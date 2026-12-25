//! What `mount(2)` may be asked for, and what `ro`, `nosuid`, `nodev` and
//! `noexec` then refuse.
//!
//! **A host directory is not among the types.** `real`, the host passthrough,
//! was in the list a guest's `mount -t` is looked up in, so root in a fakefs
//! guest could mount any directory the emulator's process can open: the app's
//! container, and the `meta.db` that says what this root may do. An embedder
//! mounts one through `do_mount`, which takes the filesystem itself.
//!
//! **The four flags were kept and reported and never asked about.** A mount
//! made `ro` took writes while `/proc/mounts` and `statfs` said it did not,
//! and a set-user-ID program on a `nosuid` one ran as its owner.
//!
//! Every answer was measured on Linux 7.4, by running this program as root
//! there. It mounts and unmounts in its own scratch directory.

use guest_tests::{Harness, check, check_fails, cpath, sys};

const BASE: &str = "/tmp/mount_rules.d";

const RDONLY: libc::c_ulong = 1;
const NOSUID: libc::c_ulong = 2;
const NODEV: libc::c_ulong = 4;
const NOEXEC: libc::c_ulong = 8;

/// Runs before everything else in a copy of this program: what it was started
/// as.
const REPORT: &str = "report-ids";

fn mount(source: &str, at: &str, fstype: &str, flags: libc::c_ulong) -> i32 {
    unsafe { libc::mount(cpath(source).as_ptr(), cpath(at).as_ptr(), cpath(fstype).as_ptr(), flags, std::ptr::null()) }
}

/// A mount that goes when this does, so that a failed check leaves the next
/// group a clean table.
struct Mounted(String);

impl Mounted {
    fn new(h: &mut Harness, name: &str, fstype: &str, flags: libc::c_ulong) -> Mounted {
        let at = format!("{BASE}/{name}");
        let _ = std::fs::create_dir_all(&at);
        let r = mount("none", &at, fstype, flags);
        check!(h, r == 0, "mount -t {fstype} with flags {flags:#x}: errno {}", sys::errno());
        Mounted(at)
    }
    fn p(&self, name: &str) -> String {
        format!("{}/{name}", self.0)
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        unsafe { libc::umount2(cpath(&self.0).as_ptr(), 0) };
    }
}

/// False if a host directory was mounted and is still there.
fn t_types(h: &mut Harness) -> bool {
    h.group("types");
    let at = format!("{BASE}/type");
    let _ = std::fs::create_dir_all(&at);
    let file = format!("{BASE}/plain");
    sys::write_file(&file, b"x");

    // **Not `/`, though that is the point.** A kernel that gets this wrong has
    // just mounted the host here, and this program ends by removing its scratch
    // directory. So: a directory nobody can write and one that is not there,
    // each unmounted again, and no clean-up if one would not go.
    for source in ["/usr/lib", "/no-such-directory-on-the-host"] {
        sys::clear_errno();
        let r = mount(source, &at, "real", 0);
        let e = sys::errno();
        check!(h, r < 0 && e == libc::ENODEV, "mount -t real {source}: {r} errno {e}, wanted ENODEV");
        if r == 0 && unsafe { libc::umount2(cpath(&at).as_ptr(), 0) } != 0 {
            return false;
        }
    }
    check_fails!(h, mount("none", &at, "nosuchfs", 0), libc::ENODEV, "a type nothing has");
    check_fails!(h, mount("none", &at, "", 0), libc::ENODEV, "an empty type");
    // The mount point first, then the type, then what kind of point it is.
    check_fails!(h, mount("none", &format!("{BASE}/gone"), "nosuchfs", 0), libc::ENOENT, "a point that is not there");
    check_fails!(h, mount("none", &file, "nosuchfs", 0), libc::ENODEV, "a type nothing has, on a file");
    check_fails!(h, mount("none", &file, "tmpfs", 0), libc::ENOTDIR, "tmpfs on a file");

    let listed = std::fs::read_to_string("/proc/filesystems").unwrap_or_default();
    let has = |name: &str| listed.lines().any(|l| l.rsplit('\t').next() == Some(name));
    check!(h, !has("real"), "/proc/filesystems does not offer the host passthrough: {listed:?}");
    check!(h, has("tmpfs") && has("proc"), "and still offers the others: {listed:?}");
    true
}

fn utimes(path: &str) -> i32 {
    unsafe { libc::utimensat(libc::AT_FDCWD, cpath(path).as_ptr(), std::ptr::null(), 0) }
}

fn t_read_only(h: &mut Harness) {
    h.group("ro");
    let m = Mounted::new(h, "ro", "tmpfs", RDONLY);
    let erofs = libc::EROFS;
    let top = m.0.clone();
    let outside = format!("{BASE}/outside");
    sys::write_file(&outside, b"x");

    // Making a name.
    check_fails!(h, sys::open(&m.p("f"), libc::O_CREAT | libc::O_WRONLY, 0o644), erofs, "open(O_CREAT)");
    check_fails!(h, sys::open(&top, libc::O_TMPFILE | libc::O_RDWR, 0o600), erofs, "open(O_TMPFILE)");
    check_fails!(h, sys::mkdir(&m.p("d"), 0o755), erofs, "mkdir");
    check_fails!(h, sys::symlink("x", &m.p("l")), erofs, "symlink");
    check_fails!(h, unsafe { libc::mkfifo(cpath(&m.p("p")).as_ptr(), 0o644) }, erofs, "mkfifo");
    check_fails!(h, sys::mkdir(&m.p("gone/d"), 0o755), libc::ENOENT, "mkdir where there is no directory");
    // Taking one away: refused before anything looks for it.
    check_fails!(h, sys::unlink(&m.p("gone")), erofs, "unlink");
    check_fails!(h, sys::rmdir(&m.p("gone")), erofs, "rmdir");
    check_fails!(h, sys::rename(&m.p("gone"), &m.p("other")), erofs, "rename");
    // Two mounts are two mounts first.
    check_fails!(h, sys::rename(&outside, &m.p("f")), libc::EXDEV, "rename from another mount");
    // What a name has: the root of the mount is the one directory an empty
    // read-only tmpfs has to ask about.
    check_fails!(h, sys::chmod(&top, 0o700), erofs, "chmod");
    check_fails!(h, sys::chown(&top, 1, 1), erofs, "chown");
    check_fails!(h, utimes(&top), erofs, "utimensat");
    check_fails!(
        h,
        unsafe { libc::setxattr(cpath(&top).as_ptr(), c"user.a".as_ptr(), c"1".as_ptr().cast(), 1, 0) },
        erofs,
        "setxattr"
    );
    check_fails!(h, sys::access(&top, libc::W_OK), erofs, "access(W_OK)");
    check!(h, sys::access(&top, libc::R_OK | libc::X_OK) == 0, "access(R_OK|X_OK): errno {}", sys::errno());

    // The same through a descriptor, which reading it may be opened for.
    let fd = sys::open(&top, libc::O_RDONLY | libc::O_DIRECTORY, 0);
    check!(h, fd >= 0, "opening it to read: errno {}", sys::errno());
    check_fails!(h, unsafe { libc::fchmod(fd, 0o700) }, erofs, "fchmod");
    check_fails!(h, sys::fchown(fd, 1, 1), erofs, "fchown");
    check_fails!(h, unsafe { libc::futimens(fd, std::ptr::null()) }, erofs, "futimens");
    check_fails!(
        h,
        unsafe { libc::fsetxattr(fd, c"user.a".as_ptr(), c"1".as_ptr().cast(), 1, 0) },
        erofs,
        "fsetxattr"
    );
    check!(h, listing_is_empty(&top), "and nothing is in it");
    sys::close(fd);

    // A file that is there. procfs has some without anybody making them.
    let proc = Mounted::new(h, "roproc", "proc", RDONLY);
    check_fails!(h, sys::open(&proc.p("self/comm"), libc::O_WRONLY, 0), erofs, "open(O_WRONLY) of a file");
    check_fails!(h, sys::open(&proc.p("self/comm"), libc::O_RDWR, 0), erofs, "open(O_RDWR) of a file");
    check!(h, sys::read_file(&proc.p("self/comm")).is_some(), "it reads: errno {}", sys::errno());
    check_fails!(h, sys::access(&proc.p("self/comm"), libc::W_OK), erofs, "access(W_OK) of a file");
    let rofd = sys::open(&proc.p("self/comm"), libc::O_RDONLY, 0);
    check!(h, rofd >= 0, "open(O_RDONLY) of a file on ro mount: errno {}", sys::errno());
    check_fails!(h, unsafe { libc::ftruncate(rofd, 0) }, libc::EINVAL, "ftruncate on O_RDONLY fd");
    check_fails!(h, unsafe { libc::fallocate(rofd, 0, 0, 16) }, libc::EBADF, "fallocate on O_RDONLY fd");
    sys::close(rofd);

    // The control: the same mount without the flag takes all of it.
    h.group("rw");
    let rw = Mounted::new(h, "rw", "tmpfs", 0);
    check!(h, sys::write_file(&rw.p("f"), b"hello"), "a file");
    let rw_rofd = sys::open(&rw.p("f"), libc::O_RDONLY, 0);
    check!(h, rw_rofd >= 0, "open(O_RDONLY) on rw tmpfs: errno {}", sys::errno());
    check_fails!(h, unsafe { libc::ftruncate(rw_rofd, 0) }, libc::EINVAL, "ftruncate on O_RDONLY tmpfs fd");
    check_fails!(h, unsafe { libc::fallocate(rw_rofd, 0, 0, 64) }, libc::EBADF, "fallocate on O_RDONLY tmpfs fd");
    sys::close(rw_rofd);
    check!(h, sys::read_file(&rw.p("f")).as_deref() == Some(&b"hello"[..]), "O_RDONLY ftruncate/fallocate left contents intact");
    check!(h, sys::chmod(&rw.p("f"), 0o600) == 0, "chmod: errno {}", sys::errno());
    check!(h, sys::access(&rw.p("f"), libc::W_OK) == 0, "access(W_OK): errno {}", sys::errno());
    check!(h, sys::unlink(&rw.p("f")) == 0, "unlink: errno {}", sys::errno());
}

fn listing_is_empty(dir: &str) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut d| d.next().is_none())
}

fn t_nodev(h: &mut Harness) {
    h.group("nodev");
    let null = libc::makedev(1, 3);
    for (flags, name) in [(0, "dev"), (NODEV, "nodev")] {
        let m = Mounted::new(h, name, "tmpfs", flags);
        let node = m.p("null");
        let r = unsafe { libc::mknod(cpath(&node).as_ptr(), libc::S_IFCHR | 0o666, null) };
        check!(h, r == 0, "mknod is not what the flag is about: errno {}", sys::errno());
        if flags == 0 {
            let fd = sys::open(&node, libc::O_RDWR, 0);
            check!(h, fd >= 0 && sys::write(fd, b"x") == 1, "the device opens: errno {}", sys::errno());
            sys::close(fd);
            continue;
        }
        check_fails!(h, sys::open(&node, libc::O_RDONLY, 0), libc::EACCES, "opening a device on it");
        check_fails!(h, sys::open(&node, libc::O_DIRECTORY, 0), libc::ENOTDIR, "asking for a directory comes first");
        let fd = sys::open(&node, libc::O_PATH, 0);
        check!(h, fd >= 0, "O_PATH opens nothing: errno {}", sys::errno());
        sys::close(fd);
        check!(h, sys::stat(&node).is_some(), "and stat still answers");
    }
}

/// Runs `path` with `arg`, as `uid`: what it wrote, or the errno `execv` gave.
fn run(path: &str, arg: &str, uid: u32) -> Result<String, i32> {
    let mut fds = [0i32; 2];
    unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    let (path, arg) = (cpath(path), cpath(arg));
    let argv = [path.as_ptr(), arg.as_ptr(), std::ptr::null()];
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::setresgid(uid, uid, uid);
            libc::setresuid(uid, uid, uid);
            libc::dup2(fds[1], 1);
            libc::execv(path.as_ptr(), argv.as_ptr());
            let e = format!("errno {}", sys::errno());
            sys::write(1, e.as_bytes());
            libc::_exit(127);
        }
    }
    sys::close(fds[1]);
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let n = sys::read(fds[0], &mut buf);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    sys::close(fds[0]);
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    let out = String::from_utf8_lossy(&out).trim().to_string();
    match out.strip_prefix("errno ") {
        Some(e) => Err(e.parse().unwrap_or(0)),
        None => Ok(out),
    }
}

fn copy_of_self(h: &mut Harness, to: &str, mode: libc::mode_t) {
    let ok = std::fs::copy("/proc/self/exe", to).is_ok();
    check!(h, ok && sys::chmod(to, mode) == 0, "a program at {to}: errno {}", sys::errno());
}

fn t_noexec(h: &mut Harness) {
    h.group("noexec");
    for (flags, name) in [(0, "exec"), (NOEXEC, "noexec")] {
        let m = Mounted::new(h, name, "tmpfs", flags);
        let (prog, script) = (m.p("prog"), m.p("script"));
        copy_of_self(h, &prog, 0o755);
        // The interpreter is on another mount; the script is what is not run.
        copy_of_self(h, &format!("{BASE}/interp"), 0o755);
        sys::write_file(&script, format!("#!{BASE}/interp {REPORT}\n").as_bytes());
        sys::chmod(&script, 0o755);
        if flags == 0 {
            check!(h, run(&prog, REPORT, 0).is_ok(), "the program runs: {:?}", run(&prog, REPORT, 0));
            check!(h, run(&script, "", 0).is_ok(), "the script runs: {:?}", run(&script, "", 0));
            check!(h, sys::access(&prog, libc::X_OK) == 0, "access(X_OK): errno {}", sys::errno());
            continue;
        }
        check!(h, run(&prog, REPORT, 0) == Err(libc::EACCES), "a program: {:?}", run(&prog, REPORT, 0));
        check!(h, run(&script, "", 0) == Err(libc::EACCES), "a script: {:?}", run(&script, "", 0));
        // By descriptor: `execveat(fd, "", AT_EMPTY_PATH)`.
        let fd = sys::open(&prog, libc::O_RDONLY, 0);
        let by_fd = unsafe {
            let argv = [c"x".as_ptr(), c"report-ids".as_ptr(), std::ptr::null()];
            let envp: [*const libc::c_char; 1] = [std::ptr::null()];
            let pid = libc::fork();
            if pid == 0 {
                libc::syscall(libc::SYS_execveat, fd, c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
                libc::_exit(sys::errno());
            }
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
            libc::WEXITSTATUS(st)
        };
        check!(h, by_fd == libc::EACCES, "execveat of a descriptor on it: errno {by_fd}");
        check_fails!(h, sys::access(&prog, libc::X_OK), libc::EACCES, "access(X_OK) of a file");
        check!(h, sys::access(&m.0, libc::X_OK) == 0, "a directory is searched, not run: errno {}", sys::errno());
        let map = |prot| unsafe { libc::mmap(std::ptr::null_mut(), 4096, prot, libc::MAP_PRIVATE, fd, 0) };
        let m1 = map(libc::PROT_READ | libc::PROT_EXEC);
        check!(h, m1 == libc::MAP_FAILED && sys::errno() == libc::EPERM, "mmap(PROT_EXEC): {m1:?} errno {}", sys::errno());
        let m2 = map(libc::PROT_READ);
        check!(h, m2 != libc::MAP_FAILED, "mmap(PROT_READ): errno {}", sys::errno());
        check_fails!(
            h,
            unsafe { libc::mprotect(m2, 4096, libc::PROT_READ | libc::PROT_EXEC) },
            libc::EACCES,
            "mprotect(PROT_EXEC) on noexec mount"
        );
        unsafe { libc::munmap(m2, 4096) };
        sys::close(fd);
    }
}

fn t_nosuid(h: &mut Harness) {
    h.group("nosuid");
    for (flags, name, want) in [(0, "suid", "4321 4322"), (NOSUID, "nosuid", "1000 1000")] {
        let m = Mounted::new(h, name, "tmpfs", flags);
        let prog = m.p("prog");
        copy_of_self(h, &prog, 0o755);
        check!(h, sys::chown(&prog, 4321, 4322) == 0, "chown: errno {}", sys::errno());
        check!(h, sys::chmod(&prog, 0o6755) == 0, "chmod u+s,g+s: errno {}", sys::errno());
        let got = run(&prog, REPORT, 1000);
        check!(h, got.as_deref() == Ok(want), "effective ids of a set-id program: {got:?}, wanted {want:?}");
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some(REPORT) {
        println!("{} {}", unsafe { libc::geteuid() }, unsafe { libc::getegid() });
        return;
    }
    let _ = std::fs::remove_dir_all(BASE);
    std::fs::create_dir_all(BASE).unwrap();
    // The set-id cases run as another user, who has to reach them.
    sys::chmod(BASE, 0o755);
    let mut h = Harness::new();
    if !t_types(&mut h) {
        std::process::exit(h.finish());
    }
    t_read_only(&mut h);
    t_nodev(&mut h);
    t_noexec(&mut h);
    t_nosuid(&mut h);
    let _ = std::fs::remove_dir_all(BASE);
    std::process::exit(h.finish());
}
