//! A descriptor open on a process's memory is about the memory it was opened
//! on, and not about whatever the process runs later.
//!
//! `/proc/<pid>/mem` asks for ptrace access when it is opened and Linux keeps
//! the address space that was granted: once the process has run another
//! program, a read and a write of the old descriptor find nothing. Here the
//! space was looked up by pid at every read and write until 2026-12-25, so a
//! user could open its own child's memory, have the child run a set-user-ID
//! program, and write into that -- through its read-only pages too, which is
//! what a debugger's write is for.
//!
//! The second half is the moment in between: an `execve` has the new image
//! some time before it has the new credentials, and an open in that time must
//! not be judged by the old ones.
//!
//! Run as root, on fakefs: the set-user-ID program has to belong to somebody
//! else than who runs it.

use guest_tests::{Harness, check, cpath};

const FIRST: [u8; 16] = *b"the-first-image.";
const SECOND: [u8; 16] = *b"the-second-image";
static mut MARK: [u8; 16] = FIRST;

fn mark() -> u64 {
    &raw const MARK as u64
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn open(path: &str, flags: i32) -> i32 {
    unsafe { libc::open(cpath(path).as_ptr(), flags) }
}

/// What a read of 16 bytes at `at` answers: the count or `-errno`, and them.
fn peek(fd: i32, at: u64) -> (i64, [u8; 16]) {
    let mut b = [0u8; 16];
    let n = unsafe { libc::pread(fd, b.as_mut_ptr().cast(), 16, at as i64) } as i64;
    (if n < 0 { -i64::from(errno()) } else { n }, b)
}

fn pipe() -> [i32; 2] {
    let mut p = [0i32; 2];
    unsafe { libc::pipe(p.as_mut_ptr()) };
    p
}

fn wait_byte(fd: i32) {
    let mut b = [0u8; 1];
    unsafe { libc::read(fd, b.as_mut_ptr().cast(), 1) };
}

fn send_byte(fd: i32) {
    unsafe { libc::write(fd, b"x".as_ptr().cast(), 1) };
}

/// The program the child runs: it puts its own mark where the first image had
/// one, says so and where, and answers whether anybody changed it.
fn second_image(ready: i32, done: i32) -> ! {
    unsafe { (&raw mut MARK).write_volatile(SECOND) };
    let at = mark().to_le_bytes();
    unsafe { libc::write(ready, at.as_ptr().cast(), 8) };
    wait_byte(done);
    let intact = unsafe { (&raw const MARK).read_volatile() } == SECOND;
    unsafe { libc::_exit(if intact { 0 } else { 9 }) }
}

fn exec(prog: &str, ready: i32, done: i32) -> ! {
    let prog = cpath(prog);
    let args = [cpath("second"), cpath(&ready.to_string()), cpath(&done.to_string())];
    let argv = [args[0].as_ptr(), args[0].as_ptr(), args[1].as_ptr(), args[2].as_ptr(), std::ptr::null()];
    unsafe {
        libc::execv(prog.as_ptr(), argv.as_ptr());
        libc::_exit(127)
    }
}

/// Opens a child's files, lets it run `prog`, and asks the descriptors again.
fn across_an_exec(h: &mut Harness, prog: &str, set_id: bool) {
    let (go, ready, done) = (pipe(), pipe(), pipe());
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::close(go[1]);
            libc::close(ready[0]);
            libc::close(done[1]);
        }
        wait_byte(go[0]);
        exec(prog, ready[1], done[0]);
    }
    unsafe {
        libc::close(go[0]);
        libc::close(ready[1]);
        libc::close(done[0]);
    }
    check!(h, pid > 0, "forked child: {pid}");
    if pid <= 0 {
        for fd in [go[1], ready[0], done[1]] {
            unsafe { libc::close(fd) };
        }
        return;
    }
    let mem = open(&format!("/proc/{pid}/mem"), libc::O_RDWR);
    // Not `auxv`, which Linux keeps a copy of beside the space and goes on
    // answering the old one; here it reads as empty like the others.
    let others: Vec<(&str, i32)> = ["maps", "environ", "smaps"]
        .into_iter()
        .map(|n| (n, open(&format!("/proc/{pid}/{n}"), libc::O_RDONLY)))
        .collect();
    check!(h, mem >= 0 && others.iter().all(|(_, fd)| *fd >= 0), "one's own child's files open");
    let first = peek(mem, mark());
    check!(h, first == (16, FIRST), "the memory it had: {first:?}");

    send_byte(go[1]);
    let mut at = [0u8; 8];
    let mut got = 0usize;
    while got < 8 {
        let n = unsafe { libc::read(ready[0], at[got..].as_mut_ptr().cast(), 8 - got) };
        if n > 0 {
            got += n as usize;
        } else if n < 0 && errno() == libc::EINTR {
            continue;
        } else {
            break;
        }
    }
    check!(h, got == 8, "child sent ready address: {got}/8 bytes");
    if got != 8 {
        send_byte(done[1]);
        let mut st = 0;
        unsafe { libc::waitpid(pid, &mut st, 0) };
        for fd in [mem, go[1], ready[0], done[1]].into_iter().chain(others.into_iter().map(|(_, fd)| fd)) {
            unsafe { libc::close(fd) };
        }
        return;
    }
    let at = u64::from_le_bytes(at);
    let after = peek(mem, at).0;
    check!(h, after == 0, "a read of the new image through the old descriptor: {after}");
    let wrote = unsafe { libc::pwrite(mem, b"written by a user".as_ptr().cast(), 16, at as i64) };
    check!(h, wrote == 0, "a write into it: {wrote} errno {}", errno());
    for (name, fd) in &others {
        let mut b = [0u8; 64];
        let n = unsafe { libc::read(*fd, b.as_mut_ptr().cast(), b.len()) };
        check!(h, n == 0, "{name}, opened before and read after: {n} errno {}", errno());
    }
    let again = open(&format!("/proc/{pid}/mem"), libc::O_RDONLY);
    let e = errno();
    if set_id {
        check!(h, again < 0 && e == libc::EACCES, "a set-user-ID program's memory opens for nobody else: {again} errno {e}");
    } else {
        let (n, b) = peek(again, at);
        check!(h, n == 16 && b == SECOND, "a new descriptor is about the new image: {n}");
    }
    let stat = open(&format!("/proc/{pid}/stat"), libc::O_RDONLY);
    send_byte(done[1]);
    let mut st = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, st == 0, "nobody wrote into the new image: status {st:#x}");
    let mut b = [0u8; 64];
    let n = unsafe { libc::read(stat, b.as_mut_ptr().cast(), b.len()) };
    check!(h, n == -1 && errno() == libc::ESRCH, "stat of a process that has gone since the open: {n}");

    for fd in [mem, again, stat, go[1], ready[0], done[1]].into_iter().chain(others.into_iter().map(|(_, fd)| fd)) {
        unsafe { libc::close(fd) };
    }
}

/// Opens the child's memory as fast as it can while the child goes from one
/// image to the other, and never sees the second.
fn during_an_exec(h: &mut Harness, prog: &str, rounds: u32) {
    let (mut opened, mut seen) = (0u32, 0u32);
    for _ in 0..rounds {
        let (ready, done) = (pipe(), pipe());
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::close(ready[0]);
                libc::close(done[1]);
            }
            exec(prog, ready[1], done[0]);
        }
        unsafe {
            libc::close(ready[1]);
            libc::close(done[0]);
        }
        check!(h, pid > 0, "forked exec racer: {pid}");
        if pid <= 0 {
            for fd in [ready[0], done[1]] {
                unsafe { libc::close(fd) };
            }
            continue;
        }
        let path = cpath(&format!("/proc/{pid}/mem"));
        unsafe { libc::fcntl(ready[0], libc::F_SETFL, libc::O_NONBLOCK) };
        let mut at = [0u8; 8];
        let mut got = 0usize;
        let mut held = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut eof = false;
        while got < 8 && std::time::Instant::now() < deadline {
            let n = unsafe { libc::read(ready[0], at[got..].as_mut_ptr().cast(), 8 - got) };
            if n > 0 {
                got += n as usize;
                continue;
            }
            if n == 0 {
                eof = true;
                break;
            }
            let e = errno();
            if e != libc::EAGAIN && e != libc::EINTR {
                eof = true;
                break;
            }
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
            if fd >= 0 {
                opened += 1;
                held.push(fd);
                if held.len() > 32 {
                    unsafe { libc::close(held.remove(0)) };
                }
            }
        }
        check!(h, got == 8 && !eof, "exec racer received ready address: {got}/8");
        for fd in held {
            if got == 8 {
                seen += u32::from(peek(fd, u64::from_le_bytes(at)).0 > 0);
            }
            unsafe { libc::close(fd) };
        }
        if got != 8 {
            unsafe { libc::kill(pid, libc::SIGKILL) };
        } else {
            send_byte(done[1]);
        }
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        for fd in [ready[0], done[1]] {
            unsafe { libc::close(fd) };
        }
    }
    check!(h, opened > 0, "the loop did open the first image's memory");
    check!(h, seen == 0, "{seen} of {opened} descriptors opened around the exec read the set-user-ID image");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let [_, what, ready, done] = &args[..]
        && what == "second"
    {
        second_image(ready.parse().unwrap(), done.parse().unwrap());
    }
    let dir = "/tmp/proc-mem-exec";
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).expect("the scratch directory");
    let (plain, set_id) = (format!("{dir}/plain"), format!("{dir}/set-id"));
    for (path, mode) in [(&plain, 0o755), (&set_id, 0o4755)] {
        std::fs::copy("/proc/self/exe", path).expect("a copy of this program");
        let p = cpath(path);
        assert_eq!(unsafe { libc::chmod(p.as_ptr(), mode) }, 0);
    }
    unsafe {
        libc::chmod(cpath(dir).as_ptr(), 0o755);
        libc::setresgid(1000, 1000, 1000);
        libc::setresuid(1000, 1000, 1000);
        // `setresuid` left the process undumpable, and its children with it.
        libc::prctl(libc::PR_SET_DUMPABLE, 1);
    }

    let mut h = Harness::new();
    h.group("another program");
    across_an_exec(&mut h, &plain, false);
    h.group("a set-user-ID program");
    across_an_exec(&mut h, &set_id, true);
    h.group("while it changes");
    during_an_exec(&mut h, &set_id, 100);
    std::process::exit(h.finish());
}
