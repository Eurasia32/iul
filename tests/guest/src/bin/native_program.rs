//! An `execve` of a name the engine runs on the host is an `execve`: what is
//! here holds for any program, and is measured against Linux with its own `sh`.
//!
//!   native_program [<sh>]      `sh` is `/bin/sh`, or a name registered for one
//!                              of the host's (`iul -n hostsh=/bin/sh`)

use std::ffi::{CString, c_int, c_long};
use std::io::Read;
use std::os::fd::FromRawFd;
use std::time::Duration;

use guest_tests::{Harness, check};

fn exec(sh: &str, script: &str) -> ! {
    let args = [sh, "-c", script].map(|a| CString::new(a).unwrap());
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    let env = [c"PATH=/bin:/usr/bin".as_ptr(), std::ptr::null()];
    unsafe {
        // `std` ignores it, and an exec keeps that.
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        libc::execve(argv[0], argv.as_ptr(), env.as_ptr());
        libc::_exit(127)
    }
}

/// A child that does `f`, or is killed in ten seconds.
fn child(flags: c_int, f: impl FnOnce()) -> c_int {
    let pid = unsafe { libc::syscall(libc::SYS_clone, (flags | libc::SIGCHLD) as c_long, 0, 0, 0, 0) } as c_int;
    assert!(pid >= 0, "clone failed: {pid}");
    if pid == 0 {
        unsafe { libc::alarm(10) };
        f();
        unsafe { libc::_exit(126) };
    }
    pid
}

fn wait(pid: c_int) -> String {
    let mut st = 0;
    if unsafe { libc::waitpid(pid, &mut st, 0) } != pid {
        return "not a child".into();
    }
    if libc::WIFSIGNALED(st) {
        format!("killed by {}", libc::WTERMSIG(st))
    } else {
        format!("exited {}", libc::WEXITSTATUS(st))
    }
}

fn pipe() -> [c_int; 2] {
    let mut p = [0; 2];
    assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    p
}

fn main() {
    let sh = std::env::args().nth(1).unwrap_or("/bin/sh".into());
    let mut h = Harness::new();

    h.group("status");
    let ran = wait(child(0, || exec(&sh, "exit 3")));
    check!(h, ran == "exited 3", "{ran}");
    // By name: the host's number for it may be another.
    let ran = wait(child(0, || exec(&sh, "kill -USR1 $$; exit 4")));
    check!(h, ran == format!("killed by {}", libc::SIGUSR1), "SIGUSR1: {ran}");
    // The guest's own, sent to a program that is running.
    let pid = child(0, || exec(&sh, "sleep 9; exit 5"));
    std::thread::sleep(Duration::from_millis(500));
    unsafe { libc::kill(pid, libc::SIGUSR2) };
    let ran = wait(pid);
    check!(h, ran == format!("killed by {}", libc::SIGUSR2), "SIGUSR2 from outside: {ran}");

    h.group("the process it replaces");
    // From a thread that is not the leader, with the leader asleep: the process
    // is the new program, and is over when that is.
    let ran = wait(child(0, || {
        let sh = sh.clone();
        std::thread::spawn(move || exec(&sh, "exit 3"));
        loop {
            unsafe { libc::pause() };
        }
    }));
    check!(h, ran == "exited 3", "an exec from another thread: {ran}");
    // A descriptor table shared with this process: closing on exec closes the
    // new program's.
    let kept = pipe();
    let ran = wait(child(libc::CLONE_FILES, || exec(&sh, "exit 6")));
    check!(h, ran == "exited 6", "{ran}");
    let open = kept.map(|fd| unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
    check!(h, open == [true, true], "this process's descriptors after another's exec: {open:?}");

    h.group("output");
    // Everything, in order, before the exit is reported.
    let [rd, wr] = pipe();
    let pid = child(0, || {
        unsafe { libc::dup2(wr, 1) };
        exec(&sh, "echo one; echo two")
    });
    unsafe { libc::close(wr) };
    let ran = wait(pid);
    let mut said = String::new();
    let _ = unsafe { std::fs::File::from_raw_fd(rd) }.read_to_string(&mut said);
    check!(h, ran == "exited 0" && said == "one\ntwo\n", "{ran}, {said:?}");
    // `yes | head -1`: its reader goes, and so does it.
    let [rd, wr] = pipe();
    let pid = child(0, || {
        unsafe { libc::dup2(wr, 1) };
        exec(&sh, "while :; do echo y; done")
    });
    unsafe { libc::close(wr) };
    let mut two = [0; 2];
    let got = unsafe { std::fs::File::from_raw_fd(rd) }.read_exact(&mut two);
    check!(h, got.is_ok() && two == *b"y\n", "{got:?} {two:?}");
    let ran = wait(pid);
    check!(h, ran == format!("killed by {}", libc::SIGPIPE), "with nobody reading: {ran}");
    // Killed with its output in a pipe that nobody empties.
    let [rd, wr] = pipe();
    let pid = child(0, || {
        unsafe { libc::dup2(wr, 1) };
        exec(&sh, "while :; do echo y; done")
    });
    unsafe { libc::close(wr) };
    std::thread::sleep(Duration::from_millis(500));
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let ran = wait(pid);
    check!(h, ran == "killed by 9", "with its pipe full: {ran}");
    unsafe { libc::close(rd) };

    std::process::exit(h.finish());
}
