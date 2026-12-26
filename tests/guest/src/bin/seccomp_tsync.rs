//! `SECCOMP_FILTER_FLAG_TSYNC` gives the other threads the caller's
//! `no_new_privs` along with its filter.
//!
//! The bit is what makes a filter safe to hand an unprivileged program: a
//! thread that has one cannot gain anything by running a set-user-ID program,
//! so it cannot run one under a filter that lies to it. Here a synchronised
//! thread had the filter and not the bit until 2026-12-25.

use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use guest_tests::{Harness, check};

const SECCOMP_SET_MODE_FILTER: i64 = 1;
const TSYNC: i64 = 1;

/// What another thread reads once this one has synchronised: its
/// `no_new_privs` and its seccomp mode. `with` is whether the caller sets the
/// bit first; without, installing takes `CAP_SYS_ADMIN`.
fn after_tsync(with: bool) -> (i64, i32, i32) {
    static STEP: AtomicU32 = AtomicU32::new(0);
    static NNP: AtomicI32 = AtomicI32::new(-1);
    static MODE: AtomicI32 = AtomicI32::new(-1);
    let other = std::thread::spawn(|| {
        while STEP.load(Ordering::Acquire) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        NNP.store(unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) }, Ordering::Relaxed);
        MODE.store(unsafe { libc::prctl(libc::PR_GET_SECCOMP) }, Ordering::Relaxed);
    });
    if with {
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    }
    // BPF_RET | BPF_K, SECCOMP_RET_ALLOW.
    let allow = [libc::sock_filter { code: 6, jt: 0, jf: 0, k: 0x7fff_0000 }];
    let prog = libc::sock_fprog { len: 1, filter: allow.as_ptr().cast_mut() };
    let r = unsafe { libc::syscall(libc::SYS_seccomp, SECCOMP_SET_MODE_FILTER, TSYNC, &prog) };
    STEP.store(1, Ordering::Release);
    other.join().unwrap();
    (r, NNP.load(Ordering::Relaxed), MODE.load(Ordering::Relaxed))
}

fn main() {
    let mut h = Harness::new();
    h.group("TSYNC");
    // Each in a process of its own: neither a filter nor the bit comes off.
    let in_child = |f: &dyn Fn() -> bool| {
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return -1;
        }
        if pid == 0 {
            let ok = f();
            unsafe { libc::_exit(i32::from(!ok)) };
        }
        let mut st = 0;
        loop {
            let r = unsafe { libc::waitpid(pid, &mut st, 0) };
            if r == pid {
                return if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { -1 };
            }
            if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return -1;
        }
    };
    let st = in_child(&|| {
        let got = after_tsync(true);
        if got != (0, 1, 2) {
            println!("  result, no_new_privs, mode: {got:?}");
        }
        got == (0, 1, 2)
    });
    check!(h, st == 0, "the other thread has the filter and no_new_privs");
    if unsafe { libc::geteuid() } == 0 {
        let st = in_child(&|| {
            let got = after_tsync(false);
            if got != (0, 0, 2) {
                println!("  result, no_new_privs, mode: {got:?}");
            }
            got == (0, 0, 2)
        });
        check!(h, st == 0, "and is not given a bit the caller does not have");
    }
    std::process::exit(h.finish());
}
