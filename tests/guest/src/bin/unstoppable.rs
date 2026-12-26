//! A loop that does nothing else ends when its process is killed, whatever it is made of.
//!
//! The interpreter goes from block to block without asking anybody, and counts them so that
//! it does ask now and then. `RET` was not counted until 2026-12-26, for want of a branch
//! in what returns for ever: a return to itself is one. Such a thread could not be killed,
//! and it held the lock that an `mmap` of any other thread of its process waits for.

use std::arch::asm;
use std::time::{Duration, Instant};

use guest_tests::{Harness, check, sys};

/// A child that runs `f` for ever, and whether SIGKILL ends it.
fn ends(f: fn()) -> bool {
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        f();
        unsafe { libc::_exit(1) };
    }
    std::thread::sleep(Duration::from_millis(50));
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let since = Instant::now();
    let mut st = 0;
    while since.elapsed() < Duration::from_secs(10) {
        if unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } == pid {
            return libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGKILL;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// Whether a thread that runs `f` for ever lets another of its process map memory.
fn lets_others_map(f: fn()) -> bool {
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        std::thread::spawn(f);
        std::thread::sleep(Duration::from_millis(50));
        for _ in 0..100 {
            unsafe {
                let at = libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
                libc::munmap(at, 4096);
            }
        }
        unsafe { libc::_exit(0) };
    }
    let since = Instant::now();
    let mut st = 1;
    while since.elapsed() < Duration::from_secs(10) {
        if unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } == pid {
            return st == 0;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let reap = Instant::now();
    while reap.elapsed() < Duration::from_secs(2) {
        if unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } == pid {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

fn main() {
    let mut h = Harness::new();
    // SAFETY, all: each clobbers what it says and does not come back.
    let loops: [(&str, fn()); 7] = [
        ("b", || unsafe { asm!("2: b 2b") }),
        ("cbz", || unsafe { asm!("2: cbz xzr, 2b") }),
        ("br", || unsafe { asm!("adr x9, 2f", "2: br x9", out("x9") _) }),
        ("bl", || unsafe { asm!("2: bl 2b", out("x30") _) }),
        ("blr", || unsafe { asm!("adr x9, 2f", "2: blr x9", out("x9") _, out("x30") _) }),
        ("ret to itself", || unsafe { asm!("bl 3f", "2: ret", "3: ret", out("x30") _) }),
        ("ret by another register", || unsafe { asm!("adr x9, 2f", "2: ret x9", out("x9") _) }),
    ];
    for (what, f) in loops {
        h.group("killed");
        check!(h, ends(f), "{what}: errno {}", sys::errno());
        h.group("beside an mmap");
        check!(h, lets_others_map(f), "{what}");
    }
    std::process::exit(h.finish());
}
