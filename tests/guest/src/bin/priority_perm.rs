//! `setpriority`, and the two different refusals it has.
//!
//! Linux's `set_one_prio` splits them, and the errnos differ:
//!
//! - `set_one_prio_perm`: the target's real or effective uid must equal the
//!   caller's effective uid, or `CAP_SYS_NICE`. Otherwise **`EPERM`**.
//! - lowering the nice value below what the target already has needs
//!   `CAP_SYS_NICE` as well. Otherwise **`EACCES`**.
//!
//! Neither was checked. `priority_target` looked a task up by pid and handed
//! back its group, so any process could renice any other, in either direction.
//!
//! The code carried a comment saying this was fine because "there are no
//! capabilities here and the guest is root". That was true when it was written
//! and is not any more: a guest can hold a genuine unprivileged uid.
//!
//! Raising the nice value — being *more* polite — is always allowed, which is
//! the control that keeps the fix from being "refuse everything".

use guest_tests::{Harness, check, check_fails, sys};

const PRIO_PROCESS: libc::c_int = 0;

fn setprio(who: i32, prio: i32) -> i32 {
    unsafe { libc::setpriority(PRIO_PROCESS as _, who as u32, prio) }
}

fn getprio(who: i32) -> i32 {
    unsafe { libc::getpriority(PRIO_PROCESS as _, who as u32) }
}

/// A child that waits to be killed, in the process group `group` (0: its own).
unsafe fn parked(group: i32) -> i32 {
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            loop {
                libc::pause();
            }
        }
        libc::setpgid(pid, group);
        pid
    }
}

/// `PRIO_PGRP` and `PRIO_USER` name sets of processes: `renice -g`, `renice -u`.
unsafe fn sets(h: &mut Harness) {
    unsafe {
        let get = |which: u32, who: i32| {
            *libc::__errno_location() = 0;
            let r = libc::getpriority(which as _, who as u32);
            (r, sys::errno())
        };
        let set = |which: u32, who: i32, prio: i32| {
            let r = libc::setpriority(which as _, who as u32, prio);
            (r, if r == 0 { 0 } else { sys::errno() })
        };
        let (pgrp, user) = (libc::PRIO_PGRP as u32, libc::PRIO_USER as u32);

        h.group("a process group");
        let first = parked(0);
        let second = parked(first);
        let outside = parked(0);
        let mine = getprio(0);
        check!(h, set(pgrp, first, 4) == (0, 0), "set it by its number");
        check!(h, (getprio(first), getprio(second)) == (4, 4), "both members have it: {:?}",
            (getprio(first), getprio(second)));
        check!(h, (getprio(outside), getprio(0)) == (mine, mine), "and nobody else: {:?}",
            (getprio(outside), getprio(0)));
        setprio(second, 9);
        check!(h, get(pgrp, first) == (4, 0), "the answer is the highest priority in it: {:?}",
            get(pgrp, first));
        // The second member's pid is a process and is no group.
        let answer = set(pgrp, second, 5);
        check!(h, answer == (-1, libc::ESRCH), "a number that is no group: {answer:?}");
        let answer = get(pgrp, second);
        check!(h, answer == (-1, libc::ESRCH), "to either call: {answer:?}");

        h.group("a user");
        // Uids nothing else on the machine has.
        let (theirs, nobodys) = (54321, 54322);
        for pid in [first, second] {
            // The child changes its own uid only before it parks, so it is a
            // new one that is asked about.
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        let mut ready = [0i32; 2];
        libc::pipe(ready.as_mut_ptr());
        let users: Vec<i32> = (0..2)
            .map(|_| {
                let pid = libc::fork();
                if pid == 0 {
                    libc::setresuid(theirs, theirs, theirs);
                    libc::write(ready[1], b"x".as_ptr().cast(), 1);
                    loop {
                        libc::pause();
                    }
                }
                let mut b = [0u8; 1];
                libc::read(ready[0], b.as_mut_ptr().cast(), 1);
                pid
            })
            .collect();
        let mine = getprio(0);
        let answer = set(user, nobodys as i32, 11);
        check!(h, answer == (-1, libc::ESRCH), "a user with no process: {answer:?}");
        check!(h, getprio(0) == mine, "and the caller is not it: {}", getprio(0));
        let answer = set(user, theirs as i32, 6);
        check!(h, answer == (0, 0), "a user with two: {answer:?}");
        let now: Vec<i32> = users.iter().map(|&p| getprio(p)).collect();
        check!(h, now == [6, 6] && getprio(0) == mine, "both have it and the caller does not: {now:?}");
        setprio(users[1], 3);
        let answer = get(user, theirs as i32);
        check!(h, answer == (3, 0), "the answer is the highest priority of them: {answer:?}");

        for pid in users.into_iter().chain([outside]) {
            libc::kill(pid, libc::SIGKILL);
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        libc::close(ready[0]);
        libc::close(ready[1]);
    }
}

fn main() {
    // A root process for the unprivileged child to aim at, parked.
    let mut pipefd = [0i32; 2];
    unsafe { libc::pipe(pipefd.as_mut_ptr()) };
    let root_victim = unsafe { libc::fork() };
    if root_victim == 0 {
        unsafe {
            libc::close(pipefd[0]);
            let pid = libc::getpid();
            libc::write(pipefd[1], (&raw const pid).cast(), 4);
            libc::close(pipefd[1]);
            libc::pause();
            libc::_exit(0);
        }
    }
    let victim = unsafe {
        libc::close(pipefd[1]);
        let mut pid = 0i32;
        let n = libc::read(pipefd[0], (&raw mut pid).cast(), 4);
        libc::close(pipefd[0]);
        if n == 4 { pid } else { -1 }
    };

    unsafe {
        let child = libc::fork();
        if child == 0 {
            libc::setresgid(1000, 1000, 1000);
            libc::setresuid(1000, 1000, 1000);
            let mut h = Harness::new();

            h.group("setpriority");
            // Another user's process: EPERM, whichever direction.
            if victim > 0 {
                check_fails!(h, setprio(victim, 5), libc::EPERM,
                             "renice a root process from uid 1000");
            }

            // Lowering our own nice value: EACCES, a different refusal from
            // the one above and one a caller may want to tell apart.
            check_fails!(h, setprio(0, -5), libc::EACCES,
                         "lower our own nice value without privilege");

            // Raising it is always allowed. Without this the two checks above
            // are satisfied by refusing everything.
            check!(h, setprio(0, 5) == 0,
                   "raise our own nice value, errno {}", sys::errno());
            check!(h, getprio(0) == 5, "and it took effect: {}", getprio(0));

            // Having raised it, lowering back toward 0 is still a lowering and
            // still needs privilege.
            check_fails!(h, setprio(0, 0), libc::EACCES,
                         "lower it back again without privilege");

            libc::_exit(h.finish());
        }
        let mut status = 0;
        libc::waitpid(child, &mut status, 0);

        let mut h = Harness::new();
        h.group("root-may");
        check!(h, libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
               "the unprivileged child's checks all passed");
        check!(h, setprio(0, -5) == 0, "root may lower its own nice, errno {}", sys::errno());
        check!(h, getprio(0) == -5, "and it took effect: {}", getprio(0));
        if victim > 0 {
            check!(h, setprio(victim, 7) == 0,
                   "root may renice another process, errno {}", sys::errno());
            libc::kill(victim, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(victim, &mut st, 0);
        }
        sets(&mut h);
        std::process::exit(h.finish());
    }
}
