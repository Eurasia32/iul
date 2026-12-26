//! What a periodic timer does with the expirations nobody was there for.
//!
//! The timer service delivered them one at a time, each a callback, a lock and
//! a signal, advancing the deadline by one interval per pass. A timer whose
//! interval is shorter than that pass never caught up: it ran a processor and
//! reported a deadline in the past. And since the expirations a pending signal
//! absorbed were counted nowhere, `timer_getoverrun` -- which exists to report
//! exactly those -- was always 0.

use guest_tests::{Harness, check, sys};
use std::time::{Duration, Instant};

const SIGRTMIN: i32 = 34;

fn itimerspec(first_ns: i64, every_ns: i64) -> libc::itimerspec {
    let ts = |ns: i64| libc::timespec { tv_sec: (ns / 1_000_000_000) as _, tv_nsec: (ns % 1_000_000_000) as _ };
    libc::itimerspec { it_interval: ts(every_ns), it_value: ts(first_ns) }
}

fn block(sig: i32) -> libc::sigset_t {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    }
}

/// `sigtimedwait`: the signal and its `si_overrun`, or `None` after 300 ms.
fn take(set: &libc::sigset_t) -> Option<(i32, i32)> {
    // `si_signo` at 0; `si_tid` at 16 and `si_overrun` at 20 for `SI_TIMER`.
    let mut info = [0i32; 32];
    let ts = libc::timespec { tv_sec: 0, tv_nsec: 300_000_000 };
    let n = unsafe { libc::syscall(libc::SYS_rt_sigtimedwait, set, info.as_mut_ptr(), &ts, 8) };
    (n > 0).then_some((n as i32, info[5]))
}

struct Timer(i32);

impl Timer {
    fn new(sig: i32) -> Timer {
        let mut ev = [0u64; 8];
        // `sigev_signo` and `sigev_notify`, `SIGEV_SIGNAL`, after the value.
        ev[1] = sig as u32 as u64;
        let mut id = -1i32;
        unsafe { libc::syscall(libc::SYS_timer_create, libc::CLOCK_MONOTONIC, ev.as_ptr(), &mut id) };
        Timer(id)
    }
    fn set(&self, spec: libc::itimerspec) {
        unsafe { libc::syscall(libc::SYS_timer_settime, self.0, 0, &spec, 0) };
    }
    fn overrun(&self) -> i64 {
        unsafe { libc::syscall(libc::SYS_timer_getoverrun, self.0) as i64 }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        unsafe { libc::syscall(libc::SYS_timer_delete, self.0) };
    }
}

fn t_overrun(h: &mut Harness) {
    h.group("getoverrun");
    // A standard signal, which is one signal however often it is sent, and a
    // real-time one, which queues: a timer has one in flight either way.
    for (name, sig) in [("SIGUSR2", libc::SIGUSR2), ("a real-time signal", SIGRTMIN + 3)] {
        let set = block(sig);
        let timer = Timer::new(sig);
        check!(h, timer.overrun() == 0, "{name}: none before it is armed: {}", timer.overrun());
        timer.set(itimerspec(1_000_000, 1_000_000));
        std::thread::sleep(Duration::from_secs(1));
        let first = take(&set);
        let overrun = timer.overrun();
        check!(h, first.is_some_and(|(s, _)| s == sig), "{name}: it was pending: {first:?}");
        check!(h, (500..5000).contains(&overrun),
            "{name}: some 999 expirations of a millisecond went into that one signal: {overrun}");
        check!(h, first.is_some_and(|(_, o)| i64::from(o) == overrun), "{name}: and si_overrun says so: {first:?}, {overrun}");
        // Nothing queued up behind it: the next signal is the next expiration.
        let next = take(&set);
        check!(h, next.is_some_and(|(_, o)| o < 450), "{name}: the next one starts from nothing: {next:?}");
        // Disarm and drain the periodic timer first, then arm a single shot
        // and require it to actually arrive with zero overruns.
        timer.set(itimerspec(0, 0));
        while take(&set).is_some() {}
        timer.set(itimerspec(20_000_000, 0));
        let oneshot = take(&set);
        check!(h, oneshot == Some((sig, 0)), "{name}: single shot delivered with zero overrun: {oneshot:?}");
        check!(h, timer.overrun() == 0, "{name}: a single shot overruns nothing: {}", timer.overrun());
        drop(timer);
        while take(&set).is_some() {}
    }
}

fn t_a_timerfd_counts_what_went_by(h: &mut Harness) {
    h.group("timerfd-short-interval");
    let fd = unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK) };
    let t = Instant::now();
    unsafe { libc::timerfd_settime(fd, 0, &itimerspec(100, 100), std::ptr::null_mut()) };
    let mut behind = 0;
    while t.elapsed() < Duration::from_secs(1) {
        let mut now = itimerspec(0, 0);
        unsafe { libc::timerfd_gettime(fd, &mut now) };
        behind += u32::from((now.it_value.tv_sec, now.it_value.tv_nsec as i64) < (0, 0));
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut count = [0u8; 8];
    sys::read(fd, &mut count);
    let (count, due) = (u64::from_ne_bytes(count), t.elapsed().as_nanos() as u64 / 100);
    check!(h, behind == 0, "the time left is never negative: {behind} times");
    // At least half: what is short is what the kernel has yet to look at, on a
    // machine that may be busy.
    check!(h, count <= due && count * 2 >= due, "a read reports what went by: {count} of {due}");
    sys::close(fd);
}

fn main() {
    let mut h = Harness::new();
    unsafe { libc::alarm(60) };
    t_overrun(&mut h);
    t_a_timerfd_counts_what_went_by(&mut h);
    std::process::exit(h.finish());
}
