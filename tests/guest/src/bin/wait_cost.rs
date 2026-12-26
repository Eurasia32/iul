//! A wait that has nothing to report has to sleep.
//!
//! What a blocked `poll`, `select` or `epoll_wait` returns is asserted all over
//! this suite. What it *costs* was not, and both kinds of wait here ran a whole
//! processor for as long as they waited while every answer they gave was right:
//!
//! - `poll(POLLIN)` on an idle socket asked the host about writability too, and
//!   an idle socket is writable, so the host answered at once, for ever.
//! - an epoll set watching a socket for something other than input still kept a
//!   level-triggered host watch on its input, to hear about a hangup, so one
//!   unread byte did the same.
//!
//! So each case is a wait of a second that ends in nothing, and what is
//! asserted is the thread's own CPU time. Wall time cannot tell the two apart:
//! a spin ends on its deadline too.
//!
//! The other half is that narrowing what the host is asked for must not lose
//! what `poll` reports unasked, so each narrow wait is followed by the hangup
//! it still has to hear about.

use guest_tests::{Harness, check, sys};
use std::time::{Duration, Instant};

/// How long a wait with nothing to report is left, and how much of a processor
/// it may use. A spin uses all of it; a wait that sleeps uses well under a
/// millisecond, and the room is for a loaded machine.
const WAIT_MS: i32 = 1000;
const BUDGET: Duration = Duration::from_millis(250);

fn thread_cpu() -> Duration {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// Run a wait that should time out, and say what it answered and cost.
fn cost(wait: impl FnOnce() -> i32) -> (i32, Duration, Duration) {
    let (cpu, wall) = (thread_cpu(), Instant::now());
    let n = wait();
    (n, thread_cpu() - cpu, wall.elapsed())
}

#[track_caller]
fn sleeps(h: &mut Harness, what: &str, expect_ms: i32, wait: impl FnOnce() -> i32) {
    let (n, cpu, wall) = cost(wait);
    let min_wall = Duration::from_millis((expect_ms as u64).saturating_mul(8) / 10);
    check!(h, n == 0, "{what}: nothing is ready, so the wait times out: {n} errno {}", sys::errno());
    check!(h, wall >= min_wall, "{what}: waited for the timeout: {wall:?} < {min_wall:?}");
    check!(h, cpu < BUDGET, "{what}: and sleeps until then: {cpu:?} of CPU in {wall:?}");
}

fn poll(fd: i32, events: i16, ms: i32) -> (i32, i16) {
    let mut p = libc::pollfd { fd, events, revents: 0 };
    let n = unsafe { libc::poll(&mut p, 1, ms) };
    (n, p.revents)
}

fn select_read(fd: i32, ms: i32) -> i32 {
    unsafe {
        let mut set: libc::fd_set = std::mem::zeroed();
        libc::FD_SET(fd, &mut set);
        let mut tv = libc::timeval { tv_sec: (ms / 1000).into(), tv_usec: (ms % 1000 * 1000).into() };
        libc::select(fd + 1, &mut set, std::ptr::null_mut(), std::ptr::null_mut(), &mut tv)
    }
}

fn select_except(fd: i32, ms: i32) -> i32 {
    unsafe {
        let mut set: libc::fd_set = std::mem::zeroed();
        libc::FD_SET(fd, &mut set);
        let mut tv = libc::timeval { tv_sec: (ms / 1000).into(), tv_usec: (ms % 1000 * 1000).into() };
        libc::select(fd + 1, std::ptr::null_mut(), std::ptr::null_mut(), &mut set, &mut tv)
    }
}

fn unix_pair() -> [i32; 2] {
    let mut sv = [-1; 2];
    unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
    sv
}

fn loopback(ty: i32) -> (i32, libc::sockaddr_in) {
    unsafe {
        let fd = libc::socket(libc::AF_INET, ty, 0);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as _;
        a.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        libc::bind(fd, (&raw const a).cast(), len);
        libc::getsockname(fd, (&raw mut a).cast(), &mut len);
        (fd, a)
    }
}

fn tcp_pair() -> [i32; 2] {
    unsafe {
        let (l, a) = loopback(libc::SOCK_STREAM);
        libc::listen(l, 1);
        let c = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        libc::connect(c, (&raw const a).cast(), size_of::<libc::sockaddr_in>() as _);
        let s = libc::accept(l, std::ptr::null_mut(), std::ptr::null_mut());
        libc::close(l);
        [c, s]
    }
}

/// Write until the socket takes no more and goes on taking no more, so that it
/// is not writable. A TCP socket that has just refused has room again as soon as
/// the other end has what was on its way, and a receive buffer that grows.
fn fill(fd: i32) {
    let b = [0u8; 16384];
    for _ in 0..500 {
        while unsafe { libc::send(fd, b.as_ptr().cast(), b.len(), libc::MSG_DONTWAIT) } > 0 {}
        if poll(fd, libc::POLLOUT, 100).0 == 0 {
            return;
        }
    }
}

fn epoll_with(fd: i32, events: u32) -> i32 {
    unsafe {
        let ep = libc::epoll_create1(0);
        let mut ev = libc::epoll_event { events, u64: 7 };
        libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, fd, &mut ev);
        ep
    }
}

fn epoll_wait(ep: i32, ms: i32) -> (i32, u32) {
    let mut ev = [libc::epoll_event { events: 0, u64: 0 }; 4];
    let n = unsafe { libc::epoll_wait(ep, ev.as_mut_ptr(), 4, ms) };
    (n, if n > 0 { ev[0].events } else { 0 })
}

/// `poll`, `select`: an idle socket is writable, and nobody asked.
fn t_idle_sockets(h: &mut Harness) {
    h.group("idle-socket");
    let (udp, _) = loopback(libc::SOCK_DGRAM);
    let (unix, tcp) = (unix_pair(), tcp_pair());
    for (name, fd) in [("unix", unix[0]), ("TCP", tcp[0]), ("UDP", udp)] {
        sleeps(h, &format!("poll(POLLIN) on an idle {name} socket"), WAIT_MS, || poll(fd, libc::POLLIN, WAIT_MS).0);
    }
    sleeps(h, "select for reading on an idle TCP socket", WAIT_MS, || select_read(tcp[0], WAIT_MS));
    let ep = epoll_with(tcp[0], libc::EPOLLIN as u32);
    sleeps(h, "epoll_wait(EPOLLIN) on an idle TCP socket", WAIT_MS, || epoll_wait(ep, WAIT_MS).0);

    // And it is still woken by what it did ask for.
    let peer = tcp[1];
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        sys::write(peer, b"x")
    });
    let t = Instant::now();
    let (n, revents) = poll(tcp[0], libc::POLLIN, 5000);
    check!(h, n == 1 && revents == libc::POLLIN, "a byte ends the wait: {n} revents {revents:#x}");
    check!(h, t.elapsed() < Duration::from_millis(900), "when it arrives: {:?}", t.elapsed());
    writer.join().ok();
    for fd in [ep, udp, unix[0], unix[1], tcp[0], tcp[1]] {
        sys::close(fd);
    }
}

/// A `poll` for something else, with a byte nobody asked about waiting.
fn t_poll_other_interest(h: &mut Harness) {
    h.group("poll-unread");
    let sv = unix_pair();
    fill(sv[0]);
    sys::write(sv[1], b"x");
    sleeps(h, "poll(POLLOUT) on a full socket with unread input", WAIT_MS, || poll(sv[0], libc::POLLOUT, WAIT_MS).0);
    sleeps(h, "poll(0) with unread input", WAIT_MS, || poll(sv[0], 0, WAIT_MS).0);
    sleeps(h, "poll(POLLPRI) with unread input", WAIT_MS, || poll(sv[0], libc::POLLPRI, WAIT_MS).0);
    sleeps(h, "poll(POLLRDHUP) with unread input", WAIT_MS, || poll(sv[0], libc::POLLRDHUP, WAIT_MS).0);
    sleeps(h, "select(exceptfds) with unread input", WAIT_MS, || select_except(sv[0], WAIT_MS));

    for (name, events) in [("POLLOUT", libc::POLLOUT), ("0", 0), ("POLLRDHUP", libc::POLLRDHUP)] {
        let sv = unix_pair();
        fill(sv[0]);
        sys::write(sv[1], b"x");
        let peer = sv[1];
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            sys::close(peer)
        });
        let t = Instant::now();
        let (n, revents) = poll(sv[0], events, 5000);
        check!(h, n == 1 && revents & libc::POLLHUP != 0,
            "poll({name}) hears the peer close: {n} revents {revents:#x} after {:?}", t.elapsed());
        check!(h, t.elapsed() < Duration::from_millis(2500), "poll({name}): and soon: {:?}", t.elapsed());
        closer.join().ok();
        sys::close(sv[0]);
    }

    // The end of the input is what POLLRDHUP is for, with input before it or
    // without, and it is not the end of the connection.
    for (kind, sv) in [("unix", unix_pair()), ("TCP", tcp_pair())] {
        for unread in [false, true] {
            if unread {
                sys::write(sv[1], b"x");
                std::thread::sleep(Duration::from_millis(20));
            }
            let what = format!("poll(POLLRDHUP) on a {kind} socket, unread input {unread}");
            sleeps(h, &what, WAIT_MS / 2, || poll(sv[0], libc::POLLRDHUP, WAIT_MS / 2).0);
        }
        let mut byte = [0u8];
        sys::read(sv[0], &mut byte);
        let peer = sv[1];
        let shutter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            unsafe { libc::shutdown(peer, libc::SHUT_WR) }
        });
        let t = Instant::now();
        let (n, revents) = poll(sv[0], libc::POLLRDHUP, 5000);
        check!(h, n == 1 && revents == libc::POLLRDHUP, "{kind}: a half-close ends the wait: {n} revents {revents:#x}");
        check!(h, t.elapsed() < Duration::from_millis(900), "{kind}: when it happens: {:?}", t.elapsed());
        shutter.join().ok();
        sys::close(sv[0]);
        sys::close(sv[1]);
    }
    sys::close(sv[0]);
    sys::close(sv[1]);
}

/// The same for a level-triggered epoll set, which is what an event loop that
/// has stopped reading a connection looks like.
fn t_epoll_other_interest(h: &mut Harness) {
    h.group("epoll-unread");
    for (name, events) in [
        ("EPOLLOUT", libc::EPOLLOUT as u32),
        ("0", 0),
        ("EPOLLRDHUP", libc::EPOLLRDHUP as u32),
    ] {
        for (kind, sv) in [("unix", unix_pair()), ("TCP", tcp_pair())] {
            // The input first: what the other end sends acknowledges what this
            // one had sent, and Darwin's send buffer grows by some 16 KB then.
            sys::write(sv[1], b"x");
            std::thread::sleep(Duration::from_millis(20));
            fill(sv[0]);
            let ep = epoll_with(sv[0], events);
            // What it said, if it said anything, and whether that was so.
            let mut said = None;
            let mut wait = |ms| {
                let (n, events) = epoll_wait(ep, ms);
                if n > 0 {
                    let sent = unsafe { libc::send(sv[0], b"z".as_ptr().cast(), 1, libc::MSG_DONTWAIT) };
                    said = Some(format!("events {events:#x}, and a send then answers {sent} errno {}", sys::errno()));
                }
                n
            };
            sleeps(h, &format!("epoll_wait({name}) on a {kind} socket with unread input"), WAIT_MS, || wait(WAIT_MS));
            // More input is not a reason to report anything either.
            sys::write(sv[1], b"y");
            std::thread::sleep(Duration::from_millis(20));
            fill(sv[0]);
            sleeps(h, &format!("epoll_wait({name}) on a {kind} socket after more of it"), WAIT_MS / 2, || wait(WAIT_MS / 2));
            check!(h, said.is_none(), "epoll_wait({name}) on a {kind} socket: {}", said.unwrap_or_default());
            if kind == "unix" {
                let peer = sv[1];
                let closer = std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(100));
                    sys::close(peer)
                });
                let t = Instant::now();
                let (n, got) = epoll_wait(ep, 5000);
                check!(h, n == 1 && got & libc::EPOLLHUP as u32 != 0,
                    "epoll_wait({name}) hears the peer close: {n} events {got:#x}");
                check!(h, t.elapsed() < Duration::from_millis(900), "when it does: {:?}", t.elapsed());
                closer.join().ok();
            } else {
                sys::close(sv[1]);
            }
            sys::close(ep);
            sys::close(sv[0]);
        }
    }

    // Asking for the input again finds what was there all along.
    let sv = unix_pair();
    fill(sv[0]);
    sys::write(sv[1], b"x");
    let ep = epoll_with(sv[0], libc::EPOLLOUT as u32);
    check!(h, epoll_wait(ep, 50).0 == 0, "nothing while only EPOLLOUT is wanted");
    let mut ev = libc::epoll_event { events: libc::EPOLLIN as u32, u64: 7 };
    unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_MOD, sv[0], &mut ev) };
    for pass in 1..=3 {
        let (n, got) = epoll_wait(ep, 1000);
        check!(h, n == 1 && got == libc::EPOLLIN as u32,
            "level-triggered input is reported every time, pass {pass}: {n} {got:#x}");
    }
    sys::close(ep);
    sys::close(sv[0]);
    sys::close(sv[1]);
}

/// Both directions closed is a hangup, and the second half can be this end's
/// own doing.
fn t_own_shutdown_completes_the_hangup(h: &mut Harness) {
    h.group("own-shutdown");
    for (kind, sv) in [("unix", unix_pair()), ("TCP", tcp_pair())] {
        let ep = epoll_with(sv[0], 0);
        unsafe { libc::shutdown(sv[1], libc::SHUT_WR) };
        std::thread::sleep(Duration::from_millis(20));
        check!(h, epoll_wait(ep, 100).0 == 0, "{kind}: a half-close alone is not a hangup");
        let fd = sv[0];
        let shutter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            unsafe { libc::shutdown(fd, libc::SHUT_WR) }
        });
        let t = Instant::now();
        let (n, got) = epoll_wait(ep, 5000);
        check!(h, n == 1 && got & libc::EPOLLHUP as u32 != 0, "{kind}: both halves are: {n} {got:#x}");
        check!(h, t.elapsed() < Duration::from_millis(900), "{kind}: at once: {:?}", t.elapsed());
        shutter.join().ok();
        for fd in [ep, sv[0], sv[1]] {
            sys::close(fd);
        }
    }
}

fn main() {
    let mut h = Harness::new();
    unsafe { libc::alarm(100) };
    t_idle_sockets(&mut h);
    t_poll_other_interest(&mut h);
    t_epoll_other_interest(&mut h);
    t_own_shutdown_completes_the_hangup(&mut h);
    std::process::exit(h.finish());
}
