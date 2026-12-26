//! What a pipe promises a writer that is willing to wait, and one that is not.
//!
//! - A blocking `write` returns once *all* of it is in the pipe, however much
//!   larger than the pipe that is. It returned what fitted, so a program that
//!   does not loop over a blocking write -- which POSIX says it need not --
//!   lost the rest.
//! - `POLLOUT` means a write of `PIPE_BUF` bytes would go in. It meant "at
//!   least one byte of room", and a write of up to `PIPE_BUF` is all or
//!   nothing, so a non-blocking writer was told to try, got `EAGAIN` and was
//!   told to try again, until somebody read.
//! - Writing to a pipe wakes the epoll set watching it. It did so holding the
//!   pipe's lock, which the epoll set takes to ask whether the pipe is ready,
//!   and the two threads stopped for ever.

use guest_tests::{Harness, check, sys};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

const PIPE_BUF: usize = 4096;
const CAPACITY: usize = 65536;

fn pipe(flags: i32) -> (i32, i32) {
    let mut p = [-1; 2];
    unsafe { libc::pipe2(p.as_mut_ptr(), flags) };
    (p[0], p[1])
}

fn nonblocking(fd: i32) {
    unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
}

fn pollout(fd: i32) -> bool {
    let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
    unsafe { libc::poll(&mut p, 1, 0) == 1 && p.revents & libc::POLLOUT != 0 }
}

/// Read `want` bytes or to the end, after `delay`.
fn drain_later(fd: i32, delay: Duration, want: usize) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        let (mut all, mut buf) = (Vec::new(), vec![0u8; 8192]);
        while all.len() < want {
            let n = sys::read(fd, &mut buf);
            if n <= 0 {
                break;
            }
            all.extend_from_slice(&buf[..n as usize]);
        }
        all
    })
}

fn t_a_blocking_write_is_whole(h: &mut Harness) {
    h.group("blocking-write");
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let (r, w) = pipe(0);
    let reader = drain_later(r, Duration::from_millis(100), data.len());
    let n = sys::write(w, &data);
    // Closed before the reader is waited for: a short write would otherwise
    // leave it reading for ever.
    sys::close(w);
    let got = reader.join().unwrap_or_default();
    check!(h, n == data.len() as isize, "write(200000) returns 200000: {n}");
    check!(h, got == data, "and every byte arrives in order: {}", got.len());
    sys::close(r);

    let (r, w) = pipe(0);
    let reader = drain_later(r, Duration::from_millis(100), data.len());
    let (a, b) = data.split_at(70_001);
    let iov = [a, b].map(|s| libc::iovec { iov_base: s.as_ptr() as *mut _, iov_len: s.len() });
    let n = unsafe { libc::writev(w, iov.as_ptr(), 2) };
    sys::close(w);
    let got = reader.join().unwrap_or_default();
    check!(h, n == data.len() as isize && got == data, "writev the same: {n}, {} arrived", got.len());
    sys::close(r);

    // With nobody left to read, what went in is the answer and the next write
    // is the one that says so.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    let (r, w) = pipe(0);
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        sys::close(r)
    });
    let n = sys::write(w, &data);
    check!(h, n == CAPACITY as isize, "a reader that leaves half-way ends it: {n}");
    closer.join().ok();
    let n = sys::write(w, &data);
    check!(h, n == -1 && sys::errno() == libc::EPIPE, "and the next is EPIPE: {n} errno {}", sys::errno());
    sys::close(w);
}

static RAN: AtomicI32 = AtomicI32::new(0);
extern "C" fn handler(_: i32) {
    RAN.fetch_add(1, Ordering::SeqCst);
}

fn t_a_signal_ends_it_with_what_went_in(h: &mut Harness) {
    h.group("blocking-write-and-a-signal");
    let data = vec![7u8; 200_000];
    // `SA_RESTART` changes nothing once bytes have gone: the count is the
    // answer, and restarting would send them twice.
    for (name, flags) in [("no SA_RESTART", 0), ("SA_RESTART", libc::SA_RESTART)] {
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handler as *const () as usize;
            sa.sa_flags = flags;
            libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
        }
        let (r, w) = pipe(0);
        let (pid, tid) = unsafe { (libc::getpid(), libc::syscall(libc::SYS_gettid) as i32) };
        let poker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, libc::SIGUSR1) };
            // Ends the write if the signal does not.
            std::thread::sleep(Duration::from_millis(900));
            sys::close(r)
        });
        let t = Instant::now();
        let n = sys::write(w, &data);
        let took = t.elapsed();
        check!(h, n == CAPACITY as isize, "{name}: the bytes that went in: {n} errno {}", sys::errno());
        check!(h, took < Duration::from_millis(800), "{name}: when the signal came: {took:?}");
        poker.join().ok();
        sys::close(w);
    }
}

fn t_pollout_means_a_write_goes_in(h: &mut Harness) {
    h.group("pollout");
    let (r, w) = pipe(0);
    nonblocking(w);
    let record = [1u8; 1000];
    let mut queued = 0;
    while sys::write(w, &record) == 1000 {
        queued += 1000;
    }
    check!(h, sys::errno() == libc::EAGAIN, "a full pipe is EAGAIN: errno {}", sys::errno());
    check!(h, !pollout(w), "and does not say POLLOUT, with {} bytes of room", CAPACITY - queued);
    // Room for one page, which is what POLLOUT promises.
    let mut sink = vec![0u8; 2 * PIPE_BUF];
    sys::read(r, &mut sink);
    check!(h, pollout(w), "POLLOUT once a page is free");
    let n = sys::write(w, &[2u8; PIPE_BUF]);
    check!(h, n == PIPE_BUF as isize, "and a write of PIPE_BUF goes in: {n}");

    // Asleep rather than trying: what the wrong answer cost was a processor.
    while sys::write(w, &record) == 1000 {}
    let mut p = libc::pollfd { fd: w, events: libc::POLLOUT, revents: 0 };
    let t = Instant::now();
    let n = unsafe { libc::poll(&mut p, 1, 200) };
    check!(h, n == 0 && t.elapsed() >= Duration::from_millis(190), "poll waits: {n} after {:?}", t.elapsed());
    // The epoll set hears about the room when it appears.
    let ep = unsafe { libc::epoll_create1(0) };
    let mut ev = libc::epoll_event { events: libc::EPOLLOUT as u32, u64: 1 };
    unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, w, &mut ev) };
    let reader = drain_later(r, Duration::from_millis(100), 2 * PIPE_BUF);
    let n = unsafe { libc::epoll_wait(ep, &mut ev, 1, 5000) };
    check!(h, n == 1, "epoll_wait(EPOLLOUT) returns when a reader makes room: {n}");
    reader.join().ok();
    for fd in [ep, r, w] {
        sys::close(fd);
    }
}

/// One thread writes, one waits in epoll and reads. In a child, so that a
/// deadlock is a child that has to be killed rather than a suite that stops.
fn t_a_writer_and_an_epoll_waiter(h: &mut Harness) {
    h.group("write-against-epoll");
    let child = unsafe { libc::fork() };
    if child == 0 {
        let (r, w) = pipe(libc::O_NONBLOCK);
        static DONE: AtomicBool = AtomicBool::new(false);
        // Threads made in a child of a fork that had none, so no lock is
        // inherited held.
        let writer = std::thread::spawn(move || {
            while !DONE.load(Ordering::Relaxed) {
                sys::write(w, b"x");
            }
        });
        let ep = unsafe { libc::epoll_create1(0) };
        if ep < 0 {
            DONE.store(true, Ordering::Relaxed);
            writer.join().ok();
            unsafe { libc::_exit(1) };
        }
        let mut ev = libc::epoll_event { events: libc::EPOLLIN as u32, u64: 1 };
        if unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, r, &mut ev) } != 0 {
            DONE.store(true, Ordering::Relaxed);
            writer.join().ok();
            unsafe { libc::_exit(2) };
        }
        let (start, mut buf) = (Instant::now(), [0u8; 4096]);
        let (mut events, mut bytes) = (0usize, 0usize);
        let mut wait_err = false;
        while start.elapsed() < Duration::from_secs(2) {
            let n = unsafe { libc::epoll_wait(ep, &mut ev, 1, 100) };
            if n < 0 {
                if sys::errno() == libc::EINTR {
                    continue;
                }
                wait_err = true;
                break;
            }
            if n == 1 {
                events += 1;
                let k = sys::read(r, &mut buf);
                if k > 0 {
                    bytes += k as usize;
                }
            }
        }
        DONE.store(true, Ordering::Relaxed);
        writer.join().ok();
        unsafe { libc::_exit(if !wait_err && events > 0 && bytes > 0 { 0 } else { 3 }) };
    }
    let (start, mut status) = (Instant::now(), 0);
    let mut reaped = 0;
    while reaped == 0 && start.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(50));
        reaped = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
    }
    check!(h, reaped == child && status == 0,
        "two seconds of writes against epoll_wait end: waitpid {reaped} status {status:#x}");
    if reaped == 0 {
        unsafe { libc::kill(child, libc::SIGKILL) };
    }
}

fn main() {
    let mut h = Harness::new();
    unsafe { libc::alarm(60) };
    // First, while this process has one thread.
    t_a_writer_and_an_epoll_waiter(&mut h);
    t_a_blocking_write_is_whole(&mut h);
    t_a_signal_ends_it_with_what_went_in(&mut h);
    t_pollout_means_a_write_goes_in(&mut h);
    std::process::exit(h.finish());
}
