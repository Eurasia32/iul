//! The socket calls and sleeps a signal interrupts, and the two ways that went
//! wrong. `signal_interrupt` asks the same of pipes.
//!
//! **`SA_RESTART`.** Linux restarts a `send` or a `connect` that a handler
//! asking for it interrupted, unless `SO_SNDTIMEO` bounds the wait. Only
//! `recv` and `accept` did here, so a program that installs its handlers with
//! `SA_RESTART` in order never to see `EINTR` saw it.
//!
//! **A signal that arrives as the call begins.** The call blocks on the host,
//! and what ends it is one signal to the host thread. Sent between the last
//! look at what is pending and the host call, that did nothing, and a
//! `SIGTERM` waited out the whole `sleep`. The window is a microsecond or two
//! wide, so it is aimed at: one thread says it is about to call and calls,
//! and the other signals it a varying moment later, a few hundred times.

use guest_tests::{Harness, check, sys};
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

static RAN: AtomicI32 = AtomicI32::new(0);
/// When it last did.
static RAN_AT: AtomicU64 = AtomicU64::new(0);
extern "C" fn handler(_: i32) {
    RAN_AT.store(now(), Ordering::SeqCst);
    RAN.fetch_add(1, Ordering::SeqCst);
}
extern "C" fn nothing(_: i32) {}

fn now() -> u64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn install(restart: bool) {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler as *const () as usize;
        sa.sa_flags = if restart { libc::SA_RESTART } else { 0 };
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
    }
    RAN.store(0, Ordering::SeqCst);
}

fn me() -> (i32, i32) {
    unsafe { (libc::getpid(), libc::syscall(libc::SYS_gettid) as i32) }
}

fn signal((pid, tid): (i32, i32)) {
    unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, libc::SIGUSR1) };
}

/// Signal the caller after 300 ms, by when it is waiting, then run `after`
/// 400 ms later.
fn poke(after: impl FnOnce() + Send + 'static) -> std::thread::JoinHandle<()> {
    let who = me();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        signal(who);
        std::thread::sleep(Duration::from_millis(400));
        after();
    })
}

fn pair() -> (i32, i32) {
    let mut sv = [-1; 2];
    unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
    (sv[0], sv[1])
}

fn fill(fd: i32) {
    let b = [0u8; 16384];
    while unsafe { libc::send(fd, b.as_ptr().cast(), b.len(), libc::MSG_DONTWAIT) } > 0 {}
}

fn empty(fd: i32) {
    let mut b = vec![0u8; 65536];
    while unsafe { libc::recv(fd, b.as_mut_ptr().cast(), b.len(), libc::MSG_DONTWAIT) } > 0 {}
}

fn send_timeout(fd: i32, ms: i64) {
    let tv = libc::timeval { tv_sec: (ms / 1000) as _, tv_usec: (ms % 1000 * 1000) as _ };
    unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, (&raw const tv).cast(), size_of_val(&tv) as _) };
}

/// The two spellings of a one-byte send that `write` does not share a path with.
fn senders() -> [(&'static str, fn(i32) -> isize); 3] {
    [
        ("send", |fd| unsafe { libc::send(fd, b"q".as_ptr().cast(), 1, 0) }),
        ("sendmsg", |fd| unsafe {
            let iov = libc::iovec { iov_base: b"q".as_ptr() as *mut _, iov_len: 1 };
            let mut m: libc::msghdr = std::mem::zeroed();
            m.msg_iov = std::ptr::from_ref(&iov).cast_mut();
            m.msg_iovlen = 1;
            libc::sendmsg(fd, &m, 0)
        }),
        ("write", |fd| sys::write(fd, b"q")),
    ]
}

fn t_send(h: &mut Harness) {
    h.group("send");
    for (name, one) in senders() {
        let (tx, rx) = pair();
        fill(tx);
        // The host has a flag of this name and reads it only when receiving, so
        // this was a send that never returned.
        check!(h, sys::errno() == libc::EAGAIN, "MSG_DONTWAIT and no room is EAGAIN: errno {}", sys::errno());
        install(true);
        let t = poke(move || empty(rx));
        let n = one(tx);
        let e = sys::errno();
        t.join().ok();
        check!(h, n == 1, "{name} with SA_RESTART carries on until there is room: {n} errno {e}");
        check!(h, RAN.load(Ordering::SeqCst) == 1, "{name}: and the handler ran: {}", RAN.load(Ordering::SeqCst));

        fill(tx);
        install(false);
        let t = poke(move || empty(rx));
        let n = one(tx);
        let e = sys::errno();
        t.join().ok();
        check!(h, n == -1 && e == libc::EINTR, "{name} without it is EINTR: {n} errno {e}");

        // A bounded wait is not restarted: from the top it would never end.
        fill(tx);
        install(true);
        send_timeout(tx, 5000);
        let t = poke(move || empty(rx));
        let n = one(tx);
        let e = sys::errno();
        t.join().ok();
        check!(h, n == -1 && e == libc::EINTR, "{name} under SO_SNDTIMEO is EINTR even so: {n} errno {e}");

        fill(tx);
        send_timeout(tx, 200);
        let t = Instant::now();
        let n = one(tx);
        let (e, took) = (sys::errno(), t.elapsed());
        check!(h, n == -1 && e == libc::EAGAIN, "{name}: and running out is EAGAIN: {n} errno {e}");
        check!(h, took > Duration::from_millis(150) && took < Duration::from_millis(900), "{name}: when it runs out: {took:?}");
        sys::close(tx);
        sys::close(rx);
    }

    // A send that has moved something answers how much, restart or not.
    let (tx, rx) = pair();
    install(true);
    let data = vec![3u8; 4 << 20];
    let t = poke(move || empty(rx));
    let n = unsafe { libc::send(tx, data.as_ptr().cast(), data.len(), 0) };
    t.join().ok();
    check!(h, n > 0 && n < data.len() as isize, "a part-way send answers what went: {n}");
    sys::close(tx);
    sys::close(rx);

    // And one nobody interrupts sends everything, however long that takes.
    let (tx, rx) = pair();
    let reader = std::thread::spawn(move || {
        let (mut b, mut total) = (vec![0u8; 65536], 0);
        loop {
            let n = sys::read(rx, &mut b);
            if n <= 0 {
                sys::close(rx);
                return total;
            }
            total += n as usize;
        }
    });
    let n = unsafe { libc::send(tx, data.as_ptr().cast(), data.len(), 0) };
    sys::close(tx);
    check!(h, n == data.len() as isize, "a blocking send is whole: {n}");
    check!(h, reader.join().ok() == Some(data.len()), "and all of it arrives");
}

fn t_connect(h: &mut Harness) {
    h.group("connect");
    // A listener whose queue is full leaves the next connect waiting.
    let mut name: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    name.sin_family = libc::AF_INET as _;
    name.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let listener = unsafe {
        let l = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        libc::bind(l, (&raw const name).cast(), len);
        libc::listen(l, 1);
        libc::getsockname(l, (&raw mut name).cast(), &mut len);
        l
    };
    let connect = |fd: i32| unsafe { libc::connect(fd, (&raw const name).cast(), len) };
    let socket = |flags: i32| unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | flags, 0) };
    let mut queued = Vec::new();
    let mut full = false;
    for _ in 0..200 {
        let fd = socket(libc::SOCK_NONBLOCK);
        connect(fd);
        queued.push(fd);
        let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        if unsafe { libc::poll(&mut p, 1, 50) } == 0 {
            full = true;
            break;
        }
    }
    check!(h, full, "a connect waits once the queue is full, after {}", queued.len());
    if full {
        let accept_all = move || {
            unsafe { libc::fcntl(listener, libc::F_SETFL, libc::O_NONBLOCK) };
            for _ in 0..300 {
                let fd = unsafe { libc::accept(listener, std::ptr::null_mut(), std::ptr::null_mut()) };
                if fd >= 0 {
                    sys::close(fd);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let fd = socket(0);
        install(false);
        let t = poke(|| ());
        let r = connect(fd);
        let e = sys::errno();
        t.join().ok();
        check!(h, r == -1 && e == libc::EINTR, "connect without SA_RESTART is EINTR: {r} errno {e}");
        sys::close(fd);

        let fd = socket(0);
        send_timeout(fd, 300);
        let t = Instant::now();
        let r = connect(fd);
        let (e, took) = (sys::errno(), t.elapsed());
        check!(h, r == -1 && e == libc::EINPROGRESS, "SO_SNDTIMEO bounds a connect: {r} errno {e}");
        check!(h, took > Duration::from_millis(250) && took < Duration::from_millis(1500), "to its length: {took:?}");
        sys::close(fd);

        let fd = socket(0);
        install(true);
        let t = poke(accept_all);
        let r = connect(fd);
        let e = sys::errno();
        check!(h, r == 0, "connect with SA_RESTART carries on until it is accepted: {r} errno {e}");
        check!(h, RAN.load(Ordering::SeqCst) == 1, "and the handler ran: {}", RAN.load(Ordering::SeqCst));
        let r = connect(fd);
        check!(h, r == -1 && sys::errno() == libc::EISCONN, "it is connected: {r} errno {}", sys::errno());
        t.join().ok();
        sys::close(fd);
    }
    for fd in queued {
        sys::close(fd);
    }
    // A refusal is reported by the call that waited for it, blocking or not.
    sys::close(listener);
    let fd = socket(0);
    let r = connect(fd);
    check!(h, r == -1 && sys::errno() == libc::ECONNREFUSED, "a refused connect says so: {r} errno {}", sys::errno());
    sys::close(fd);
}

/// Whether a call waits is its own description's to say. The host's `accept`
/// hands the listener's flag on, and Linux's does not.
fn t_an_accepted_socket_waits(h: &mut Harness) {
    h.group("accepted");
    let mut name: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    name.sin_family = libc::AF_INET as _;
    name.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
    let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let (listener, client, served) = unsafe {
        let l = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0);
        libc::bind(l, (&raw const name).cast(), len);
        libc::listen(l, 1);
        libc::getsockname(l, (&raw mut name).cast(), &mut len);
        let c = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        libc::connect(c, (&raw const name).cast(), len);
        let mut p = libc::pollfd { fd: l, events: libc::POLLIN, revents: 0 };
        libc::poll(&mut p, 1, 2000);
        (l, c, libc::accept(l, std::ptr::null_mut(), std::ptr::null_mut()))
    };
    check!(h, served >= 0, "accept: errno {}", sys::errno());
    let flags = unsafe { libc::fcntl(served, libc::F_GETFL) };
    check!(h, flags & libc::O_NONBLOCK == 0, "from a non-blocking listener, a blocking one: {flags:#o}");
    let tv = libc::timeval { tv_sec: 0, tv_usec: 200_000 };
    unsafe { libc::setsockopt(served, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const tv).cast(), size_of_val(&tv) as _) };
    let t = Instant::now();
    let n = sys::read(served, &mut [0u8; 1]);
    let took = t.elapsed();
    check!(h, n == -1 && took > Duration::from_millis(150), "and it waits as one: {n} after {took:?}");
    let n = unsafe { libc::accept(listener, std::ptr::null_mut(), std::ptr::null_mut()) };
    check!(h, n == -1 && sys::errno() == libc::EAGAIN, "while the listener does not: {n} errno {}", sys::errno());
    for fd in [listener, client, served] {
        sys::close(fd);
    }
}

/// The caller is about to block: 0 for not yet, then a new number each time.
static ENTERING: AtomicU32 = AtomicU32::new(0);
/// And its handler has run and it is back.
static LEFT: AtomicU32 = AtomicU32::new(0);

/// How long a signal that a call slept through waits for its handler here, and
/// how long one may take that did not.
const PRODDED: Duration = Duration::from_millis(500);
const PROMPT: Duration = Duration::from_millis(400);

/// Run `call`, which blocks unless a signal ends it, `rounds` times with a
/// signal aimed at its beginning. Answers how many times the handler had to
/// wait for the call.
///
/// What is measured is from the signal to the handler. Not how long the call
/// took: a signal that arrives after the last look at `RAN` and before the call
/// has run its handler by the time the call begins, and nothing is wrong with a
/// call that then blocks -- it is what `ppoll` is for. A second signal ends
/// those, and a call that did sleep through the first.
fn aim(rounds: u32, mut call: impl FnMut()) -> u32 {
    install(false);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = nothing as *const () as usize;
        libc::sigaction(libc::SIGUSR2, &sa, std::ptr::null_mut());
    }
    ENTERING.store(0, Ordering::SeqCst);
    LEFT.store(0, Ordering::SeqCst);
    let (pid, tid) = me();
    let archer = std::thread::spawn(move || {
        let mut late = 0;
        for round in 1..=rounds {
            while ENTERING.load(Ordering::Acquire) != round {
                std::hint::spin_loop();
            }
            // From at once to some tens of microseconds, a few steps at a time.
            for _ in 0..(round % 97) * 4 {
                std::hint::spin_loop();
            }
            let (sent, mut prod) = (now(), now() + PRODDED.as_nanos() as u64);
            signal((pid, tid));
            while LEFT.load(Ordering::Acquire) != round {
                if now() >= prod {
                    unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, libc::SIGUSR2) };
                    prod = now() + PRODDED.as_nanos() as u64;
                }
                std::hint::spin_loop();
            }
            late += u32::from(RAN_AT.load(Ordering::SeqCst).saturating_sub(sent) >= PROMPT.as_nanos() as u64);
        }
        late
    });
    for round in 1..=rounds {
        let ran = RAN.load(Ordering::SeqCst);
        ENTERING.store(round, Ordering::Release);
        while RAN.load(Ordering::SeqCst) == ran {
            call();
        }
        LEFT.store(round, Ordering::Release);
    }
    archer.join().unwrap_or(rounds)
}

fn t_a_signal_as_the_call_begins(h: &mut Harness) {
    h.group("at-the-start");
    const ROUNDS: u32 = 500;

    let late = aim(ROUNDS, || unsafe {
        let ts = libc::timespec { tv_sec: 20, tv_nsec: 0 };
        libc::nanosleep(&ts, std::ptr::null_mut());
    });
    check!(h, late == 0, "nanosleep slept through {late} signals of {ROUNDS}");

    let listener = unsafe {
        let l = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        libc::listen(l, 1);
        l
    };
    let late = aim(ROUNDS, || unsafe {
        libc::accept(listener, std::ptr::null_mut(), std::ptr::null_mut());
    });
    check!(h, late == 0, "accept slept through {late} signals of {ROUNDS}");
    sys::close(listener);

    let (tx, rx) = pair();
    fill(tx);
    let late = aim(ROUNDS, || unsafe {
        libc::send(tx, b"q".as_ptr().cast(), 1, 0);
    });
    check!(h, late == 0, "send slept through {late} signals of {ROUNDS}");
    sys::close(tx);
    sys::close(rx);
}

fn main() {
    let mut h = Harness::new();
    unsafe { libc::alarm(100) };
    t_a_signal_as_the_call_begins(&mut h);
    t_connect(&mut h);
    t_an_accepted_socket_waits(&mut h);
    t_send(&mut h);
    std::process::exit(h.finish());
}
