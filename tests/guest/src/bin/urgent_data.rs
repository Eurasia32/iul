//! TCP's urgent byte: `MSG_OOB`, and who hears that one has come.
//!
//! `poll(POLLPRI)`, `select`'s third set and `epoll`'s `EPOLLPRI` slept through
//! one that came with nothing else. The byte itself could be received; nobody
//! was told that it was there.
//!
//! What ends it matters as much, since a program that asks again after taking
//! the byte and is told the same runs a processor.

use guest_tests::{Harness, check, sys};
use std::time::{Duration, Instant};

const PRI: i32 = libc::POLLPRI as i32;
const IN: i32 = libc::POLLIN as i32;
const SIOCATMARK: i32 = 0x8905;
const WAIT_MS: i32 = 5000;

/// A connection over loopback: the end that sends, and the one that listens.
fn pair() -> (i32, i32) {
    unsafe {
        let s = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as _;
        a.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        libc::bind(s, (&raw const a).cast(), len);
        libc::getsockname(s, (&raw mut a).cast(), &mut len);
        libc::listen(s, 1);
        let c = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        libc::connect(c, (&raw const a).cast(), len);
        let accepted = libc::accept(s, std::ptr::null_mut(), std::ptr::null_mut());
        sys::close(s);
        (c, accepted)
    }
}

fn close(pair: (i32, i32)) {
    sys::close(pair.0);
    sys::close(pair.1);
}

fn send(fd: i32, bytes: &[u8], flags: i32) -> isize {
    unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), flags) }
}

/// What a receive that does not wait answers: the bytes, or the errno.
fn recv(fd: i32, flags: i32) -> Result<String, i32> {
    let mut buf = [0u8; 64];
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), flags | libc::MSG_DONTWAIT) };
    if n < 0 { Err(sys::errno()) } else { Ok(String::from_utf8_lossy(&buf[..n as usize]).into_owned()) }
}

/// The three ways to ask, with one answer: `POLLIN`, `POLLPRI` or both.
#[derive(Clone, Copy, Debug)]
enum Ask {
    Poll,
    Select,
    Epoll,
    EpollEdge,
}
const ALL: [Ask; 4] = [Ask::Poll, Ask::Select, Ask::Epoll, Ask::EpollEdge];

/// One waiter: `epoll` keeps its set from one question to the next.
struct Waiter {
    ask: Ask,
    fd: i32,
    want: i32,
    set: i32,
}

impl Waiter {
    fn new(ask: Ask, fd: i32, want: i32) -> Waiter {
        let mut set = -1;
        if let Ask::Epoll | Ask::EpollEdge = ask {
            let edge = if let Ask::EpollEdge = ask { libc::EPOLLET } else { 0 };
            let mut e = libc::epoll_event { events: (want | edge) as u32, u64: 0 };
            unsafe {
                set = libc::epoll_create1(0);
                libc::epoll_ctl(set, libc::EPOLL_CTL_ADD, fd, &mut e);
            }
        }
        Waiter { ask, fd, want, set }
    }

    fn wait(&self, ms: i32) -> i32 {
        match self.ask {
            Ask::Poll => {
                let mut p = libc::pollfd { fd: self.fd, events: self.want as i16, revents: 0 };
                unsafe { libc::poll(&mut p, 1, ms) };
                p.revents as i32
            }
            Ask::Select => unsafe {
                let (mut r, mut x): (libc::fd_set, libc::fd_set) = (std::mem::zeroed(), std::mem::zeroed());
                if self.want & IN != 0 {
                    libc::FD_SET(self.fd, &mut r);
                }
                if self.want & PRI != 0 {
                    libc::FD_SET(self.fd, &mut x);
                }
                let mut t = libc::timeval { tv_sec: (ms / 1000) as _, tv_usec: (ms % 1000 * 1000) as _ };
                libc::select(self.fd + 1, &mut r, std::ptr::null_mut(), &mut x, &mut t);
                (if libc::FD_ISSET(self.fd, &r) { IN } else { 0 }) | if libc::FD_ISSET(self.fd, &x) { PRI } else { 0 }
            },
            Ask::Epoll | Ask::EpollEdge => {
                let mut e = libc::epoll_event { events: 0, u64: 0 };
                let n = unsafe { libc::epoll_wait(self.set, &mut e, 1, ms) };
                if n > 0 { e.events as i32 } else { 0 }
            }
        }
    }

    fn edge(&self) -> bool {
        matches!(self.ask, Ask::EpollEdge)
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        if self.set >= 0 {
            sys::close(self.set);
        }
    }
}

fn cpu_ms() -> i64 {
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) };
    t.tv_sec as i64 * 1000 + t.tv_nsec as i64 / 1_000_000
}

/// Asleep when it comes, which is when nothing but the byte can wake it.
fn t_alone(h: &mut Harness) {
    h.group("a byte alone");
    for ask in ALL {
        for want in [PRI, PRI | IN] {
            let (tx, rx) = pair();
            let w = Waiter::new(ask, rx, want);
            check!(h, w.wait(50) == 0, "{ask:?} {want:#x}: nothing yet");
            let sender = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                send(tx, b"!", libc::MSG_OOB)
            });
            let t = Instant::now();
            let got = w.wait(WAIT_MS);
            let took = t.elapsed();
            check!(h, sender.join().unwrap() == 1, "{ask:?} {want:#x}: it is sent");
            check!(h, got == PRI, "{ask:?} {want:#x}: urgent, and not input: {got:#x}");
            check!(h, took < Duration::from_millis(900), "{ask:?} {want:#x}: at once: {took:?}");
            let again = w.wait(50);
            check!(h, again == if w.edge() { 0 } else { PRI }, "{ask:?} {want:#x}: until it is taken: {again:#x}");
            let byte = recv(rx, libc::MSG_OOB);
            check!(h, byte.as_deref() == Ok("!"), "{ask:?} {want:#x}: the byte: {byte:?}");
            let after = w.wait(50);
            check!(h, after == 0, "{ask:?} {want:#x}: and then no more: {after:#x}");
            let byte = recv(rx, libc::MSG_OOB);
            check!(h, byte == Err(libc::EINVAL), "{ask:?} {want:#x}: nor can it be had twice: {byte:?}");
            // The next one is news again.
            send(tx, b"?", libc::MSG_OOB);
            let next = w.wait(WAIT_MS);
            check!(h, next == PRI, "{ask:?} {want:#x}: the next: {next:#x}");
            close((tx, rx));
        }
    }
}

/// Taken before the bytes it came after, which is what "urgent" is for. The
/// mark is still ahead then, and stays where it was once it is reached.
fn t_behind_input(h: &mut Harness) {
    h.group("a byte behind input");
    for ask in ALL {
        let (tx, rx) = pair();
        let w = Waiter::new(ask, rx, PRI);
        send(tx, b"ab!", libc::MSG_OOB);
        let got = w.wait(WAIT_MS);
        check!(h, got == PRI, "{ask:?}: {got:#x}");
        let both = Waiter::new(ask, rx, PRI | IN);
        let got = both.wait(WAIT_MS);
        check!(h, got == PRI | IN, "{ask:?}: and there is input: {got:#x}");
        let byte = recv(rx, libc::MSG_OOB);
        check!(h, byte.as_deref() == Ok("!"), "{ask:?}: the byte: {byte:?}");
        let cpu = cpu_ms();
        let got = w.wait(500);
        let cpu = cpu_ms() - cpu;
        check!(h, got == 0, "{ask:?}: taken, with the input unread: {got:#x}");
        check!(h, cpu < 100, "{ask:?}: and the wait sleeps: {cpu} ms of 500");
        let input = recv(rx, 0);
        check!(h, input.as_deref() == Ok("ab"), "{ask:?}: the input, without it: {input:?}");
        let got = w.wait(50);
        check!(h, got == 0, "{ask:?}: at the mark it was at: {got:#x}");
        send(tx, b"?", libc::MSG_OOB);
        let got = w.wait(WAIT_MS);
        check!(h, got == PRI, "{ask:?}: another, alone, at that mark: {got:#x}");
        let byte = recv(rx, libc::MSG_OOB);
        check!(h, byte.as_deref() == Ok("?"), "{ask:?}: which can be taken: {byte:?}");
        let got = w.wait(50);
        check!(h, got == 0, "{ask:?}: once: {got:#x}");
        send(tx, b"cd#", libc::MSG_OOB);
        let got = w.wait(WAIT_MS);
        check!(h, got == PRI, "{ask:?}: a third, behind input: {got:#x}");
        let byte = recv(rx, libc::MSG_OOB);
        let input = recv(rx, 0);
        check!(h, byte.as_deref() == Ok("#") && input.as_deref() == Ok("cd"), "{ask:?}: {byte:?} {input:?}");
        close((tx, rx));
    }
}

fn wait_fionread(fd: i32, want: i32, max_ms: u64) {
    let end = Instant::now() + Duration::from_millis(max_ms);
    loop {
        let mut n: i32 = 0;
        if unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut n) } == 0 && n >= want {
            return;
        }
        if Instant::now() >= end {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Nobody takes it: reading past where it was is the end of it.
fn t_read_past(h: &mut Harness) {
    h.group("reading past it");
    for ask in ALL {
        let (tx, rx) = pair();
        let w = Waiter::new(ask, rx, PRI);
        send(tx, b"ab!", libc::MSG_OOB);
        let got = w.wait(WAIT_MS);
        check!(h, got == PRI, "{ask:?}: {got:#x}");
        send(tx, b"cd", 0);
        // Bounded to 50ms: on real Linux, FIONREAD stops at the urgent mark.
        wait_fionread(rx, 4, 50);
        let input = recv(rx, 0);
        check!(h, input.as_deref() == Ok("ab"), "{ask:?}: a read stops at the mark: {input:?}");
        let fresh = Waiter::new(ask, rx, PRI);
        let got = fresh.wait(50);
        check!(h, got == PRI, "{ask:?}: still there at it: {got:#x}");
        let input = recv(rx, 0);
        check!(h, input.as_deref() == Ok("cd"), "{ask:?}: and the next goes past: {input:?}");
        let got = Waiter::new(ask, rx, PRI).wait(50);
        check!(h, got == 0, "{ask:?}: where it is gone: {got:#x}");
        let byte = recv(rx, libc::MSG_OOB);
        check!(h, byte == Err(libc::EINVAL), "{ask:?}: and cannot be had: {byte:?}");
        close((tx, rx));
    }
}

/// Darwin's peek takes the mark away, and with it the byte.
fn t_peek(h: &mut Harness) {
    h.group("MSG_PEEK");
    for input in [&b""[..], b"ab"] {
        let n = input.len();
        let (tx, rx) = pair();
        let w = Waiter::new(Ask::Poll, rx, PRI);
        send(tx, &[input, b"!"].concat(), libc::MSG_OOB);
        w.wait(WAIT_MS);
        for i in 0..2 {
            let byte = recv(rx, libc::MSG_OOB | libc::MSG_PEEK);
            check!(h, byte.as_deref() == Ok("!"), "peek {i} behind {n}: {byte:?}");
        }
        let got = w.wait(50);
        check!(h, got == PRI, "behind {n}: it is still there: {got:#x}");
        let byte = recv(rx, libc::MSG_OOB);
        check!(h, byte.as_deref() == Ok("!"), "behind {n}: to take: {byte:?}");
        let byte = recv(rx, libc::MSG_OOB | libc::MSG_PEEK);
        check!(h, byte == Err(libc::EINVAL), "behind {n}: once: {byte:?}");
        close((tx, rx));
    }
    // A peek at one and then two more: what is there is the last.
    let (tx, rx) = pair();
    let w = Waiter::new(Ask::Poll, rx, PRI);
    send(tx, b"1", libc::MSG_OOB);
    w.wait(WAIT_MS);
    let first = recv(rx, libc::MSG_OOB | libc::MSG_PEEK);
    send(tx, b"2", libc::MSG_OOB);
    let end = Instant::now() + Duration::from_millis(WAIT_MS as u64);
    while recv(rx, libc::MSG_OOB | libc::MSG_PEEK).as_deref() != Ok("2") && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(1));
    }
    let second = recv(rx, libc::MSG_OOB);
    check!(h, first.as_deref() == Ok("1") && second.as_deref() == Ok("2"), "a new one replaces it: {first:?} {second:?}");
    close((tx, rx));
}

/// The other ways to receive one.
fn t_receive(h: &mut Harness) {
    h.group("how it is received");
    let (tx, rx) = pair();
    let w = Waiter::new(Ask::Poll, rx, PRI);
    // Nothing to take is an error at once, for a caller that would wait too.
    let mut b = [0u8; 4];
    let t = Instant::now();
    let n = unsafe { libc::recv(rx, b.as_mut_ptr().cast(), 4, libc::MSG_OOB) };
    let e = sys::errno();
    check!(h, n == -1 && e == libc::EINVAL && t.elapsed() < Duration::from_millis(500), "none: {n} {e} {:?}", t.elapsed());
    // More room than there is.
    send(tx, b"!", libc::MSG_OOB);
    w.wait(WAIT_MS);
    let mut iov = libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: 4 };
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    let n = unsafe { libc::recvmsg(rx, &mut m, libc::MSG_OOB) };
    check!(h, n == 1 && b[0] == b'!' && m.msg_flags == libc::MSG_OOB, "recvmsg: {n} {:?} {:#x}", b[0] as char, m.msg_flags);
    // And none at all, which takes it.
    send(tx, b"?", libc::MSG_OOB);
    w.wait(WAIT_MS);
    m.msg_iovlen = 0;
    let n = unsafe { libc::recvmsg(rx, &mut m, libc::MSG_OOB) };
    let flags = m.msg_flags;
    check!(h, n == 0 && flags == libc::MSG_OOB | libc::MSG_TRUNC, "with no buffer: {n} {flags:#x}");
    let got = w.wait(50);
    check!(h, got == 0, "and it is gone: {got:#x}");
    close((tx, rx));
    // Of what cannot carry one.
    let udp = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    let r = at_mark(udp).0;
    let e = sys::errno();
    check!(h, r == -1 && e == libc::ENOTTY, "SIOCATMARK of a datagram socket: {r} {e}");
    sys::close(udp);
}

/// `SO_OOBINLINE`: the byte is input, and still marked.
fn t_inline(h: &mut Harness) {
    h.group("SO_OOBINLINE");
    for ask in ALL {
        let (tx, rx) = pair();
        let on = 1i32;
        unsafe { libc::setsockopt(rx, libc::SOL_SOCKET, libc::SO_OOBINLINE, (&raw const on).cast(), 4) };
        let w = Waiter::new(ask, rx, PRI | IN);
        send(tx, b"!", libc::MSG_OOB);
        // Marked first and queued after, by Linux as by Darwin, and a wait can
        // end between the two.
        let first = w.wait(WAIT_MS);
        let both = if first == PRI { first | w.wait(WAIT_MS) } else { first };
        check!(h, first & PRI != 0 && both == PRI | IN, "{ask:?}: both: {first:#x} {both:#x}");
        let byte = recv(rx, libc::MSG_OOB);
        check!(h, byte == Err(libc::EINVAL), "{ask:?}: not to be asked for apart: {byte:?}");
        let input = recv(rx, 0);
        check!(h, input.as_deref() == Ok("!"), "{ask:?}: it is read: {input:?}");
        let got = w.wait(50);
        check!(h, got == 0, "{ask:?}: and gone: {got:#x}");
        close((tx, rx));
    }
}

fn at_mark(fd: i32) -> (i32, i32) {
    let mut at = -1;
    let r = unsafe { libc::ioctl(fd, SIOCATMARK as _, &raw mut at) };
    (r, at)
}

/// Where the mark is, which is how a program that reads up to it knows it is
/// there.
fn t_mark(h: &mut Harness) {
    h.group("SIOCATMARK");
    let (tx, rx) = pair();
    let w = Waiter::new(Ask::Poll, rx, PRI);
    check!(h, at_mark(rx) == (0, 0), "no mark: {:?}", at_mark(rx));
    send(tx, b"ab!", libc::MSG_OOB);
    w.wait(WAIT_MS);
    check!(h, at_mark(rx) == (0, 0), "ahead: {:?}", at_mark(rx));
    recv(rx, 0).ok();
    check!(h, at_mark(rx) == (0, 1), "at it: {:?}", at_mark(rx));
    w.wait(50);
    recv(rx, libc::MSG_OOB | libc::MSG_PEEK).ok();
    check!(h, at_mark(rx) == (0, 1), "a look at the byte does not move it: {:?}", at_mark(rx));
    let byte = recv(rx, libc::MSG_OOB);
    check!(h, byte.as_deref() == Ok("!"), "the byte: {byte:?}");
    check!(h, at_mark(rx) == (0, 1), "taken, at the mark: {:?}", at_mark(rx));
    send(tx, b"cd", 0);
    let _ = Waiter::new(Ask::Poll, rx, IN).wait(WAIT_MS);
    check!(h, at_mark(rx) == (0, 1), "and with input past it: {:?}", at_mark(rx));
    recv(rx, 0).ok();
    check!(h, at_mark(rx) == (0, 0), "past it: {:?}", at_mark(rx));
    close((tx, rx));
}

/// The end of the input is not urgent, and Darwin's `poll` says it is.
fn t_hangup(h: &mut Harness) {
    h.group("a hangup is not one");
    for ask in ALL {
        let (tx, rx) = pair();
        let w = Waiter::new(ask, rx, PRI | IN);
        unsafe { libc::shutdown(tx, libc::SHUT_WR) };
        let got = w.wait(WAIT_MS);
        check!(h, got == IN, "{ask:?}: input to read, which is the end: {got:#x}");
        close((tx, rx));
    }
}

fn main() {
    let mut h = Harness::new();
    unsafe { libc::alarm(120) };
    t_alone(&mut h);
    t_behind_input(&mut h);
    t_read_past(&mut h);
    t_peek(&mut h);
    t_receive(&mut h);
    t_inline(&mut h);
    t_mark(&mut h);
    t_hangup(&mut h);
    std::process::exit(h.finish());
}
