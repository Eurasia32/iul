//! How much a receive takes: `MSG_WAITALL`, `MSG_PEEK` with it, and
//! `recvmmsg`'s `MSG_WAITFORONE`.
//!
//! Every one of these returned success with the wrong amount:
//!
//! - `recv(MSG_PEEK | MSG_WAITALL)` added what it peeked to what it had peeked
//!   before, and a peek starts from the beginning every time, so it answered
//!   ten bytes reading `hellohello`;
//! - `recvmsg(MSG_WAITALL)` returned with the first bytes to arrive;
//! - `recvmmsg(MSG_WAITFORONE)` waited for every message it had room for;
//! - `recvmmsg` stopped at an empty datagram.

use guest_tests::{Harness, check, sys};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const WAITFORONE: i32 = 0x10000;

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

fn connected(ty: i32) -> (i32, i32) {
    unsafe {
        let (s, a) = loopback(ty);
        let c = libc::socket(libc::AF_INET, ty, 0);
        if ty == libc::SOCK_STREAM {
            libc::listen(s, 1);
        }
        libc::connect(c, (&raw const a).cast(), size_of::<libc::sockaddr_in>() as _);
        if ty != libc::SOCK_STREAM {
            return (c, s);
        }
        let accepted = libc::accept(s, std::ptr::null_mut(), std::ptr::null_mut());
        sys::close(s);
        (c, accepted)
    }
}

/// Each piece after its own pause. The socket closes at the end if asked.
fn later(fd: i32, pieces: &'static [(u64, &'static [u8])], shut: bool) -> JoinHandle<()> {
    std::thread::spawn(move || {
        for (ms, bytes) in pieces {
            std::thread::sleep(Duration::from_millis(*ms));
            sys::write(fd, bytes);
        }
        if shut {
            unsafe { libc::shutdown(fd, libc::SHUT_WR) };
        }
    })
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).escape_debug().to_string()
}

/// `recvmsg` into vectors of the given sizes.
fn recvmsg(fd: i32, sizes: &[usize], flags: i32) -> (isize, Vec<u8>) {
    let mut bufs: Vec<Vec<u8>> = sizes.iter().map(|&n| vec![0u8; n]).collect();
    let mut iov: Vec<libc::iovec> =
        bufs.iter_mut().map(|b| libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: b.len() }).collect();
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = iov.as_mut_ptr();
    m.msg_iovlen = iov.len() as _;
    let n = unsafe { libc::recvmsg(fd, &mut m, flags) };
    let mut all = bufs.concat();
    all.truncate(n.max(0) as usize);
    (n, all)
}

fn t_waitall(h: &mut Harness) {
    h.group("waitall");
    let (tx, rx) = connected(libc::SOCK_STREAM);
    let mut buf = [0u8; 10];

    sys::write(tx, b"hello");
    let w = later(tx, &[(150, b"WORLD")], false);
    let n = unsafe { libc::recv(rx, buf.as_mut_ptr().cast(), 10, libc::MSG_PEEK | libc::MSG_WAITALL) };
    check!(h, n == 10 && &buf == b"helloWORLD", "a waiting peek sees both halves once: {n} {}", text(&buf));
    w.join().ok();
    buf.fill(0);
    let n = unsafe { libc::recv(rx, buf.as_mut_ptr().cast(), 10, 0) };
    check!(h, n == 10 && &buf == b"helloWORLD", "and takes neither: {n} {}", text(&buf));

    sys::write(tx, b"hello");
    let w = later(tx, &[(100, b"WO"), (100, b"RLD!")], false);
    let (n, got) = recvmsg(rx, &[3, 4, 3], libc::MSG_WAITALL);
    check!(h, n == 10 && got == b"helloWORLD", "recvmsg waits for every vector: {n} {}", text(&got));
    w.join().ok();
    let (n, got) = recvmsg(rx, &[3, 4, 3], 0);
    check!(h, n == 1 && got == b"!", "and leaves what is past them: {n} {}", text(&got));

    sys::write(tx, b"hello");
    let w = later(tx, &[(100, b"WORLD")], false);
    let (n, got) = recvmsg(rx, &[3, 7], libc::MSG_PEEK | libc::MSG_WAITALL);
    check!(h, n == 10 && got == b"helloWORLD", "recvmsg peeking the same: {n} {}", text(&got));
    w.join().ok();
    recvmsg(rx, &[10], 0);

    // The end of the stream and a non-blocking call are both a short answer.
    sys::write(tx, b"hello");
    // Written is not arrived.
    let mut p = libc::pollfd { fd: rx, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut p, 1, 2000) };
    let (n, got) = recvmsg(rx, &[10], libc::MSG_WAITALL | libc::MSG_DONTWAIT);
    check!(h, n == 5 && got == b"hello", "MSG_DONTWAIT does not wait for the rest: {n} {}", text(&got));
    let w = later(tx, &[(0, b"bye"), (100, b"!")], true);
    let n = unsafe { libc::recv(rx, buf.as_mut_ptr().cast(), 10, libc::MSG_PEEK | libc::MSG_WAITALL) };
    check!(h, n == 4 && &buf[..4] == b"bye!", "a peek ends with the stream: {n} {}", text(&buf[..4]));
    w.join().ok();
    let (n, got) = recvmsg(rx, &[2, 8], libc::MSG_WAITALL);
    check!(h, n == 4 && got == b"bye!", "and so does a receive: {n} {}", text(&got));
    sys::close(tx);
    sys::close(rx);
}

/// A wait for the whole length is one wait: `SO_RCVTIMEO` runs from the call.
fn t_one_timeout_for_the_whole_call(h: &mut Harness) {
    h.group("waitall-timeout");
    for (name, peek) in [("recv", 0), ("a peek", libc::MSG_PEEK)] {
        let (tx, rx) = connected(libc::SOCK_STREAM);
        let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
        unsafe { libc::setsockopt(rx, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const tv).cast(), size_of_val(&tv) as _) };
        let w = later(tx, &[(0, b"a"), (500, b"b"), (1000, b"c")], false);
        let mut buf = [0u8; 10];
        let t = Instant::now();
        let n = unsafe { libc::recv(rx, buf.as_mut_ptr().cast(), 10, libc::MSG_WAITALL | peek) };
        let took = t.elapsed();
        check!(h, n == 2 && &buf[..2] == b"ab", "{name}: what had arrived in a second: {n} {}", text(&buf));
        check!(h, took > Duration::from_millis(950) && took < Duration::from_millis(1450), "{name}: {took:?}");
        w.join().ok();
        sys::close(tx);
        sys::close(rx);
    }
}

fn recvmmsg(fd: i32, count: usize, flags: i32) -> (i32, Vec<Vec<u8>>) {
    let mut bufs = vec![[0u8; 16]; count];
    let mut iov: Vec<libc::iovec> =
        bufs.iter_mut().map(|b| libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: 16 }).collect();
    let mut m: Vec<libc::mmsghdr> = (0..count).map(|_| unsafe { std::mem::zeroed() }).collect();
    for (m, iov) in m.iter_mut().zip(&mut iov) {
        m.msg_hdr.msg_iov = iov;
        m.msg_hdr.msg_iovlen = 1;
    }
    let n = unsafe { libc::syscall(libc::SYS_recvmmsg, fd, m.as_mut_ptr(), count, flags, 0) } as i32;
    let got = (0..n.max(0) as usize).map(|i| bufs[i][..m[i].msg_len as usize].to_vec()).collect();
    (n, got)
}

fn t_batches(h: &mut Harness) {
    h.group("recvmmsg");
    let (tx, rx) = connected(libc::SOCK_DGRAM);
    sys::write(tx, b"one");
    // Ends the wait of a kernel that insists on all four.
    let w = later(tx, &[(800, b"2"), (0, b"3"), (0, b"4")], false);
    let t = Instant::now();
    let (n, got) = recvmmsg(rx, 4, WAITFORONE);
    check!(h, n == 1 && got == [b"one"], "MSG_WAITFORONE takes the one that is there: {n} {got:?}");
    check!(h, t.elapsed() < Duration::from_millis(500), "without waiting for more: {:?}", t.elapsed());
    w.join().ok();
    let (n, got) = recvmmsg(rx, 8, libc::MSG_DONTWAIT);
    check!(h, n == 3, "the rest are taken together: {n} {got:?}");

    // It does wait for the first.
    let w = later(tx, &[(150, b"late")], false);
    let (n, got) = recvmmsg(rx, 4, WAITFORONE);
    check!(h, n == 1 && got == [b"late"], "and waits when there is none: {n} {got:?}");
    w.join().ok();

    for d in [&b""[..], b"a", b"", b"bb"] {
        unsafe { libc::send(tx, d.as_ptr().cast(), d.len(), 0) };
    }
    std::thread::sleep(Duration::from_millis(20));
    let (n, got) = recvmmsg(rx, 8, libc::MSG_DONTWAIT);
    check!(h, n == 4 && got == [&b""[..], b"a", b"", b"bb"], "an empty datagram is one of them: {n} {got:?}");

    // `sendmmsg` the same.
    let data = [&b""[..], b"x", b"yy"];
    let iov = data.map(|d| libc::iovec { iov_base: d.as_ptr() as *mut _, iov_len: d.len() });
    let mut m: Vec<libc::mmsghdr> = (0..3).map(|_| unsafe { std::mem::zeroed() }).collect();
    for (m, iov) in m.iter_mut().zip(&iov) {
        m.msg_hdr.msg_iov = std::ptr::from_ref(iov).cast_mut();
        m.msg_hdr.msg_iovlen = 1;
    }
    let n = unsafe { libc::syscall(libc::SYS_sendmmsg, tx, m.as_mut_ptr(), 3, 0) };
    check!(h, n == 3, "sendmmsg sends past an empty one: {n}");
    std::thread::sleep(Duration::from_millis(20));
    let (n, got) = recvmmsg(rx, 8, libc::MSG_DONTWAIT);
    check!(h, n == 3 && got == data, "and all three arrive: {n} {got:?}");
    sys::close(tx);
    sys::close(rx);
}

fn main() {
    let mut h = Harness::new();
    unsafe { libc::alarm(60) };
    t_waitall(&mut h);
    t_one_timeout_for_the_whole_call(&mut h);
    t_batches(&mut h);
    std::process::exit(h.finish());
}
