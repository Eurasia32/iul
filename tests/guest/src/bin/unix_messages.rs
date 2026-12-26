//! Which bytes and which descriptors one unix-socket message carries.
//!
//! The host's unix sockets cannot carry this kernel's descriptors, so they
//! travel beside the bytes and are put back together on receipt. Three ways
//! that came apart:
//!
//! - `connect` on a **datagram** socket sent the sixteen bytes a stream's two
//!   ends find each other by, which only `accept` consumes -- so the server's
//!   first datagram was `iulPeer*` and a number. `syslog(3)` connects one.
//! - Descriptors were handed out in the order they were sent, to whichever
//!   receive next found a descriptor in its message. A message taken with
//!   `read`, `recv` or a `recvmsg` with no control buffer does not look, so its
//!   descriptors went to the *next* message -- a process was given a file it
//!   had not been sent -- and stayed open meanwhile, so a pipe passed that way
//!   never reached end of file.
//! - Sending one took a lock shared by the whole system, held while the send
//!   waited for room.
//!
//! And whether it goes at all: a datagram to a receiver that is full waits, or
//! is `EAGAIN`. The host's answer to both is `ENOBUFS`.
//!
//! `fd_passing` is the other half: that descriptors arrive at all.

use guest_tests::{Harness, check, sys};
use std::sync::mpsc;
use std::time::Duration;

fn pair(ty: i32) -> (i32, i32) {
    let mut sv = [-1; 2];
    unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, sv.as_mut_ptr()) };
    (sv[0], sv[1])
}

fn address(path: &str) -> (libc::sockaddr_un, libc::socklen_t) {
    let mut a: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    a.sun_family = libc::AF_UNIX as _;
    for (to, from) in a.sun_path.iter_mut().zip(path.bytes()) {
        *to = from as _;
    }
    (a, (2 + path.len() + 1) as _)
}

/// `sendmsg` of `data` with `fds` beside it, to `to` if one is given.
fn send(sock: i32, data: &[u8], fds: &[i32], to: Option<&str>, flags: i32) -> isize {
    let mut control = [0u64; 8];
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut _, iov_len: data.len() };
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    let mut name;
    if let Some(path) = to {
        name = address(path);
        m.msg_name = (&raw mut name.0).cast();
        m.msg_namelen = name.1;
    }
    unsafe {
        if !fds.is_empty() {
            m.msg_control = control.as_mut_ptr().cast();
            m.msg_controllen = libc::CMSG_SPACE(4 * fds.len() as u32) as _;
            let c = libc::CMSG_FIRSTHDR(&m);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(4 * fds.len() as u32) as _;
            for (i, fd) in fds.iter().enumerate() {
                libc::CMSG_DATA(c).cast::<i32>().add(i).write_unaligned(*fd);
            }
        }
        libc::sendmsg(sock, &m, flags)
    }
}

/// `recvmsg` into `room` bytes, without waiting: the bytes and the descriptors.
fn receive(sock: i32, room: usize) -> (Vec<u8>, Vec<i32>) {
    let mut data = vec![0u8; room];
    let mut control = [0u64; 8];
    let mut iov = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: room };
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    m.msg_control = control.as_mut_ptr().cast();
    m.msg_controllen = size_of_val(&control) as _;
    let n = unsafe { libc::recvmsg(sock, &mut m, libc::MSG_DONTWAIT) };
    data.truncate(n.max(0) as usize);
    let mut fds = Vec::new();
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            if (*c).cmsg_type == libc::SCM_RIGHTS {
                for i in 0..((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / 4 {
                    fds.push(libc::CMSG_DATA(c).cast::<i32>().add(i).read_unaligned());
                }
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
    }
    (data, fds)
}

/// Descriptors told apart by how much is waiting in them, which looking does
/// not change: `A` is one byte and `B` two.
const A: i32 = 1;
const B: i32 = 2;

fn marked(bytes: i32) -> i32 {
    let mut p = [-1; 2];
    unsafe { libc::pipe(p.as_mut_ptr()) };
    sys::write(p[1], &[0u8; 8][..bytes as usize]);
    sys::close(p[1]);
    p[0]
}

/// Which descriptor was received, closing it. `None` for none, or for more
/// than one.
fn mark(fds: &[i32]) -> Option<i32> {
    let mut n = 0i32;
    let ok = fds.len() == 1 && unsafe { libc::ioctl(fds[0], libc::FIONREAD as _, &mut n) } == 0;
    for &fd in fds {
        sys::close(fd);
    }
    ok.then_some(n)
}

/// The first ways a program can take a message without asking for descriptors.
fn takers() -> [(&'static str, fn(i32, &mut [u8]) -> isize); 4] {
    [
        ("read", |s, b| sys::read(s, b)),
        ("recv", |s, b| unsafe { libc::recv(s, b.as_mut_ptr().cast(), b.len(), 0) }),
        ("readv", |s, b| {
            let iov = libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: b.len() };
            unsafe { libc::readv(s, &iov, 1) }
        }),
        ("recvmsg with no control buffer", |s, b| {
            let mut iov = libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: b.len() };
            let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
            m.msg_iov = &mut iov;
            m.msg_iovlen = 1;
            unsafe { libc::recvmsg(s, &mut m, 0) }
        }),
    ]
}

fn t_descriptors_stay_with_their_message(h: &mut Harness) {
    h.group("rights");
    for (kind, ty) in [("stream", libc::SOCK_STREAM), ("datagram", libc::SOCK_DGRAM)] {
        for (name, take) in takers() {
            let (tx, rx) = pair(ty);
            let (a, b) = (marked(A), marked(B));
            send(tx, b"a", &[a], None, 0);
            let mut buf = [0u8; 1];
            let n = take(rx, &mut buf);
            check!(h, n == 1 && buf[0] == b'a', "{kind}, {name}: the first message's byte: {n} {:?}", buf[0]);
            send(tx, b"b", &[b], None, 0);
            let (data, fds) = receive(rx, 1);
            let got = mark(&fds);
            check!(h, data == b"b" && got == Some(B),
                "{kind}, {name}: the second message brings its own descriptor: {data:?} {got:?}");
            for fd in [tx, rx, a, b] {
                sys::close(fd);
            }
        }
    }
}

/// A message is taken in two reads. Its descriptors go with the first of them,
/// whatever that one was, and not to anything after it.
fn t_a_partial_read_takes_the_descriptors(h: &mut Harness) {
    h.group("partial");
    let (tx, rx) = pair(libc::SOCK_STREAM);
    let (a, b) = (marked(A), marked(B));
    send(tx, b"aaaa", &[a], None, 0);
    let (data, fds) = receive(rx, 2);
    check!(h, data == b"aa" && mark(&fds) == Some(A), "the first half brings them: {data:?} {fds:?}");
    let (data, fds) = receive(rx, 8);
    check!(h, data == b"aa" && fds.is_empty(), "the second has none: {data:?} {fds:?}");

    send(tx, b"aaaa", &[a], None, 0);
    let mut two = [0u8; 2];
    sys::read(rx, &mut two);
    let (data, fds) = receive(rx, 8);
    check!(h, data == b"aa" && fds.is_empty(), "read took and dropped them: {data:?} {fds:?}");
    send(tx, b"b", &[b], None, 0);
    let (data, fds) = receive(rx, 8);
    let got = mark(&fds);
    check!(h, data == b"b" && got == Some(B), "and the next message is unaffected: {data:?} {got:?}");

    // Plain bytes first: they are not the message, and a peek takes nothing.
    send(tx, b"p", &[], None, 0);
    send(tx, b"b", &[b], None, 0);
    let mut one = [0u8; 1];
    unsafe { libc::recv(rx, one.as_mut_ptr().cast(), 1, libc::MSG_PEEK) };
    sys::read(rx, &mut one);
    check!(h, one == *b"p", "the plain byte is read on its own: {one:?}");
    let (data, fds) = receive(rx, 1);
    check!(h, data == b"b" && mark(&fds) == Some(B), "and the descriptor comes with its byte: {data:?} {fds:?}");
    for fd in [tx, rx, a, b] {
        sys::close(fd);
    }
}

/// A descriptor nobody asked for is closed when its message is read.
fn t_an_ignored_descriptor_is_closed(h: &mut Harness) {
    h.group("ignored");
    let (tx, rx) = pair(libc::SOCK_STREAM);
    let mut p = [-1; 2];
    unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_NONBLOCK) };
    send(tx, b"x", &[p[1]], None, 0);
    sys::close(p[1]);
    let mut b = [0u8; 1];
    check!(h, sys::read(p[0], &mut b) == -1, "the writer in flight keeps the pipe open");
    sys::read(rx, &mut b);
    let n = sys::read(p[0], &mut b);
    check!(h, n == 0, "and reading its message closes it, so this is end of file: {n} errno {}", sys::errno());
    for fd in [tx, rx, p[0]] {
        sys::close(fd);
    }
}

/// A sender waiting for room on one socket is no business of another's.
fn t_a_blocked_sender_blocks_nobody_else(h: &mut Harness) {
    h.group("blocked-sender");
    let (tx, rx) = pair(libc::SOCK_STREAM);
    let a = marked(A);
    let filler = [0u8; 16384];
    while unsafe { libc::send(tx, filler.as_ptr().cast(), filler.len(), libc::MSG_DONTWAIT) } > 0 {}
    let n = send(tx, b"x", &[a], None, libc::MSG_DONTWAIT);
    check!(h, n == -1 && sys::errno() == libc::EAGAIN, "no room is EAGAIN to a sender that may not wait: {n} errno {}", sys::errno());
    let blocked = std::thread::spawn(move || (send(tx, &[1u8; 16384], &[a], None, 0), sys::errno()));
    std::thread::sleep(Duration::from_millis(100));

    let (say, hear) = mpsc::channel();
    let other = std::thread::spawn(move || {
        let (tx, rx) = pair(libc::SOCK_STREAM);
        let b = marked(B);
        send(tx, b"b", &[b], None, 0);
        let got = mark(&receive(rx, 1).1);
        for fd in [tx, rx, b] {
            sys::close(fd);
        }
        say.send(got).ok();
    });
    let got = hear.recv_timeout(Duration::from_secs(3));
    check!(h, got == Ok(Some(B)), "a descriptor passes on another socket meanwhile: {got:?}");

    // The first one finishes once there is room, whole and with its own.
    let (mut bytes, mut fds) = (0, Vec::new());
    unsafe { libc::fcntl(rx, libc::F_SETFL, libc::O_NONBLOCK) };
    for _ in 0..200 {
        let (data, more) = receive(rx, 65536);
        bytes += data.len();
        fds.extend(more);
        if data.is_empty() {
            if blocked.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let (sent, e) = blocked.join().unwrap_or((-1, 0));
    // Drain any bytes/descriptors queued between the last empty nonblocking
    // receive and the sender finishing.
    loop {
        let (data, more) = receive(rx, 65536);
        bytes += data.len();
        fds.extend(more);
        if data.is_empty() {
            break;
        }
    }
    check!(h, sent == 16384, "the blocked send completes: {sent} errno {e}");
    check!(h, mark(&fds) == Some(A), "with its descriptor: {fds:?} after {bytes} bytes");
    other.join().ok();
    for fd in [tx, rx, a] {
        sys::close(fd);
    }
}

fn t_datagram_connect_sends_nothing(h: &mut Harness, dir: &str) {
    h.group("datagram-connect");
    let path = format!("{dir}/log");
    let (name, len) = address(&path);
    sys::unlink(&path);
    let server = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
    let r = unsafe { libc::bind(server, (&raw const name).cast(), len) };
    check!(h, r == 0, "bind {path}: errno {}", sys::errno());
    let client = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
    let r = unsafe { libc::connect(client, (&raw const name).cast(), len) };
    check!(h, r == 0, "connect: errno {}", sys::errno());
    let mut buf = [0u8; 64];
    let n = unsafe { libc::recv(server, buf.as_mut_ptr().cast(), 64, libc::MSG_DONTWAIT) };
    check!(h, n == -1 && sys::errno() == libc::EAGAIN, "connecting sends nothing: {n} {:?}",
        String::from_utf8_lossy(&buf[..n.max(0) as usize]));
    sys::write(client, b"hello");
    let n = unsafe { libc::recv(server, buf.as_mut_ptr().cast(), 64, libc::MSG_DONTWAIT) };
    check!(h, n == 5 && &buf[..5] == b"hello", "the first datagram is the program's: {n} {:?}",
        String::from_utf8_lossy(&buf[..n.max(0) as usize]));

    // Descriptors over a named datagram socket, connected and not.
    let (a, b) = (marked(A), marked(B));
    let n = send(client, b"a", &[a], None, 0);
    let (data, fds) = receive(server, 8);
    let got = mark(&fds);
    check!(h, n == 1 && data == b"a" && got == Some(A), "a connected one passes a descriptor: {data:?} {got:?}");
    let other = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
    let n = send(other, b"b", &[b], Some(&path), 0);
    let (data, fds) = receive(server, 8);
    let got = mark(&fds);
    check!(h, n == 1 && data == b"b" && got == Some(B), "and so does one that names it: {data:?} {got:?}");
    for fd in [server, client, other, a, b] {
        sys::close(fd);
    }
    sys::unlink(&path);
}

fn t_a_full_receiver(h: &mut Harness) {
    h.group("full");
    let (tx, rx) = pair(libc::SOCK_DGRAM);
    let message = [3u8; 1000];
    let send = |flags| unsafe { libc::send(tx, message.as_ptr().cast(), message.len(), flags) };
    let mut queued = 0;
    while queued < 100_000 && send(libc::MSG_DONTWAIT) == 1000 {
        queued += 1;
    }
    let e = sys::errno();
    check!(h, e == libc::EAGAIN, "a full receiver is EAGAIN to a sender that may not wait: errno {e} after {queued}");
    let reader = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        let mut b = [0u8; 2000];
        (0..=queued).filter(|_| sys::read(rx, &mut b) == 1000).count()
    });
    let t = std::time::Instant::now();
    let n = send(0);
    let (e, took) = (sys::errno(), t.elapsed());
    check!(h, n == 1000, "and one that may waits for room: {n} errno {e}");
    check!(h, took > Duration::from_millis(100), "until there is some: {took:?}");
    check!(h, reader.join().ok() == Some(queued + 1), "and every message arrives");
    sys::close(tx);
    sys::close(rx);
}

/// A sender told `EAGAIN` waits for `POLLOUT`, and that has to mean the
/// receiver has read. The host calls a datagram socket writable whatever state
/// its receiver is in, so the wait ended at once, for ever, or for an
/// edge-triggered one never ended.
fn t_waiting_for_a_full_receiver(h: &mut Harness, dir: &str) {
    h.group("full-poll");
    let cpu = || {
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    };
    let path = format!("{dir}/full");
    let (name, len) = address(&path);
    let connected = || unsafe {
        sys::unlink(&path);
        let rx = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0);
        libc::bind(rx, (&raw const name).cast(), len);
        let tx = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0);
        libc::connect(tx, (&raw const name).cast(), len);
        (tx, rx)
    };
    for (kind, tx, rx) in [("a pair", pair(libc::SOCK_DGRAM)), ("a connected socket", connected())].map(|(k, (t, r))| (k, t, r)) {
        let one = || unsafe { libc::send(tx, [5u8; 1000].as_ptr().cast(), 1000, libc::MSG_DONTWAIT) };
        let ep = unsafe { libc::epoll_create1(0) };
        for (how, events) in [("level", libc::EPOLLOUT), ("edge", libc::EPOLLOUT | libc::EPOLLET)] {
            let mut ev = libc::epoll_event { events: events as u32, u64: 0 };
            let mut out = [ev];
            unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, tx, &mut ev) };
            let mut wait = |ms| unsafe { libc::epoll_wait(ep, out.as_mut_ptr(), 1, ms) };
            check!(h, wait(1000) == 1, "{kind}, {how}: writable while there is room");
            let mut queued = 0;
            while queued < 100_000 && one() == 1000 {
                queued += 1;
            }
            let mut p = libc::pollfd { fd: tx, events: libc::POLLOUT, revents: 0 };
            let n = unsafe { libc::poll(&mut p, 1, 100) };
            check!(h, n == 0, "{kind}, {how}: poll does not say so when there is none: {n} {:#x}", p.revents);
            let before = cpu();
            let t0 = std::time::Instant::now();
            let n = wait(500);
            let used = cpu() - before;
            let wall = t0.elapsed();
            check!(
                h,
                n == 0 && used < Duration::from_millis(150) && wall >= Duration::from_millis(400),
                "{kind}, {how}: nor epoll, which sleeps: {n}, {used:?} of CPU in {wall:?}"
            );
            let reader = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                let mut b = [0u8; 2000];
                (0..queued).filter(|_| sys::read(rx, &mut b) == 1000).count()
            });
            let t = std::time::Instant::now();
            let n = wait(10_000);
            check!(h, n == 1 && t.elapsed() < Duration::from_secs(5), "{kind}, {how}: and epoll says when there is: {n} after {:?}", t.elapsed());
            let n = one();
            check!(h, n == 1000, "{kind}, {how}: which is true: {n} errno {}", sys::errno());
            check!(h, reader.join().ok() == Some(queued), "{kind}, {how}: every message arrived");
            sys::read(rx, &mut [0u8; 2000]);
            unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_DEL, tx, &mut ev) };
        }
        for fd in [ep, tx, rx] {
            sys::close(fd);
        }
    }
    sys::unlink(&path);
}

fn main() {
    let mut h = Harness::new();
    unsafe { libc::alarm(60) };
    let dir = std::env::args().nth(1).unwrap_or_else(|| "/tmp/unix-messages".into());
    sys::mkdir(&dir, 0o755);
    t_datagram_connect_sends_nothing(&mut h, &dir);
    t_descriptors_stay_with_their_message(&mut h);
    t_a_partial_read_takes_the_descriptors(&mut h);
    t_an_ignored_descriptor_is_closed(&mut h);
    t_a_blocked_sender_blocks_nobody_else(&mut h);
    t_a_full_receiver(&mut h);
    t_waiting_for_a_full_receiver(&mut h, &dir);
    sys::rmdir(&dir);
    std::process::exit(h.finish());
}
