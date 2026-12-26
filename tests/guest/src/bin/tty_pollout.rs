//! A terminal that reports itself writable must accept a write.
//!
//! `tty_poll` set `POLL_WRITE` unconditionally, under a comment saying so:
//! "now that we have ptys, you can't always write without blocking". Writing to
//! one end of a pty feeds the other end's line discipline, and when that buffer
//! is full `tty_input` waits on `tty->consumed`. So a program that polls before
//! writing — which is the entire point of polling — was told to go ahead and
//! then blocked.
//!
//! The other half is hearing that there is room again. A read woke a writer
//! blocked in `write` and nobody else, so one that waited in `poll` went on
//! with the next one-second look, and one in `epoll_wait` not at all.

use guest_tests::{Harness, check, cpath};
use std::time::{Duration, Instant};

fn open_pty() -> Option<(i32, i32)> {
    unsafe {
        // O_NOCTTY: see the note in poll_events.rs.
        let master = libc::open(cpath("/dev/ptmx").as_ptr(),
                                libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK);
        if master < 0 {
            return None;
        }
        libc::grantpt(master);
        libc::unlockpt(master);
        let name = libc::ptsname(master);
        if name.is_null() {
            return None;
        }
        let path = std::ffi::CStr::from_ptr(name).to_string_lossy().into_owned();
        // Non-blocking on both ends: the drain loop below reads until it runs
        // out, and a blocking read on a pty does not return 0 when it is empty
        // -- it waits. That hung the first version of this test.
        let slave = libc::open(cpath(&path).as_ptr(),
                               libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK);
        if slave < 0 {
            return None;
        }
        // Raw mode, so this measures the buffer rather than the line
        // discipline. In canonical mode the slave cannot read an unterminated
        // line at all, so the drain below got nothing and the "writable again"
        // half of the test proved nothing.
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(slave, &mut t) == 0 {
            libc::cfmakeraw(&mut t);
            libc::tcsetattr(slave, libc::TCSANOW, &t);
        }
        Some((master, slave))
    }
}

fn pollout(fd: i32) -> bool {
    let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
    unsafe { libc::poll(&mut p, 1, 0) };
    p.revents & libc::POLLOUT != 0
}

fn read_some(fd: i32, max: usize) -> usize {
    let mut sink = vec![0u8; max];
    unsafe { libc::read(fd, sink.as_mut_ptr().cast(), max) }.max(0) as usize
}

/// Write until the other end's queue takes no more, and how much that was.
///
/// Until it goes on taking no more: Linux moves what was written into the
/// queue behind the writer's back, which makes room.
fn fill(fd: i32) -> usize {
    let block = [b'a'; 256];
    let mut total = 0;
    for _ in 0..100 {
        let n = unsafe { libc::write(fd, block.as_ptr().cast(), block.len()) };
        if n > 0 {
            total += n as usize;
        } else if !pollout(fd) {
            std::thread::sleep(Duration::from_millis(20));
            if !pollout(fd) {
                break;
            }
        }
    }
    total
}

#[derive(Clone, Copy, Debug)]
enum Wait {
    Poll,
    Epoll,
    EpollEdge,
}

/// Wait for `fd` to become writable. The epoll sets have told, before the
/// wait, whatever there was to tell.
fn wait_writable(fd: i32, how: Wait, ms: i32, before: impl FnOnce()) -> bool {
    if matches!(how, Wait::Poll) {
        before();
        let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        unsafe { libc::poll(&mut p, 1, ms) };
        return p.revents & libc::POLLOUT != 0;
    }
    unsafe {
        let ep = libc::epoll_create1(0);
        let edge = if matches!(how, Wait::EpollEdge) { libc::EPOLLET as u32 } else { 0 };
        let mut ev = libc::epoll_event { events: libc::EPOLLOUT as u32 | edge, u64: 7 };
        libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, fd, &mut ev);
        libc::epoll_wait(ep, &mut ev, 1, 0);
        before();
        let n = libc::epoll_wait(ep, &mut ev, 1, ms);
        let events = ev.events;
        libc::close(ep);
        n == 1 && events & libc::EPOLLOUT as u32 != 0
    }
}

/// A writer that waits for room is told when there is some, whichever end it
/// has, whichever way it waits, and whether the queue was read or thrown away.
fn t_woken_when_there_is_room(h: &mut Harness) {
    h.group("woken-when-there-is-room");
    for from_master in [true, false] {
        for how in [Wait::Poll, Wait::Epoll, Wait::EpollEdge] {
            for flush in [false, true] {
                let Some((master, slave)) = open_pty() else {
                    check!(h, false, "opening a pty");
                    return;
                };
                let (writer, reader) = if from_master { (master, slave) } else { (slave, master) };
                let what = format!(
                    "{how:?} on the {}, whose peer {}",
                    if from_master { "master" } else { "slave" },
                    if flush { "flushes" } else { "reads" }
                );
                let total = fill(writer);
                check!(h, !pollout(writer), "{what}: full after {total} bytes");
                let mut taker = None;
                let start = Instant::now();
                let woken = wait_writable(writer, how, 5000, || {
                    taker = Some(std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(100));
                        if flush {
                            unsafe { libc::tcflush(reader, libc::TCIFLUSH) };
                            return;
                        }
                        let (mut got, end) = (0, Instant::now() + Duration::from_secs(2));
                        while got < total && Instant::now() < end {
                            got += read_some(reader, 4096);
                        }
                    }));
                });
                let took = start.elapsed();
                check!(h, woken, "{what}: the writer is told, in {took:?}");
                check!(h, took < Duration::from_millis(700), "{what}: when it happens: {took:?}");
                if let Some(taker) = taker {
                    taker.join().ok();
                }
                let n = unsafe { libc::write(writer, b"y".as_ptr().cast(), 1) };
                check!(h, n == 1, "{what}: and a write goes: {n}");
                unsafe {
                    libc::close(slave);
                    libc::close(master);
                }
            }
        }
    }
}

/// `tcflush` and `FIONREAD` are about the end they name, where `tcsetattr` is
/// about the slave whichever end it is given.
fn t_a_queue_is_one_ends(h: &mut Harness) {
    h.group("whose-queue");
    let queued = |fd: i32| {
        std::thread::sleep(Duration::from_millis(20));
        let mut n = -1;
        unsafe { libc::ioctl(fd, libc::FIONREAD as _, &mut n) };
        n
    };
    for on_master in [true, false] {
        let Some((master, slave)) = open_pty() else {
            check!(h, false, "opening a pty");
            return;
        };
        unsafe {
            libc::write(master, b"abc".as_ptr().cast(), 3);
            libc::write(slave, b"defgh".as_ptr().cast(), 5);
        }
        let before = (queued(slave), queued(master));
        check!(h, before == (3, 5), "both have input: {before:?}");
        unsafe { libc::tcflush(if on_master { master } else { slave }, libc::TCIFLUSH) };
        let after = (queued(slave), queued(master));
        let want = if on_master { (3, 0) } else { (0, 5) };
        check!(h, after == want, "tcflush, on the master: {on_master}, leaves {after:?}");

        // Read by the line, a line is counted when it is one.
        unsafe {
            libc::tcflush(slave, libc::TCIFLUSH);
            let mut t: libc::termios = std::mem::zeroed();
            libc::tcgetattr(slave, &mut t);
            t.c_lflag |= libc::ICANON;
            t.c_cc[libc::VEOF] = 4;
            libc::tcsetattr(slave, libc::TCSANOW, &t);
        }
        for (typed, want) in [(&b"ab"[..], 0), (b"c\nde", 4), (b"\n\x04f", 7)] {
            unsafe { libc::write(master, typed.as_ptr().cast(), typed.len()) };
            let got = queued(slave);
            check!(h, got == want, "after {typed:?} more, {got} bytes can be read, not {want}");
        }
        unsafe {
            libc::close(slave);
            libc::close(master);
        }
    }
}

/// A newline is two bytes to a slave with output processing, and both or
/// neither go in. With room for one, `poll` said go ahead and the write said
/// `EAGAIN`, for as long as anybody asked.
fn t_a_newline_goes_too(h: &mut Harness) {
    h.group("writable-means-a-newline");
    let Some((master, slave)) = open_pty() else {
        check!(h, false, "opening a pty");
        return;
    };
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        libc::tcgetattr(slave, &mut t);
        t.c_oflag |= libc::OPOST | libc::ONLCR;
        libc::tcsetattr(slave, libc::TCSANOW, &t);
    }
    // To the last byte, one at a time.
    let mut total = fill(slave);
    while unsafe { libc::write(slave, b"x".as_ptr().cast(), 1) } == 1 {
        total += 1;
    }
    let (mut said, mut refused) = (0, 0);
    // One byte of room, two, and so on until it is all read.
    for _ in 0..total {
        read_some(master, 1);
        if pollout(slave) {
            said += 1;
            if unsafe { libc::write(slave, b"\n".as_ptr().cast(), 1) } != 1 {
                refused += 1;
            }
        }
    }
    check!(h, said > 0, "reading {total} bytes one at a time makes room");
    check!(h, refused == 0, "a newline goes whenever there is POLLOUT: {refused} of {said} did not");
    unsafe {
        libc::close(slave);
        libc::close(master);
    }
}

fn main() {
    let mut h = Harness::new();
    unsafe { libc::alarm(100) };
    h.group("pollout-means-writable");

    let Some((master, slave)) = open_pty() else {
        check!(h, false, "opening a pty");
        std::process::exit(h.finish());
    };

    // The control first: an empty pty is writable and a write goes through.
    check!(h, pollout(master), "an idle pty master reports POLLOUT");
    let n = unsafe { libc::write(master, b"x".as_ptr().cast(), 1) };
    check!(h, n == 1, "and one byte goes in: {n}");

    // Fill the slave's input buffer. Nobody reads it, so this ends in EAGAIN.
    let block = [b'a'; 256];
    let mut total = 0usize;
    let mut hit_eagain = false;
    for _ in 0..4096 {
        let n = unsafe { libc::write(master, block.as_ptr().cast(), block.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e == libc::EAGAIN {
                hit_eagain = true;
                break;
            }
            check!(h, false, "unexpected errno while filling: {e}");
            break;
        }
        total += n as usize;
        if n < block.len() as isize {
            // A short write means the buffer took what it could: it is full.
            hit_eagain = true;
            break;
        }
    }
    check!(h, hit_eagain, "the buffer fills after {total} bytes");

    if hit_eagain {
        // This is the check. The buffer is full; a write would block. poll must
        // not claim otherwise.
        check!(h, !pollout(master),
            "a full pty master does not report POLLOUT (it wrote {total} bytes first)");
    }

    h.group("and-becomes-writable-again");
    // Drain the slave and the master must report writable once more, or the
    // fix would be "never writable".
    let mut sink = [0u8; 4096];
    let mut drained = 0;
    for _ in 0..4096 {
        let n = unsafe { libc::read(slave, sink.as_mut_ptr().cast(), sink.len()) };
        if n <= 0 { break; }
        drained += n as usize;
    }
    check!(h, drained > 0, "the slave read {drained} bytes back");
    check!(h, pollout(master), "and the master reports POLLOUT again");
    let n = unsafe { libc::write(master, b"y".as_ptr().cast(), 1) };
    check!(h, n == 1, "and accepts a write: {n}");

    unsafe { libc::close(slave); libc::close(master); }
    t_woken_when_there_is_room(&mut h);
    t_a_newline_goes_too(&mut h);
    t_a_queue_is_one_ends(&mut h);
    std::process::exit(h.finish());
}
