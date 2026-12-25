//! Blocking descriptor I/O and host error translation.

use std::ffi::c_int;
use std::io::IoSliceMut;

use strace::strace;

use crate::receive::{Ask, receive};
use crate::{Errno, Sock, ffi, host, host_of, netlink_send, rx_err};

// ---------------------------------------------------------------------------
// The descriptor operations
// ---------------------------------------------------------------------------

/// `ENOTCONN` on iOS means the device went to sleep.
///
/// All connected sockets are killed then, and reads and writes answer
/// `ENOTCONN`, which is not what POSIX says that means. `getpeername` failing
/// with `EINVAL` is how the two are told apart; the guest is given
/// `ECONNRESET`, which is what actually happened to its connection.
fn translate_err(fd: &ffi::fd, err: Errno) -> Errno {
    if err != Errno::ENOTCONN {
        return err;
    }
    let reset = host_of(fd).is_ok_and(|h| host::peername(h).err() == Some(rustix::io::Errno::INVAL));
    if reset { Errno::ECONNRESET } else { err }
}

/// `read`: a receive with no flags, and through the same path as one.
///
/// A host `read` in its place took a unix message without looking at its
/// control part, so the descriptors that came with it were neither delivered
/// nor closed, and went to whoever asked about the next message.
pub(super) fn sock_read(fd: &ffi::fd, buf: &mut [u8]) -> isize {
    let Some(sock) = Sock::of(fd) else {
        return guest_errno::isize_::ENOTSOCK;
    };
    // Not a message of no bytes, which a `recv` would take.
    if buf.is_empty() {
        return 0;
    }
    let ask = Ask { flags: 0, name: false, control: false, report: false };
    match receive(&sock, &mut [IoSliceMut::new(buf)], ask) {
        Ok((got, _)) => got.bytes as isize,
        Err(e) => translate_err(fd, e).as_c_int() as isize,
    }
}

/// A single host write, with no poll and no flag change.
///
/// The `EINTR` rule is the current task's signal hook rather than two copies of
/// `pending & ~blocked`. It was written for sockets first: retrying past
/// `EINTR` swallows the `SIGUSR1` wake the emulator uses to deliver a guest
/// signal into a blocked host syscall, and on iOS — where signal delivery is
/// sometimes deferred by thread suspension on backgrounding — that hung git
/// over HTTPS, `nc` and `telnet` indefinitely.
///
/// The same fix was not made to realfs, so a guest blocked reading a *pipe* had
/// the same hang until 2026-08-23. One rule, one place to read it. Neither
/// covered the signal that arrives *before* the host call, which is what
/// `realfs_interrupted_before_blocking` asks and both now ask first.
fn write(fd: &ffi::fd, buf: &[u8]) -> isize {
    if realfs::realfs_interrupted_before_blocking(fd, libc::POLLOUT as c_int) {
        return Errno::EINTR.as_c_int() as isize;
    }
    let Ok(real) = host_of(fd) else {
        return guest_errno::isize_::EBADF;
    };
    let mut eintr = 0;
    let res = loop {
        let e = match rustix::io::write(real, buf) {
            Ok(n) => break Ok(n),
            Err(e) => e,
        };
        if e != rustix::io::Errno::INTR {
            break Err(rx_err(e));
        }
        eintr += 1;
        // Only surface it when a guest signal is actually waiting; anything
        // else is the emulator's own business and the call is retried.
        if taskview::current_signal_pending() {
            break Err(Errno::EINTR);
        }
    };
    if eintr >= 3 {
        strace!("sock write interrupted {eintr} times");
    }
    match res {
        Ok(n) => n as isize,
        Err(e) => translate_err(fd, e).as_c_int() as isize,
    }
}

pub(super) fn sock_write(fd: &ffi::fd, buf: &[u8]) -> isize {
    // `write` on a netlink socket is `send` with no flags, and a caller that
    // uses it -- `ip` does not, but a shell redirect would -- must get the same
    // answer as one that does not.
    let Some(sock) = Sock::of(fd) else {
        return guest_errno::isize_::ENOTSOCK;
    };
    if sock.is_netlink() {
        return netlink_send(sock, buf) as isize;
    }
    write(fd, buf)
}
