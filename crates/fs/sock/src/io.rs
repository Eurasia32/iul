//! `read` and `write`, and host error translation.

use std::io::{IoSlice, IoSliceMut};

use crate::receive::{Ask, receive};
use crate::send::{With, send};
use crate::{Errno, Sock, ffi, host, host_of, netlink_send};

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
    match send(&sock, &mut [IoSlice::new(buf)], With::default(), 0) {
        Ok(n) => n as isize,
        Err(e) => translate_err(fd, e).as_c_int() as isize,
    }
}
