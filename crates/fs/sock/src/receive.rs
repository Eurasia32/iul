//! One receive: what `recvfrom` and `recvmsg` both do once their arguments are
//! read.
//!
//! The host is never asked to wait. A guest signal has to end the wait, and so
//! does the socket's own timeout, so a blocking receive is a non-blocking one
//! and [`Wait`] in turns.
//!
//! # `MSG_WAITALL` is this loop's
//!
//! The host is never given it. Darwin's `soreceive` sleeps for the rest whatever
//! `MSG_DONTWAIT` says, and with `MSG_PEEK` it copies the same bytes again
//! instead. So a receive that asks for the whole length accumulates here. Only a stream can be partly filled: a message arrives
//! whole, and on a message socket the flag has nothing to add.
//!
//! `recvfrom` did that and `recvmsg` did not, and with `MSG_PEEK` neither did
//! it right: a peek starts from the beginning every time, so adding each one to
//! the last answered `hellohello` for `helloWORLD`.

use std::ffi::c_int;
use std::io::IoSliceMut;
use std::os::fd::BorrowedFd;
use std::time::Duration;

use rustix::event::PollFlags;
use rustix::io::Errno as HostErrno;
use rustix::net::sockopt::Timeout;
use sockabi::guest;

use crate::wait::Wait;
use crate::{Errno, Sock, host, rx_err};

/// What to ask the host for besides the bytes.
#[derive(Clone, Copy)]
pub(crate) struct Ask {
    /// The host's flags, already translated.
    pub(crate) flags: c_int,
    /// The sender's address.
    pub(crate) name: bool,
    /// Control messages.
    pub(crate) control: bool,
    /// The host's `msg_flags`, which `recvmsg` reports and nothing else does.
    pub(crate) report: bool,
}

/// Receive into `bufs`. The answer's `bytes` is what landed in them.
pub(crate) fn receive(sock: &Sock<'_>, bufs: &mut [IoSliceMut<'_>], ask: Ask) -> Result<host::Received, Errno> {
    collect(sock.real()?, sock.ty() == guest::SOCK_STREAM, sock.nonblocking(), bufs, ask)
}

/// [`receive`], given what it asks a socket.
fn collect(
    real: BorrowedFd<'_>,
    stream: bool,
    nonblocking: bool,
    bufs: &mut [IoSliceMut<'_>],
    ask: Ask,
) -> Result<host::Received, Errno> {
    let total: usize = bufs.iter().map(|b| b.len()).sum();
    // Whether this call should wait: not if it says `MSG_DONTWAIT`, and not on
    // a non-blocking description. The second is musl's `res_msend`, which
    // drains its socket with plain `recv`s until one says `EAGAIN`; waiting
    // there made DNS resolution hang.
    let blocking = ask.flags & libc::MSG_DONTWAIT == 0 && !nonblocking;
    let peek = ask.flags & libc::MSG_PEEK != 0;
    let whole = blocking && stream && ask.flags & libc::MSG_WAITALL != 0;
    let ask = Ask { flags: ask.flags & !libc::MSG_WAITALL | libc::MSG_DONTWAIT, ..ask };

    let once = |bufs: &mut [IoSliceMut<'_>], ask: Ask| {
        // A zero-length receive on a message socket still takes a message, so on
        // an empty socket Linux waits for one or answers EAGAIN. Darwin answers 0
        // at once, so `recvmsg(MSG_PEEK)` with no buffer -- how busybox `nc -l`
        // waits for its first datagram and learns who sent it -- returned before
        // anything arrived, and nc connected to garbage (`tests/guest`
        // udp_probe). Asked before the receive, because a zero-byte datagram is a
        // real one and also answers 0.
        if total == 0 && !stream && !host::readable_now(real) {
            return Err(HostErrno::AGAIN);
        }
        // `MSG_TRUNC` on a message socket: the datagram's whole length, which
        // Linux answers and Darwin does not -- it answers what fitted. On a
        // stream it means "discard", which the host does the same.
        let datagram_len = ask.flags & libc::MSG_TRUNC != 0 && !stream;
        if let [buf] = bufs
            && !(ask.name || ask.control || ask.report || datagram_len)
        {
            return host::recv(real, buf, ask.flags).map(host::Received::of);
        }
        host::recv_msg(real, bufs, ask.name, ask.control, ask.flags, datagram_len)
    };

    let mut wait = Wait::new(real, Timeout::Recv);
    let mut rest = bufs;
    let mut got: Option<host::Received> = None;
    loop {
        // Before the peek it is about: bytes that beat the end of the stream
        // are then in it.
        let ended = whole && peek && host::at_end(real);
        let ask = Ask { name: ask.name && got.is_none(), ..ask };
        match once(rest, ask) {
            Ok(new) => {
                let n = new.bytes;
                let have = match &mut got {
                    Some(got) if !peek => {
                        got.bytes += n;
                        got.full_len = got.bytes;
                        got.bytes
                    }
                    got => got.insert(new).bytes,
                };
                // Nothing more is the end of the stream, and a short answer.
                if !whole || n == 0 || have == total || ended {
                    break;
                }
                if peek {
                    // Readable already, so the socket cannot say when there is
                    // more. Rare enough to ask again: `SO_RCVLOWAT` could, and
                    // is the whole description's.
                    if wait.pause(Duration::from_millis(5)).is_err() {
                        break;
                    }
                } else {
                    IoSliceMut::advance_slices(&mut rest, n);
                }
            }
            Err(HostErrno::INTR) => {}
            Err(HostErrno::AGAIN) if blocking => {
                if let Err(e) = wait.until(PollFlags::IN) {
                    // What had arrived is the answer, and a timeout or a signal
                    // is an error only when nothing had.
                    return got.ok_or(e);
                }
            }
            // The error belongs to the next call if anything was received.
            Err(e) => return got.ok_or_else(|| rx_err(e)),
        }
    }
    Ok(got.expect("the loop ends with something received"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::AsFd;

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (a, l.accept().unwrap().0)
    }

    /// Receive into vectors of these sizes from a stream.
    fn take(from: &TcpStream, sizes: &[usize], flags: c_int) -> Result<Vec<u8>, Errno> {
        let mut bufs: Vec<Vec<u8>> = sizes.iter().map(|&n| vec![0; n]).collect();
        let mut iov: Vec<IoSliceMut<'_>> = bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
        let ask = Ask { flags, name: false, control: false, report: false };
        let got = collect(from.as_fd(), true, false, &mut iov, ask)?;
        let mut all = bufs.concat();
        all.truncate(got.bytes);
        Ok(all)
    }

    /// "hello" now and the rest a moment later, after which the peer finishes.
    fn in_two_halves(mut to: TcpStream, rest: &'static [u8]) -> std::thread::JoinHandle<()> {
        to.write_all(b"hello").unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            to.write_all(rest).unwrap();
            to.shutdown(Shutdown::Write).unwrap();
        })
    }

    #[test]
    fn waitall_fills_every_vector_and_no_more() {
        let (a, b) = pair();
        let rest = in_two_halves(a, b"WORLD!");
        assert_eq!(take(&b, &[3, 4, 3], libc::MSG_WAITALL).unwrap(), b"helloWORLD");
        assert_eq!(take(&b, &[8], libc::MSG_WAITALL).unwrap(), b"!", "short at the end of the stream");
        assert_eq!(take(&b, &[8], libc::MSG_WAITALL).unwrap(), b"");
        rest.join().unwrap();
    }

    /// `hellohello`, it said.
    #[test]
    fn a_peek_that_waits_for_all_of_it_starts_over_rather_than_adding_up() {
        for sizes in [&[10][..], &[3, 7]] {
            let (a, b) = pair();
            let rest = in_two_halves(a, b"WORLD");
            let both = libc::MSG_PEEK | libc::MSG_WAITALL;
            assert_eq!(take(&b, sizes, both).unwrap(), b"helloWORLD");
            assert_eq!(take(&b, &[20], both).unwrap(), b"helloWORLD", "all there will be");
            assert_eq!(take(&b, &[20], libc::MSG_WAITALL).unwrap(), b"helloWORLD", "and it took nothing");
            rest.join().unwrap();
        }
    }

    #[test]
    fn without_it_the_first_bytes_are_the_answer() {
        let (a, b) = pair();
        assert_eq!(take(&b, &[4], libc::MSG_DONTWAIT), Err(Errno::EAGAIN));
        let rest = in_two_halves(a, b"WORLD");
        assert_eq!(take(&b, &[10], 0).unwrap(), b"hello");
        let now = libc::MSG_WAITALL | libc::MSG_DONTWAIT;
        assert_eq!(take(&b, &[10], now), Err(Errno::EAGAIN), "and nothing waits that says not to");
        rest.join().unwrap();
        // Nor for the rest of what is there: it did, in the host, for good.
        assert_eq!(take(&b, &[10], now).unwrap(), b"WORLD");
        let (mut a, b) = pair();
        a.write_all(b"hello").unwrap();
        while !host::readable_now(b.as_fd()) {}
        assert_eq!(take(&b, &[10], now).unwrap(), b"hello");
    }
}
