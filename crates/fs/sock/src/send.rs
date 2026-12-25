//! One send: what `sendto`, `sendmsg` and `write` all do once their arguments
//! are read. [`crate::receive`]'s other half.
//!
//! The host is never asked to wait, for the reasons `receive` gives, so a
//! blocking send is a non-blocking one and [`Wait`] in turns. And so finishing
//! is this loop's: a blocking send on a stream moves everything it was given,
//! where a host's non-blocking one stops at what fits.

use std::ffi::c_int;
use std::io::IoSlice;
use std::os::fd::BorrowedFd;

use rustix::io::Errno as HostErrno;
use rustix::net::sockopt::Timeout;
use sockabi::guest;
use util_hostsig::For;

use crate::wait::Wait;
use crate::{Errno, Sock, host, send_err, send_flags};

/// What goes with the bytes.
#[derive(Clone, Copy, Default)]
pub(crate) struct With<'a> {
    /// Where to, in the host's terms.
    pub(crate) name: Option<&'a [u8]>,
    /// The ticket for the descriptors passed; see [`crate::rights`].
    pub(crate) ticket: Option<BorrowedFd<'a>>,
}

/// Send `bufs`, and answer how much went: all of it for a blocking stream that
/// nothing interrupts, and all or none of a message. `flags` are the guest's.
pub(crate) fn send(sock: &Sock<'_>, bufs: &mut [IoSlice<'_>], with: With<'_>, flags: c_int) -> Result<usize, Errno> {
    let blocking = flags & guest::MSG_DONTWAIT == 0 && !sock.nonblocking();
    let stream = sock.ty() == guest::SOCK_STREAM;
    deliver(sock.real()?, stream, blocking, bufs, with, send_flags(sock, flags)).map_err(|e| match e {
        Failed::Host(e) => send_err(e, flags),
        Failed::Waiting(e) => e,
    })
}

/// Why nothing was sent.
#[derive(Debug, PartialEq, Eq)]
enum Failed {
    /// The host refused, which may be a `SIGPIPE` for the caller to raise.
    Host(HostErrno),
    /// A signal, or the socket's own timeout.
    Waiting(Errno),
}

/// [`send`], given what it asks a socket. `flags` are the host's.
fn deliver(
    real: BorrowedFd<'_>,
    stream: bool,
    blocking: bool,
    bufs: &mut [IoSlice<'_>],
    with: With<'_>,
    flags: c_int,
) -> Result<usize, Failed> {
    let total: usize = bufs.iter().map(|b| b.len()).sum();
    let mut wait = Wait::new(real, Timeout::Send);
    let mut rest = bufs;
    let mut sent = 0;
    loop {
        // The descriptors go with the first of the bytes, and once.
        let ticket = with.ticket.filter(|_| sent == 0);
        let failed = match host::send_msg(real, rest, with.name, ticket, flags | libc::MSG_DONTWAIT) {
            Ok(n) => {
                sent += n;
                if sent >= total || !stream {
                    return Ok(sent);
                }
                IoSlice::advance_slices(&mut rest, n);
                continue;
            }
            Err(HostErrno::INTR) => continue,
            Err(HostErrno::AGAIN) if blocking => match wait.until(For::Writing) {
                Ok(()) => continue,
                Err(e) => Failed::Waiting(e),
            },
            Err(e) => Failed::Host(e),
        };
        // What has gone is the answer, and what stopped the rest is the next
        // call's to find out -- without the SIGPIPE this one did not earn.
        return if sent > 0 { Ok(sent) } else { Err(failed) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    /// More than any socket holds.
    const LOTS: usize = 4 << 20;

    fn lots() -> Vec<u8> {
        (0..LOTS).map(|i| (i / 7) as u8).collect()
    }

    /// `data` in two vectors.
    fn go(to: &UnixStream, data: &[u8], blocking: bool, with: With<'_>) -> Result<usize, Failed> {
        let (a, b) = data.split_at(data.len() / 3);
        deliver(to.as_fd(), true, blocking, &mut [IoSlice::new(a), IoSlice::new(b)], with, 0)
    }

    #[test]
    fn a_blocking_send_is_whole_however_slow_the_reader() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let reader = std::thread::spawn(move || {
            let (mut all, mut buf) = (Vec::new(), vec![0; 100_000]);
            while let n @ 1.. = b.read(&mut buf).unwrap() {
                all.extend_from_slice(&buf[..n]);
                if all.len() < LOTS / 8 {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            all
        });
        let data = lots();
        assert_eq!(go(&a, &data, true, With::default()), Ok(LOTS));
        drop(a);
        assert!(reader.join().unwrap() == data, "and in order");
    }

    #[test]
    fn one_that_may_not_wait_answers_what_fitted() {
        let (a, _b) = UnixStream::pair().unwrap();
        let n = go(&a, &lots(), false, With::default()).unwrap();
        assert!(n > 0 && n < LOTS, "{n}");
        assert_eq!(go(&a, b"more", false, With::default()), Err(Failed::Host(HostErrno::AGAIN)));
        // Which the socket's own timeout says too, of one that may.
        a.set_write_timeout(Some(Duration::from_millis(40))).unwrap();
        assert_eq!(go(&a, b"more", true, With::default()), Err(Failed::Waiting(Errno::EAGAIN)));
    }

    #[test]
    fn what_went_is_the_answer_when_the_rest_cannot() {
        // Made first: it takes longer than the waits below.
        let data = lots();
        let (a, _b) = UnixStream::pair().unwrap();
        a.set_write_timeout(Some(Duration::from_millis(40))).unwrap();
        let n = go(&a, &data, true, With::default()).unwrap();
        assert!(n > 0 && n < LOTS, "out of time: {n}");
        let (a, b) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(b);
        });
        let n = go(&a, &data, true, With::default()).unwrap();
        assert!(n > 0 && n < LOTS, "the reader went away: {n}");
        assert_eq!(go(&a, b"more", true, With::default()), Err(Failed::Host(HostErrno::PIPE)));
        peer.join().unwrap();
    }

    /// A long message goes in several host sends, and its descriptors in one.
    #[test]
    fn the_ticket_goes_once() {
        let (a, b) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            let null = std::fs::File::open("/dev/null").unwrap();
            go(&a, &lots(), true, With { ticket: Some(null.as_fd()), ..With::default() })
        });
        let (mut buf, mut got, mut tickets) = (vec![0; 100_000], 0, Vec::new());
        while got < LOTS {
            let mut iov = [std::io::IoSliceMut::new(&mut buf)];
            let new = host::recv_msg(b.as_fd(), &mut iov, false, true, 0, false).unwrap();
            if new.rights.is_some() {
                tickets.push(got);
            }
            got += new.bytes;
        }
        assert_eq!(tickets, [0], "with the first byte");
        assert_eq!(sender.join().unwrap(), Ok(LOTS));
    }
}
