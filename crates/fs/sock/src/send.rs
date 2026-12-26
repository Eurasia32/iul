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
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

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
    let real = sock.real()?;
    let mut go = || deliver(real, stream, sock.is_unix(), blocking, bufs, with, send_flags(sock, flags));
    let mut answer = go();
    // Linux's `unix_dgram_poll` says the same of a connected socket, and of one
    // that names its receiver with each message only what its own buffer says.
    let datagram = sock.is_unix() && !stream && with.name.is_none();
    if datagram && answer == Err(Failed::Host(HostErrno::AGAIN)) {
        if !refused(sock) {
            // Nobody to say when to try again, so not something to wait for.
            return Err(send_err(HostErrno::NOBUFS, flags));
        }
        // It may have read before it knew that there was somebody to tell.
        answer = go();
    }
    if datagram && answer.is_ok() {
        sock.state().refused.store(false, Ordering::Release);
    }
    answer.map_err(|e| match e {
        Failed::Host(e) => send_err(e, flags),
        Failed::Waiting(e) => e,
    })
}

/// `sock`'s datagram found its receiver full: the socket is not writable until
/// the receiver has read, and whoever waits for that is woken then. False if the
/// receiver is not a socket of this kernel's.
fn refused(sock: &Sock<'_>) -> bool {
    let refused = &sock.state().refused;
    if refused.swap(true, Ordering::AcqRel) {
        return true;
    }
    let (full, watchers) = (Arc::clone(refused), Arc::clone(&sock.poll_watchers));
    let then = Box::new(move || {
        full.store(false, Ordering::Release);
        pollset::poll_watchers_notify(&watchers, fs_poll::bits::WRITE as u32);
    });
    let known = unixpeer::with_table(|t| t.when_read(sock.peer(), then));
    if !known {
        refused.store(false, Ordering::Release);
    }
    known
}

/// Whether `e` is Darwin's way of saying that a unix socket is full, where a
/// Linux sender waits or is told `EAGAIN`. Darwin's gets these whether it would
/// have waited or not.
///
/// - A datagram gets `ENOBUFS`, which programs take for a failure: what
///   `syslog(3)` sent to a daemon that was behind was lost.
/// - Descriptors on a stream get `EMSGSIZE`. What the receiver has yet to read
///   comes off the sender's limit, down to nothing, and a control message is
///   refused when it is larger than the limit. A ticket is larger only then.
fn full_unix_socket(e: HostErrno, stream: bool, ticket: bool) -> bool {
    if stream { ticket && e == HostErrno::MSGSIZE } else { e == HostErrno::NOBUFS }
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
    unix: bool,
    blocking: bool,
    bufs: &mut [IoSlice<'_>],
    with: With<'_>,
    flags: c_int,
) -> Result<usize, Failed> {
    let total: usize = bufs.iter().map(|b| b.len()).sum();
    let mut wait = Wait::new(real, Timeout::Send);
    let mut rest = bufs;
    let mut sent = 0;
    let mut msgsize_streak = 0u8;
    loop {
        // The descriptors go with the first of the bytes, and once.
        let ticket = with.ticket.filter(|_| sent == 0);
        let raw = host::send_msg(real, rest, with.name, ticket, flags);
        let msgsize_with_rights = matches!(raw, Err(HostErrno::MSGSIZE)) && unix && stream && ticket.is_some();
        let went = raw.map_err(|e| {
            if unix && full_unix_socket(e, stream, ticket.is_some()) { HostErrno::AGAIN } else { e }
        });
        let failed = match went {
            Ok(n) => {
                sent += n;
                if n == 0 || sent >= total || !stream {
                    return Ok(sent);
                }
                msgsize_streak = 0;
                IoSlice::advance_slices(&mut rest, n);
                continue;
            }
            // Interrupted where it does not wait, so by a signal that may still
            // be there to look at.
            Err(HostErrno::INTR) => match wait.look() {
                Ok(()) => continue,
                Err(e) => Failed::Waiting(e),
            },
            Err(HostErrno::AGAIN) if blocking => {
                // A message goes when there is room for all of it. The host says
                // a socket is writable when there is room for some, so asking it
                // about a message can answer yes and refuse for ever.
                // Likewise, a stream socket carrying `SCM_RIGHTS` with a small
                // `SO_SNDLOWAT` can report writable while still refusing with
                // `EMSGSIZE`: back off briefly after a repeat.
                let ready = if msgsize_with_rights {
                    msgsize_streak = msgsize_streak.saturating_add(1);
                    if msgsize_streak >= 2 {
                        wait.pause(Duration::from_millis(1))
                    } else {
                        wait.until(For::Writing)
                    }
                } else if stream {
                    msgsize_streak = 0;
                    wait.until(For::Writing)
                } else {
                    wait.pause(Duration::from_millis(5))
                };
                match ready {
                    Ok(()) => continue,
                    Err(e) => Failed::Waiting(e),
                }
            }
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
    use std::os::unix::net::{UnixDatagram, UnixStream};

    /// More than any socket holds.
    const LOTS: usize = 4 << 20;

    fn lots() -> Vec<u8> {
        (0..LOTS).map(|i| (i / 7) as u8).collect()
    }

    /// `data` in two vectors.
    fn go(to: &UnixStream, data: &[u8], blocking: bool, with: With<'_>) -> Result<usize, Failed> {
        let (a, b) = data.split_at(data.len() / 3);
        deliver(to.as_fd(), true, true, blocking, &mut [IoSlice::new(a), IoSlice::new(b)], with, 0)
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
            std::thread::sleep(Duration::from_millis(500));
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

    /// `ENOBUFS` at once, on the host this runs on.
    #[test]
    fn a_datagram_waits_for_a_full_receiver() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let go = |blocking| {
            deliver(a.as_fd(), false, true, blocking, &mut [IoSlice::new(&[7; 500])], With::default(), 0)
        };
        let mut queued = 0;
        let full = loop {
            match go(false) {
                Ok(n) => assert_eq!(n, 500),
                Err(e) => break e,
            }
            queued += 1;
        };
        assert_eq!(full, Failed::Host(HostErrno::AGAIN), "after {queued}");
        a.set_write_timeout(Some(Duration::from_millis(40))).unwrap();
        assert_eq!(go(true), Err(Failed::Waiting(Errno::EAGAIN)), "for as long as it may");
        a.set_write_timeout(None).unwrap();
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            let mut buf = [0; 1000];
            (0..=queued).for_each(|_| assert_eq!(b.recv(&mut buf).unwrap(), 500));
        });
        assert_eq!(go(true), Ok(500));
        reader.join().unwrap();
    }

    /// `EMSGSIZE`, on the host this runs on, although there is nothing wrong
    /// with the message.
    #[test]
    fn descriptors_wait_for_a_full_receiver() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        let with = With { ticket: Some(null.as_fd()), ..With::default() };
        let queued = go(&a, &lots(), false, With::default()).unwrap();
        assert_eq!(go(&a, b"more", false, with), Err(Failed::Host(HostErrno::AGAIN)));
        let sender = std::thread::spawn(move || {
            let with = With { ticket: Some(null.as_fd()), ..With::default() };
            go(&a, b"more", true, with)
        });
        std::thread::sleep(Duration::from_millis(50));
        b.read_exact(&mut vec![0; queued]).unwrap();
        assert_eq!(sender.join().unwrap(), Ok(4));
        let mut buf = [0; 10];
        let got = host::recv_msg(b.as_fd(), &mut [std::io::IoSliceMut::new(&mut buf)], false, true, 0, false).unwrap();
        assert!(got.bytes == 4 && got.rights.is_some(), "{} bytes", got.bytes);
    }
}
