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

use rustix::io::Errno as HostErrno;
use rustix::net::sockopt::Timeout;
use sockabi::guest;
use util_hostsig::For;

use crate::wait::Wait;
use crate::{Errno, Sock, host, rights, rx_err};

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

/// Receive into `bufs`: the answer's `bytes` is what landed in them, and with
/// it any descriptors that came with them.
///
/// The descriptors are the caller's whether it asked for control messages or
/// not, since the bytes they came with are gone from the socket. One that has no
/// use for them drops them, which is Linux's close.
pub(crate) fn receive(
    sock: &Sock<'_>,
    bufs: &mut [IoSliceMut<'_>],
    ask: Ask,
) -> Result<(host::Received, Vec<fs_fdobj::Owned>), Errno> {
    if ask.flags & libc::MSG_OOB != 0 && sock.is_tcp() {
        return urgent(sock, bufs, ask.flags & libc::MSG_PEEK != 0).map(|got| (got, Vec::new()));
    }
    let ask = Ask { control: ask.control || sock.is_unix(), ..ask };
    let stream = sock.ty() == guest::SOCK_STREAM;
    let urgent_gen = if sock.is_tcp() { sock.state().urgent.held_gen() } else { 0 };
    let got = collect(sock.real()?, stream, sock.nonblocking(), bufs, ask)?;
    if sock.is_unix() && !stream && ask.flags & libc::MSG_PEEK == 0 {
        // There is room for a sender that found none.
        for then in unixpeer::with_table(|t| t.read(sock.peer())) {
            then();
        }
    }
    if sock.is_tcp() && got.bytes > 0 && ask.flags & libc::MSG_PEEK == 0 {
        sock.state().urgent.read_on(sock.real()?, urgent_gen);
    }
    let id = got.rights.as_ref().and_then(rights::redeem);
    let fds = match id {
        Some(id) if ask.flags & libc::MSG_PEEK != 0 => {
            unixpeer::with_table(|t| t.peek(sock.peer(), id)).unwrap_or_default()
        }
        Some(id) => {
            unixpeer::with_table(|t| t.take(sock.peer(), id)).map_or_else(Vec::new, |m| m.fds)
        }
        None => Vec::new(),
    };
    Ok((got, fds))
}

/// `MSG_OOB`: one byte, or an error, and never a wait -- Linux's is `EAGAIN`
/// for a blocking caller too. With nowhere to put it, it is taken all the same.
fn urgent(sock: &Sock<'_>, bufs: &mut [IoSliceMut<'_>], peek: bool) -> Result<host::Received, Errno> {
    let byte = sock.state().urgent.take(sock.real()?, peek).map_err(rx_err)?;
    let room = bufs.iter_mut().find(|b| !b.is_empty());
    let (bytes, flags) = if room.is_some() { (1, libc::MSG_OOB) } else { (0, libc::MSG_OOB | libc::MSG_TRUNC) };
    if let Some(room) = room {
        room[0] = byte;
    }
    Ok(host::Received { flags, ..host::Received::of(bytes) })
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
        // Before the peek they are about: bytes that beat the end of the stream
        // are then in it, and so is everything that was there -- unless a
        // message with descriptors begins among it, which one receive does not
        // see past.
        let (ended, there) = if whole && peek {
            (host::at_end(real), host::pending_len(real).unwrap_or(0))
        } else {
            (false, 0)
        };
        let ask = Ask { name: ask.name && got.is_none(), ..ask };
        match once(rest, ask) {
            Ok(new) => {
                let n = new.bytes;
                let have = match &mut got {
                    Some(got) if !peek => {
                        got.bytes += n;
                        got.full_len = got.bytes;
                        got.flags |= new.flags;
                        got.control.extend(new.control);
                        got.rights = new.rights;
                        got.rights_unseen |= new.rights_unseen;
                        got.bytes
                    }
                    got => got.insert(new).bytes,
                };
                // One receive answers for one message's descriptors, so it ends
                // with that message, as Linux's does.
                let passed = got.as_ref().is_some_and(|got| got.rights.is_some() || got.rights_unseen);
                let blocked = n < there.min(total);
                // Nothing more is the end of the stream, and a short answer.
                if !whole || n == 0 || have == total || ended || passed || blocked {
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
                if let Err(e) = wait.until(For::Reading) {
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
    use std::io::{IoSlice, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use unixpeer::ScmId;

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
            std::thread::sleep(Duration::from_millis(400));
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

    /// A message sent beside table entry `id`, if it has one.
    fn pass(to: &UnixStream, data: &[u8], id: Option<u64>) {
        let ticket = id.map(|n| rights::ticket(ScmId::from_number(n)).unwrap());
        let n = host::send_msg(to.as_fd(), &[IoSlice::new(data)], None, ticket.as_ref().map(AsFd::as_fd), 0);
        assert_eq!(n, Ok(data.len()));
    }

    /// The bytes of one receive, and the entry that came with them.
    fn passed(from: &UnixStream, room: usize, flags: c_int) -> (Vec<u8>, Option<u64>) {
        let mut buf = vec![0; room];
        let ask = Ask { flags, name: false, control: true, report: false };
        let got = collect(from.as_fd(), true, false, &mut [IoSliceMut::new(&mut buf)], ask).unwrap();
        buf.truncate(got.bytes);
        (buf, got.rights.as_ref().and_then(rights::redeem).map(ScmId::number))
    }

    /// One descriptor stood in for every message's, so the most a receiver
    /// could tell was that there was something.
    #[test]
    fn a_ticket_says_which_message_it_came_with() {
        let (a, b) = UnixStream::pair().unwrap();
        pass(&a, b"aa", Some(1));
        pass(&a, b"b", Some(1 << 40));
        assert_eq!(passed(&b, 1, 0), (b"a".to_vec(), Some(1)), "with the first of its bytes");
        // Whether the host ends a receive where the next message begins is its
        // business; which bytes that message's number comes with is not.
        let (mut rest, mut second) = passed(&b, 8, 0);
        if second.is_none() {
            assert_eq!(rest, b"a");
            (rest, second) = passed(&b, 8, 0);
        }
        assert_eq!((rest.last(), second), (Some(&b'b'), Some(1 << 40)));
        // Another process's descriptor is not one.
        assert_eq!(rights::redeem(&a), None);
    }

    /// Two messages' descriptors cannot be told apart in one answer.
    #[test]
    fn a_receive_ends_with_the_message_whose_descriptors_it_has() {
        let (a, b) = UnixStream::pair().unwrap();
        pass(&a, b"plain", None);
        pass(&a, b"AB", Some(3));
        pass(&a, b"C", Some(4));
        assert_eq!(passed(&b, 64, libc::MSG_WAITALL), (b"plainAB".to_vec(), Some(3)));
        assert_eq!(passed(&b, 1, libc::MSG_WAITALL), (b"C".to_vec(), Some(4)));
        // Nor seen past by a peek, which waited for the rest for ever.
        pass(&a, b"plain", None);
        pass(&a, b"AB", Some(5));
        let (seen, _) = passed(&b, 64, libc::MSG_WAITALL | libc::MSG_PEEK);
        assert!(b"plainAB".starts_with(&seen) && seen.len() >= 5, "{seen:?}");
        assert_eq!(passed(&b, 64, libc::MSG_WAITALL), (b"plainAB".to_vec(), Some(5)), "and it took nothing");
    }
}
