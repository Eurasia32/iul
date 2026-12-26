//! TCP's urgent byte: whether there is one, and taking it.
//!
//! The host has all of it -- `select`'s third set, `SIOCATMARK`, `MSG_OOB` --
//! and means three things differently from Linux:
//!
//! - `poll` never reports it. XNU's `poll` marks its filter with `EV_OOBAND`
//!   and the filter does not look, so a guest's `POLLPRI`, `EPOLLPRI` and
//!   `exceptfds` were silent. `select` asks the socket itself.
//! - What `select` reports is that the *mark* is still ahead or here. The byte
//!   may have been taken, which on Linux ends it: a program that took the byte
//!   before reading the input in front of it, which is what an urgent byte is
//!   for, would be told again at once, for ever.
//! - Taking the byte takes the mark away if the socket is at it, and **so does
//!   `MSG_PEEK`**, after which the byte cannot be had at all.
//!
//! So this remembers whether the byte was taken, and holds one that had to be
//! taken to be looked at.

use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use rustix::io::Errno as HostErrno;

use crate::host::{self, HostResult};

#[derive(Default)]
enum Byte {
    /// With the host, if there is one: its mark is the answer.
    #[default]
    Hosts,
    /// The guest has had it. The host's mark may outlive that.
    Taken,
    /// Out of the host, and the guest has not had it.
    Held(u8),
}

#[derive(Default)]
struct State {
    byte: Byte,
    /// The socket was at the mark when the byte was taken, and nothing has been
    /// read since: the host has forgotten and Linux has not.
    at_mark: bool,
}

#[derive(Default)]
pub(crate) struct Urgent {
    state: Mutex<State>,
    /// Whether `state` is anything but its default, so that an ordinary receive
    /// on a socket that has never had an urgent byte takes no lock.
    used: AtomicBool,
    /// Bumped each time a byte is placed into `Byte::Held`, so a concurrent
    /// ordinary receive that finished before a peek does not discard the
    /// newly held byte.
    held_gen: AtomicU64,
}

impl Urgent {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Out of the host, if it has one. An error is the host's: `EINVAL` when
    /// there is none, or it was taken, or it is input (`SO_OOBINLINE`), and
    /// `EAGAIN` when it has been announced and has not come.
    fn out(&self, state: &mut State, real: BorrowedFd<'_>) -> HostResult<u8> {
        // Asked first, since the receive may be what ends it.
        let at_mark = host::at_mark(real).unwrap_or(false);
        let byte = host::recv_urgent(real)?;
        state.at_mark = at_mark;
        self.used.store(true, Ordering::Release);
        Ok(byte)
    }

    fn sync_used(&self, state: &State) {
        let used = state.at_mark || !matches!(state.byte, Byte::Hosts);
        self.used.store(used, Ordering::Release);
    }

    /// Snapshot the `Held` generation before an ordinary receive so `read_on`
    /// never discards a byte that a concurrent peek cached after `collect`.
    pub(crate) fn held_gen(&self) -> u64 {
        self.held_gen.load(Ordering::Acquire)
    }

    /// Whether there is a byte nobody has taken: Linux's `POLLPRI`.
    pub(crate) fn pending(&self, real: BorrowedFd<'_>) -> bool {
        let mut state = self.state();
        match state.byte {
            Byte::Held(_) => {
                if host::oobinline(real) {
                    state.byte = Byte::Hosts;
                    self.sync_used(&state);
                    host::has_mark(real)
                } else {
                    true
                }
            }
            Byte::Hosts => host::has_mark(real),
            Byte::Taken if !host::has_mark(real) => {
                state.byte = Byte::Hosts;
                self.sync_used(&state);
                false
            }
            // The mark of the byte that was taken, or a new one's: only taking
            // it tells. Under `SO_OOBINLINE`, the host never delivers out of
            // band, so fall back to the host's mark.
            Byte::Taken => match self.out(&mut state, real) {
                Ok(byte) => {
                    state.byte = Byte::Held(byte);
                    self.held_gen.fetch_add(1, Ordering::Release);
                    true
                }
                Err(HostErrno::INVAL) if host::oobinline(real) => {
                    state.byte = Byte::Hosts;
                    self.sync_used(&state);
                    true
                }
                Err(_) => false,
            },
        }
    }

    /// `MSG_OOB`, with or without `MSG_PEEK`.
    pub(crate) fn take(&self, real: BorrowedFd<'_>, peek: bool) -> HostResult<u8> {
        let mut state = self.state();
        // The host's first: a second urgent byte replaces one nobody took.
        let byte = match self.out(&mut state, real) {
            Ok(byte) => byte,
            Err(HostErrno::INVAL) => {
                if host::oobinline(real) {
                    state.byte = Byte::Hosts;
                    self.sync_used(&state);
                    return Err(HostErrno::INVAL);
                }
                match state.byte {
                    Byte::Held(byte) => byte,
                    _ => return Err(HostErrno::INVAL),
                }
            }
            Err(e) => return Err(e),
        };
        state.byte = if peek {
            self.held_gen.fetch_add(1, Ordering::Release);
            Byte::Held(byte)
        } else {
            Byte::Taken
        };
        self.used.store(true, Ordering::Release);
        Ok(byte)
    }

    /// Input has been received. Past the mark there is no urgent byte any more.
    /// `before_gen` is [`Self::held_gen`] sampled before the receive started.
    pub(crate) fn read_on(&self, real: BorrowedFd<'_>, before_gen: u64) {
        if !self.used.load(Ordering::Acquire) {
            return;
        }
        let mut state = self.state();
        state.at_mark = false;
        let same_held = self.held_gen.load(Ordering::Acquire) == before_gen;
        let clear_byte = match state.byte {
            Byte::Hosts => false,
            Byte::Taken => !host::has_mark(real),
            Byte::Held(_) => same_held && !host::has_mark(real),
        };
        if clear_byte {
            state.byte = Byte::Hosts;
        }
        self.sync_used(&state);
    }

    /// `SO_OOBINLINE` was enabled: re-verify under the lock so a concurrent
    /// disable cannot lose a newer cached urgent byte.
    pub(crate) fn on_oobinline(&self, real: BorrowedFd<'_>) {
        if !self.used.load(Ordering::Acquire) {
            return;
        }
        let mut state = self.state();
        if host::oobinline(real) {
            state.byte = Byte::Hosts;
            self.sync_used(&state);
        }
    }

    /// The receive side was shut down: clear stale mark/`Taken` state while
    /// preserving any already-pulled `Held` urgent byte (matching Linux, where
    /// `tcp_recv_urg` returns an already-valid urgent byte before checking
    /// `RCV_SHUTDOWN`).
    pub(crate) fn shutdown_read(&self) {
        if !self.used.load(Ordering::Acquire) {
            return;
        }
        let mut state = self.state();
        state.at_mark = false;
        if matches!(state.byte, Byte::Taken) {
            state.byte = Byte::Hosts;
        }
        self.sync_used(&state);
    }

    /// `SIOCATMARK`: whether the next byte of input is the one after the mark.
    pub(crate) fn at_mark(&self, real: BorrowedFd<'_>) -> HostResult<bool> {
        if host::at_mark(real)? {
            return Ok(true);
        }
        if !self.used.load(Ordering::Acquire) {
            return Ok(false);
        }
        let mut state = self.state();
        if state.at_mark && host::has_mark(real) {
            // A newer mark arrived ahead of the read position, superseding the
            // one whose byte was taken here.
            state.at_mark = false;
            self.sync_used(&state);
        }
        Ok(state.at_mark)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::io::Errno;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::{AsFd, AsRawFd};
    use std::time::{Duration, Instant};

    struct Pair {
        tx: TcpStream,
        rx: TcpStream,
        urgent: Urgent,
    }

    impl Pair {
        fn new() -> Pair {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let tx = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            Pair { tx, rx: listener.accept().unwrap().0, urgent: Urgent::default() }
        }

        /// `bytes`, the last of them urgent, and wait until it is there.
        fn send(&self, bytes: &[u8]) {
            // SAFETY: `bytes` is that many readable bytes.
            let n = unsafe { libc::send(self.tx.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), libc::MSG_OOB) };
            assert_eq!(n, bytes.len() as isize);
            self.until(bytes.len() - 1);
        }

        fn until(&self, input: usize) {
            let end = Instant::now() + Duration::from_secs(5);
            while host::pending_len(self.rx.as_fd()).unwrap() < input || !host::has_mark(self.rx.as_fd()) {
                assert!(Instant::now() < end, "it never came");
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        fn read(&mut self, n: usize) -> Vec<u8> {
            let gen_before = self.urgent.held_gen();
            let mut buf = vec![0; n];
            let n = self.rx.read(&mut buf).unwrap();
            self.urgent.read_on(self.rx.as_fd(), gen_before);
            buf.truncate(n);
            buf
        }

        fn pending(&self) -> bool {
            self.urgent.pending(self.rx.as_fd())
        }

        fn take(&self) -> HostResult<u8> {
            self.urgent.take(self.rx.as_fd(), false)
        }

        fn at_mark(&self) -> bool {
            self.urgent.at_mark(self.rx.as_fd()).unwrap()
        }
    }

    #[test]
    fn it_is_pending_until_it_is_taken() {
        let p = Pair::new();
        assert!(!p.pending());
        for byte in *b"12" {
            p.send(&[byte]);
            assert!(p.pending() && p.pending(), "asking does not take it");
            assert_eq!(p.take(), Ok(byte));
            assert!(!p.pending());
            assert_eq!(p.take(), Err(Errno::INVAL));
        }
    }

    /// The host's mark is still ahead, and then still there.
    #[test]
    fn taken_before_the_input_in_front_of_it_it_is_gone() {
        let mut p = Pair::new();
        p.send(b"ab!");
        assert!(p.pending());
        assert_eq!(p.take(), Ok(b'!'));
        assert!(!p.pending(), "ahead");
        assert_eq!(p.read(8), b"ab");
        assert!(!p.pending(), "at it");
        // And another at that same mark is not mistaken for it. The mark is there
        // already, so what is waited for is the byte.
        p.send(b"?");
        let end = Instant::now() + Duration::from_secs(5);
        while !p.pending() {
            assert!(Instant::now() < end, "it never came");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(p.pending(), "asking does not take it");
        assert_eq!(p.take(), Ok(b'?'));
        assert!(!p.pending());
    }

    #[test]
    fn a_peek_leaves_it() {
        for bytes in [&b"!"[..], b"ab!"] {
            let p = Pair::new();
            p.send(bytes);
            for _ in 0..2 {
                assert_eq!(p.urgent.take(p.rx.as_fd(), true), Ok(b'!'));
                assert!(p.pending());
            }
            assert_eq!(p.take(), Ok(b'!'));
            assert_eq!(p.urgent.take(p.rx.as_fd(), true), Err(Errno::INVAL));
        }
    }

    #[test]
    fn reading_past_it_ends_it() {
        for peeked in [false, true] {
            let mut p = Pair::new();
            p.send(b"ab!");
            if peeked {
                assert_eq!(p.urgent.take(p.rx.as_fd(), true), Ok(b'!'));
            }
            p.tx.write_all(b"cd").unwrap();
            assert_eq!(p.read(8), b"ab", "a read stops at the mark");
            assert!(p.pending(), "peeked {peeked}");
            assert_eq!(p.read(8), b"cd");
            assert!(!p.pending(), "peeked {peeked}");
            assert_eq!(p.take(), Err(Errno::INVAL));
        }
    }

    #[test]
    fn the_mark_stays_until_something_is_read() {
        let mut p = Pair::new();
        assert!(!p.at_mark());
        p.send(b"ab!");
        assert!(!p.at_mark());
        assert_eq!(p.read(8), b"ab");
        assert!(p.at_mark());
        assert_eq!(p.urgent.take(p.rx.as_fd(), true), Ok(b'!'));
        assert!(p.at_mark(), "looked at");
        assert_eq!(p.take(), Ok(b'!'));
        assert!(p.at_mark(), "taken");
        p.tx.write_all(b"cd").unwrap();
        assert_eq!(p.read(8), b"cd");
        assert!(!p.at_mark());
    }

    #[test]
    fn new_mark_ahead_clears_stale_at_mark() {
        let mut p = Pair::new();
        p.send(b"ab!");
        assert_eq!(p.read(8), b"ab");
        assert!(p.at_mark());
        assert_eq!(p.take(), Ok(b'!'));
        assert!(p.at_mark(), "still at taken mark before more input");
        // Another urgent byte arrives behind new input; the old mark is gone.
        p.send(b"xy?");
        assert!(!p.at_mark(), "new mark is ahead, not here");
        assert_eq!(p.take(), Ok(b'?'));
        assert!(!p.at_mark(), "taking ahead does not inherit stale at_mark");
    }

    #[test]
    fn oobinline_after_peek_and_take() {
        let p = Pair::new();
        p.send(b"ab!");
        assert_eq!(p.urgent.take(p.rx.as_fd(), true), Ok(b'!'));
        assert!(p.pending());
        host::setsockopt_int(p.rx.as_fd(), libc::SOL_SOCKET, libc::SO_OOBINLINE, 1).unwrap();
        // Even without calling `on_oobinline`, `take` must honor SO_OOBINLINE.
        assert_eq!(p.take(), Err(Errno::INVAL));
        p.urgent.shutdown_read();
        assert!(!p.urgent.used.load(Ordering::Acquire));
    }
}
