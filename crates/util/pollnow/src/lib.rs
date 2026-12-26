//! What host descriptors are ready for now, without waiting.
//!
//! That is `poll` with a timeout of zero, and on Darwin it waits all the same when nothing
//! is ready: the thread is queued with a deadline that has passed, and gives up its
//! processor. It took 27 us where the same call with something to report took 0.9 (macOS
//! 15). Most of these questions are asked before a wait, to find nothing.
//!
//! So there is always something to report: one more descriptor is asked about, which is
//! ready whatever happens. What `poll` says of the others is the same.
//!
//! `kevent` waits like that too. `kevent64` can be told not to, `KEVENT_FLAG_IMMEDIATE`,
//! and what has a kqueue of its own does that.

use std::ffi::{c_int, c_short};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::sync::OnceLock;

/// The end of a pipe that can be written, since nobody does; and the other end, without
/// which it could not be. `None` while the host has no descriptors for it, or on first
/// initialization if either newly allocated endpoint collides with a descriptor in `asked`
/// (which would turn a `POLLNVAL` into readiness on this private pipe).
fn always_ready(asked: &[libc::pollfd]) -> Option<libc::pollfd> {
    static PIPE: OnceLock<(OwnedFd, OwnedFd)> = OnceLock::new();
    let (_, write) = match PIPE.get() {
        Some(pipe) => pipe,
        None => {
            let pipe = rustix::pipe::pipe().ok()?;
            for end in [&pipe.0, &pipe.1] {
                rustix::io::fcntl_setfd(end, rustix::io::FdFlags::CLOEXEC).ok()?;
            }
            let (r, w) = (pipe.0.as_raw_fd(), pipe.1.as_raw_fd());
            if asked.iter().any(|p| p.fd == r || p.fd == w) {
                return None;
            }
            PIPE.get_or_init(|| pipe)
        }
    };
    Some(libc::pollfd { fd: write.as_raw_fd(), events: libc::POLLOUT, revents: 0 })
}

/// Ask about the first `asked` of `fds`, as `poll` with a timeout of zero does, and answer
/// how many of them are ready or what `poll` refused with.
///
/// The one after them is overwritten and cleared, if there is one: it is what this asks
/// with. Without it the answer is the same and may be late.
pub fn poll_now(fds: &mut [libc::pollfd], asked: usize) -> c_int {
    assert!(asked <= fds.len(), "poll_now: asked ({asked}) exceeds fds.len() ({})", fds.len());
    if asked == 0 {
        return 0;
    }
    let ready = if asked < fds.len() { always_ready(&fds[..asked]) } else { None };
    let mut with_sentinel = ready.is_some();
    if let Some(ready) = ready {
        fds[asked] = ready;
    }
    let call = |fds: &mut [libc::pollfd], n: usize| -> c_int {
        let Ok(nfds) = libc::nfds_t::try_from(n) else {
            return -1;
        };
        loop {
            // SAFETY: `n <= fds.len()`, and `fds` is exclusively borrowed.
            let res = unsafe { libc::poll(fds.as_mut_ptr(), nfds, 0) };
            if res < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return res;
        }
    };

    let count = asked + usize::from(with_sentinel);
    let mut found = call(fds, count);
    // On Darwin, `asked == RLIMIT_NOFILE` plus the sentinel exceeds the per-call
    // `OPEN_MAX` / `RLIMIT_NOFILE` cap and returns `EINVAL`; retry without the
    // sentinel so a valid caller array still succeeds.
    if found < 0
        && with_sentinel
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL)
    {
        with_sentinel = false;
        found = call(fds, asked);
    }

    let of_its_own = with_sentinel && found > 0 && fds[asked].revents != 0;
    if ready.is_some() {
        fds[asked] = libc::pollfd { fd: -1, events: 0, revents: 0 };
    }
    if found < 0 { found } else { found - c_int::from(of_its_own) }
}

/// What of `events` `fd` is ready for, and the conditions that `poll` reports unasked,
/// or `None` if the host `poll` failed.
pub fn try_ready_now(fd: BorrowedFd<'_>, events: c_short) -> Option<c_short> {
    let one = libc::pollfd { fd: fd.as_raw_fd(), events, revents: 0 };
    let mut fds = [one; 2];
    (poll_now(&mut fds, 1) >= 0).then_some(fds[0].revents)
}

/// What of `events` `fd` is ready for, and the conditions that `poll` reports unasked.
pub fn ready_now(fd: BorrowedFd<'_>, events: c_short) -> c_short {
    try_ready_now(fd, events).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    fn plain(fds: &mut [libc::pollfd]) -> c_int {
        // SAFETY: a slice of the caller's.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 0) }
    }

    /// Of pipes and sockets with something to read, with nothing, full, and without a peer.
    #[test]
    fn the_answers_are_polls() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let pipes: Vec<_> = (0..4).map(|_| rustix::pipe::pipe().unwrap()).collect();
        let [(idle, idle_write), (full, full_write), (ended, ended_write), (left, left_write)] = pipes.try_into().unwrap();
        rustix::fs::fcntl_setfl(&full_write, rustix::fs::OFlags::NONBLOCK).unwrap();
        while rustix::io::write(&full_write, &[0; 512]).is_ok() {}
        drop((ended_write, left));
        let (quiet, _peer) = UnixStream::pair().unwrap();
        let (told, mut tells) = UnixStream::pair().unwrap();
        tells.write_all(b"x").unwrap();
        let (alone, gone) = UnixStream::pair().unwrap();
        drop(gone);
        let of = |fd: BorrowedFd<'_>| libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN | libc::POLLOUT, revents: 0 };
        let mut asked: Vec<_> = [idle.as_fd(), idle_write.as_fd(), full.as_fd(), full_write.as_fd(), ended.as_fd(), left_write.as_fd()]
            .into_iter()
            .chain([quiet.as_fd(), told.as_fd(), alone.as_fd()])
            .map(of)
            .collect();
        // One that is left out of the question, and one that is no descriptor.
        asked.extend([libc::pollfd { fd: -1, events: libc::POLLIN, revents: 0 }, libc::pollfd { fd: 1 << 20, events: libc::POLLIN, revents: 0 }]);
        let revents = |fds: &[libc::pollfd]| fds.iter().map(|p| p.revents).collect::<Vec<_>>();

        let n = asked.len();
        let mut want = asked.clone();
        let count = plain(&mut want);
        assert!(count > 4 && (count as usize) < n, "some are ready and some are not: {count}");
        let mut with_room = asked.clone();
        with_room.push(libc::pollfd { fd: -1, events: 0, revents: 0 });
        assert_eq!(poll_now(&mut with_room, n), count);
        assert_eq!(revents(&with_room[..n]), revents(&want));
        assert_eq!((with_room[n].fd, with_room[n].events, with_room[n].revents), (-1, 0, 0), "sentinel cleared");
        assert_eq!(poll_now(&mut asked, n), count, "without room for one more");
        assert_eq!(revents(&asked), revents(&want));

        for (one, want) in asked.iter().zip(&want).filter(|(p, _)| p.fd >= 0 && p.fd != 1 << 20) {
            // SAFETY: open above, for as long as this test runs.
            let fd = unsafe { BorrowedFd::borrow_raw(one.fd) };
            assert_eq!(ready_now(fd, one.events), want.revents);
            assert_eq!(try_ready_now(fd, one.events), Some(want.revents));
        }
        assert_eq!(ready_now(idle.as_fd(), libc::POLLIN), 0);
        assert_eq!(try_ready_now(idle.as_fd(), libc::POLLIN), Some(0));
        assert_eq!(poll_now(&mut [], 0), 0);
    }

    #[test]
    #[should_panic(expected = "exceeds fds.len()")]
    fn rejects_asked_past_slice_end() {
        let mut fds = [libc::pollfd { fd: -1, events: 0, revents: 0 }; 1];
        poll_now(&mut fds, 2);
    }
}
