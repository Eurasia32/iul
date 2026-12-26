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
/// which it could not be. `None` while the host has no descriptors for it.
fn always_ready() -> Option<libc::pollfd> {
    static PIPE: OnceLock<(OwnedFd, OwnedFd)> = OnceLock::new();
    let (_, write) = match PIPE.get() {
        Some(pipe) => pipe,
        None => {
            let pipe = rustix::pipe::pipe().ok()?;
            for end in [&pipe.0, &pipe.1] {
                rustix::io::fcntl_setfd(end, rustix::io::FdFlags::CLOEXEC).ok()?;
            }
            PIPE.get_or_init(|| pipe)
        }
    };
    Some(libc::pollfd { fd: write.as_raw_fd(), events: libc::POLLOUT, revents: 0 })
}

/// Ask about the first `asked` of `fds`, as `poll` with a timeout of zero does, and answer
/// how many of them are ready or what `poll` refused with.
///
/// The one after them is overwritten, if there is one: it is what this asks with. Without
/// it the answer is the same and may be late.
pub fn poll_now(fds: &mut [libc::pollfd], asked: usize) -> c_int {
    if asked == 0 {
        return 0;
    }
    let ready = if asked < fds.len() { always_ready() } else { None };
    if let Some(ready) = ready {
        fds[asked] = ready;
    }
    let count = asked + usize::from(ready.is_some());
    // SAFETY: `count` entries of a slice that is this function's to write.
    let found = unsafe { libc::poll(fds.as_mut_ptr(), count as libc::nfds_t, 0) };
    // Unless one of the others is no descriptor, or one that Darwin's `poll` cannot ask
    // about: then it says that and looks at nothing.
    let of_its_own = ready.is_some() && found > 0 && fds[asked].revents != 0;
    found - c_int::from(of_its_own)
}

/// What of `events` `fd` is ready for, and the conditions that `poll` reports unasked.
pub fn ready_now(fd: BorrowedFd<'_>, events: c_short) -> c_short {
    let one = libc::pollfd { fd: fd.as_raw_fd(), events, revents: 0 };
    let mut fds = [one; 2];
    poll_now(&mut fds, 1);
    fds[0].revents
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
        assert_eq!(poll_now(&mut asked, n), count, "without room for one more");
        assert_eq!(revents(&asked), revents(&want));

        for (one, want) in asked.iter().zip(&want).filter(|(p, _)| p.fd >= 0 && p.fd != 1 << 20) {
            // SAFETY: open above, for as long as this test runs.
            let fd = unsafe { BorrowedFd::borrow_raw(one.fd) };
            assert_eq!(ready_now(fd, one.events), want.revents);
        }
        assert_eq!(ready_now(idle.as_fd(), libc::POLLIN), 0);
        assert_eq!(poll_now(&mut [], 0), 0);
    }
}
