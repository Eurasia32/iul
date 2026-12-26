//! Waking for TCP's urgent byte, which the host's `poll` sleeps through.
//!
//! `poll` waits on a read filter, and an urgent byte is not input. The filter
//! that hears one is `EVFILT_EXCEPT` with `NOTE_OOB`, on a kqueue -- which `poll`
//! can wait on, so a set that wants `POLLPRI` of a socket has one among what it
//! sleeps on.

use std::ffi::{c_int, c_void};
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr;

/// The filter, for `EV_ADD`: what [`UrgentWatch`] and an epoll set register.
///
/// `NOTE_OOB` alone also fires for input, being the read filter underneath.
/// `NOTE_LOWAT` with more than a socket holds leaves that out until its buffer
/// is full.
pub fn urgent_filter(host_fd: c_int, flags: u16, udata: *mut c_void) -> libc::kevent {
    libc::kevent {
        ident: host_fd as usize,
        filter: libc::EVFILT_EXCEPT,
        flags,
        fflags: libc::NOTE_OOB | libc::NOTE_LOWAT,
        data: c_int::MAX as isize,
        udata,
    }
}

/// A kqueue that becomes readable when an urgent byte comes to one of its
/// sockets.
///
/// Each is reported once (`EV_CLEAR`), and only as a reason to look again: the
/// mark of a byte that was taken is reported too.
pub(crate) struct UrgentWatch(OwnedFd);

impl UrgentWatch {
    /// On these sockets. `None` when the host has no descriptor or memory for
    /// it, and the wait is then its slice late for an urgent byte.
    pub(crate) fn new(sockets: impl Iterator<Item = c_int>) -> Option<UrgentWatch> {
        let mut changes = Vec::new();
        for fd in sockets {
            changes.try_reserve(1).ok()?;
            // With a receipt each, so that one the host refuses does not end
            // the rest.
            changes.push(urgent_filter(fd, libc::EV_ADD | libc::EV_CLEAR | libc::EV_RECEIPT, ptr::null_mut()));
        }
        if changes.is_empty() {
            return None;
        }
        let n = c_int::try_from(changes.len()).ok()?;
        let kq = rustix::event::kqueue::kqueue().ok()?;
        let changes = changes.as_mut_ptr();
        // SAFETY: `n` changes, which the receipts replace.
        let done = unsafe { libc::kevent(kq.as_raw_fd(), changes, n, changes, n, ptr::null()) };
        (done >= 0).then_some(UrgentWatch(kq))
    }

    pub(crate) fn fd(&self) -> c_int {
        self.0.as_raw_fd()
    }

    /// Take what it reports, so that it is quiet until there is more.
    pub(crate) fn drain(&self) {
        let now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        let mut events = [urgent_filter(-1, 0, ptr::null_mut()); 16];
        loop {
            let room = events.len() as c_int;
            // SAFETY: no changes, and room for as many events as it says.
            let n = unsafe { libc::kevent(self.fd(), ptr::null(), 0, events.as_mut_ptr(), room, &now) };
            if n < room {
                return;
            }
        }
    }
}
