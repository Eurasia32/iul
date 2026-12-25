//! Waiting for a socket to become ready, and who the caller is.
//!
//! This is *task* policy rather than socket policy, which is why it was the last
//! thing left in `fs/sock.c`: it asks whether a guest signal is pending, and it
//! sets `blocking` so the futex-stall diagnostic can say what this thread is
//! doing.
//!
//! # Nothing else waits
//!
//! Every host call this crate makes on a socket is one that cannot block, and a
//! call that has to wait does it here. A guest signal ends a wait with one
//! `SIGUSR1` to the host thread, and that ends a `send`, an `accept` or a
//! `connect` only if the thread is already inside it: sent a moment earlier it
//! was gone, and the call slept through it. [`util_hostsig::park`] has no such
//! moment.

use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::Duration;

use kernel_syscallrestart::Restart;
use rustix::net::sockopt::Timeout;
use util_hostsig::{For, Parked, park};
use util_timeabi::monotonic_ns;

use crate::Errno;

/// `EINTR`, and whether the syscall it interrupts may be restarted: Linux's
/// `sock_intr_errno`, which is `ERESTARTSYS` for a wait with no timeout and
/// `EINTR` for one with, because a timed wait restarted from the top would
/// never time out.
///
/// The dispatcher sees the arguments, and the timeout is the socket's, so this
/// is where the class is known: it takes `recv` and its like for calls that
/// never restart, and `read` and `write` for ones that always may. Until
/// 2026-09-04 nothing corrected it, and a `recv` under an `SA_RESTART` handler
/// answered `EINTR` where Linux went on waiting; `sock_probe` measured a `recv`
/// with no `SO_RCVTIMEO` interrupted by an alarm and then written to.
fn interrupted(timed: bool) -> Errno {
    let class = if timed { Restart::Never } else { Restart::IfHandlerAsks };
    taskview::with_current_restart(|restart| restart.reclassify(class));
    Errno::EINTR
}

/// The `sock` channel: the NETDIAG lines a blocking wait prints.
///
/// A `cfg` since 2026-09-06, where it was a pair of calls into `kernel/log.c`
/// — the crate could not see `#if DEBUG_sock` and asked C for it at runtime.
fn trace(text: &str) {
    logchan::line(logchan::Channel::Sock, text);
}

/// The waiting of one call.
///
/// One, however many times it has to wait: `SO_RCVTIMEO` and `SO_SNDTIMEO`
/// bound the call, so the deadline is taken once. A receive of ten bytes that
/// arrive one at a time started its timeout again at each.
pub(crate) struct Wait<'a> {
    real: BorrowedFd<'a>,
    which: Timeout,
    /// When the call gives up, on [`monotonic_ns`]. Read from the socket the
    /// first time there is something to wait for, so that a call that never
    /// waits does not ask.
    deadline: std::cell::OnceCell<Option<u64>>,
}

impl<'a> Wait<'a> {
    pub(crate) fn new(real: BorrowedFd<'a>, which: Timeout) -> Wait<'a> {
        Wait { real, which, deadline: std::cell::OnceCell::new() }
    }

    fn deadline(&self) -> Option<u64> {
        *self.deadline.get_or_init(|| {
            let timeout = rustix::net::sockopt::socket_timeout(self.real, self.which).ok().flatten()?;
            // Saturating: a guest may set `{LLONG_MAX, 0}`, and a deadline past
            // the end of time is one that never arrives, which is what it asked.
            Some(monotonic_ns().saturating_add(u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX)))
        })
    }

    /// `EINTR` if a guest signal is waiting, without waiting for one.
    pub(crate) fn look(&self) -> Result<(), Errno> {
        if taskview::current_signal_pending() { Err(interrupted(self.deadline().is_some())) } else { Ok(()) }
    }

    /// Wait for the socket to be ready. `EINTR` for a guest signal, `EAGAIN`
    /// when the socket's own timeout expires.
    pub(crate) fn until(&mut self, want: For) -> Result<(), Errno> {
        self.until_or(want, || false)
    }

    /// [`Wait::until`], or until `also` holds. Whoever makes it hold has to
    /// interrupt this thread's host call afterwards.
    pub(crate) fn until_or(&mut self, want: For, also: impl Fn() -> bool) -> Result<(), Errno> {
        self.sleep(Some(want), None, also)
    }

    /// Wait for `length`, or for what would end [`Wait::until`].
    pub(crate) fn pause(&mut self, length: Duration) -> Result<(), Errno> {
        self.sleep(None, Some(length), || false)
    }

    fn sleep(&mut self, want: Option<For>, length: Option<Duration>, also: impl Fn() -> bool) -> Result<(), Errno> {
        /// How often a wait that has no end says so on the `sock` channel.
        const REPORT: Duration = Duration::from_secs(60);
        let deadline = self.deadline();
        let start = monotonic_ns();
        let end = length.map(|l| start.saturating_add(l.as_nanos() as u64));
        let say = |what: &str| {
            trace(&format!(
                "NETDIAG sock_wait(pid={} comm={} fd={} for={want:?}) {what} after {}ms",
                taskview::current_pid(),
                taskview::current_comm(),
                self.real.as_raw_fd(),
                (monotonic_ns() - start) / 1_000_000,
            ));
        };
        loop {
            self.look()?;
            if also() {
                return Ok(());
            }
            let now = monotonic_ns();
            if deadline.is_some_and(|d| now >= d) {
                say("deadline-expired");
                return Err(Errno::EAGAIN);
            }
            if end.is_some_and(|end| now >= end) {
                return Ok(());
            }
            let left = [deadline, end].into_iter().flatten().map(|t| Duration::from_nanos(t - now));
            let left = left.fold(REPORT, Duration::min);

            taskview::set_blocking(true);
            let on = want.map(|want| (self.real, want));
            let ended = park(on, Some(left), libc::SIGUSR1, || taskview::current_signal_pending() || also());
            taskview::set_blocking(false);
            match ended {
                Parked::Ready => return Ok(()),
                Parked::Interrupted => {}
                Parked::TimedOut if left == REPORT => say("still waiting"),
                Parked::TimedOut => {}
            }
        }
    }
}

/// The calling task's identity, for `SO_PEERCRED` and the credentials a unix
/// socket carries.
///
/// Three `*mut` out-parameters until 2026-09-16, whose one caller wrote the
/// three locals and then assembled exactly this struct from them --
/// `unixpeer::Ucred` is the shape the answer already had.
pub(crate) fn caller_cred() -> unixpeer::Ucred {
    taskview::with_current_creds(|creds| unixpeer::Ucred {
        pid: taskview::current_pid(),
        uid: creds.euid(),
        gid: creds.egid(),
    })
    .expect("a socket call runs on a guest thread")
}
