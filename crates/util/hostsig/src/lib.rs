//! The calling thread's host signal mask, and the process's host handlers.
//!
//! Three crates changed the mask, each building a `sigset_t` from `mem::zeroed` and
//! two libc calls and then calling `pthread_sigmask`, every step in `unsafe`.
//! None of it touches memory but the set on the stack and the calling thread's
//! own mask, so it is safe here, once. All of it is async-signal-safe, which
//! the crash handler relies on.
//!
//! Three more installed handlers, each with a `mem::zeroed` `sigaction` and
//! `sa_sigaction = f as *const () as usize`. That cast erases the handler's
//! type: a missing `extern "C"` and an `SA_SIGINFO` that disagrees with the
//! handler's arity both compiled and failed only when a signal arrived.
//! [`Handler`] keeps the type, and [`install`] derives `SA_SIGINFO` from it.

use std::ffi::{c_int, c_void};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::Duration;

/// The set holding exactly `signals`.
pub fn set_of(signals: &[c_int]) -> libc::sigset_t {
    let mut set: libc::sigset_t = 0;
    // SAFETY: `set` is a local `sigset_t`.
    unsafe {
        libc::sigemptyset(&mut set);
        for &s in signals {
            libc::sigaddset(&mut set, s);
        }
    }
    set
}

fn change(how: c_int, set: &libc::sigset_t) -> libc::sigset_t {
    let mut old: libc::sigset_t = 0;
    // SAFETY: both are local sets; this changes the calling thread's mask only.
    unsafe { libc::pthread_sigmask(how, set, &mut old) };
    old
}

/// Block `signals` in this thread, answering the mask it had.
pub fn block(signals: &[c_int]) -> libc::sigset_t {
    change(libc::SIG_BLOCK, &set_of(signals))
}

/// Unblock `signals` in this thread.
pub fn unblock(signals: &[c_int]) {
    change(libc::SIG_UNBLOCK, &set_of(signals));
}

/// Put back a mask [`block`] answered.
pub fn restore(old: &libc::sigset_t) {
    change(libc::SIG_SETMASK, old);
}

/// What a wait on a descriptor is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum For {
    /// Something to read, or the end of it.
    Reading,
    /// Room to write, or nobody to write to.
    Writing,
}

/// How [`park`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parked {
    /// The descriptor is ready -- or is not one, which the next call on it says
    /// better than this can.
    Ready,
    /// `wake` arrived, or `stop` said so.
    Interrupted,
    TimedOut,
}

/// Sleep for `timeout`, or until the descriptor `on` names is ready, unless the
/// signal `wake` is on its way.
///
/// **There is no window.** A thread that asks "is anything pending?" and then
/// blocks in a host call can be told between the two, and what tells it is one
/// `pthread_kill`: it interrupts nothing, and the call sleeps through the
/// signal it was sent for. Here `wake` is blocked before `stop` is asked, so
/// one sent from then on stays pending, and `pselect` lets it in and goes to
/// sleep as one step. `wake`'s handler must have been installed without
/// `SA_RESTART`.
///
/// `None` waits for ever.
pub fn park(on: Option<(BorrowedFd<'_>, For)>, timeout: Option<Duration>, wake: c_int, stop: impl FnOnce() -> bool) -> Parked {
    struct Restore(libc::sigset_t);
    impl Drop for Restore {
        fn drop(&mut self) {
            restore(&self.0);
        }
    }
    let guard = Restore(block(&[wake]));
    if stop() {
        Parked::Interrupted
    } else {
        let mut during = guard.0;
        // SAFETY: a local set.
        unsafe { libc::sigdelset(&mut during, wake) };
        select(on, timeout, &during)
    }
}

fn select(on: Option<(BorrowedFd<'_>, For)>, timeout: Option<Duration>, mask: &libc::sigset_t) -> Parked {
    unsafe extern "C" {
        // The one without a limit at `FD_SETSIZE`, which an app with a thousand
        // descriptors open is past.
        #[cfg_attr(target_vendor = "apple", link_name = "pselect$DARWIN_EXTSN")]
        fn pselect(
            n: c_int,
            read: *mut c_void,
            write: *mut c_void,
            except: *mut c_void,
            timeout: *const libc::timespec,
            mask: *const libc::sigset_t,
        ) -> c_int;
    }
    // An `fd_set` is an array of words, one bit a descriptor. 64-bit ones, the
    // larger of the two hosts'; both number bits from the least significant.
    const _: () = assert!(cfg!(target_endian = "little"));
    const BITS: usize = u64::BITS as usize;
    let mut near = [0u64; 1024 / BITS];
    let mut far = Vec::new();
    let (mut read, mut write) = (std::ptr::null_mut(), std::ptr::null_mut());
    let mut count = 0;
    if let Some((fd, want)) = on {
        let at = fd.as_raw_fd() as usize;
        let set = if at < 1024 {
            &mut near[..]
        } else {
            far.resize(at / BITS + 1, 0u64);
            &mut far[..]
        };
        set[at / BITS] |= 1 << (at % BITS);
        *match want {
            For::Reading => &mut read,
            For::Writing => &mut write,
        } = set.as_mut_ptr().cast::<c_void>();
        count = at as c_int + 1;
    }
    // Up to the whole microsecond the host counts in, so that it is never short.
    // A length past what the host's fields hold is as good as for ever; Darwin
    // refuses one above a hundred million seconds.
    let ts = timeout.map(|t| {
        let t = t.min(Duration::from_secs(99_999_999)) + Duration::from_nanos(999);
        let nanos = t.subsec_nanos();
        libc::timespec { tv_sec: t.as_secs() as _, tv_nsec: (nanos - nanos % 1000) as _ }
    });
    // SAFETY: each set covers the `count` descriptors named, or is null; the
    // timeout and the mask are locals the call only reads.
    let n = unsafe { pselect(count, read, write, std::ptr::null_mut(), ts.as_ref().map_or(std::ptr::null(), std::ptr::from_ref), mask) };
    match n {
        0 => Parked::TimedOut,
        n if n > 0 => Parked::Ready,
        _ if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) => Parked::Interrupted,
        _ => Parked::Ready,
    }
}

/// A host signal handler, typed so the convention and arity are checked.
#[derive(Clone, Copy)]
pub enum Handler {
    Plain(extern "C" fn(c_int)),
    /// Installed with `SA_SIGINFO`.
    Info(unsafe extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void)),
}

/// Run `handler` for each of `signals`, with `mask` blocked while it runs,
/// on the alternate stack if `on_stack`.
///
/// # Safety
/// `handler` may run at any instruction of any thread: it must be
/// async-signal-safe, or end the process without returning to the code it
/// interrupted.
pub unsafe fn install(signals: &[c_int], handler: Handler, mask: &[c_int], on_stack: bool) {
    let (addr, info) = match handler {
        Handler::Plain(f) => (f as usize, 0),
        Handler::Info(f) => (f as usize, libc::SA_SIGINFO),
    };
    let sa = libc::sigaction {
        sa_sigaction: addr,
        sa_mask: set_of(mask),
        sa_flags: info | if on_stack { libc::SA_ONSTACK } else { 0 },
    };
    for &sig in signals {
        // SAFETY: `sa` is a complete local action; the handler's contract is
        // the caller's.
        unsafe { libc::sigaction(sig, &sa, std::ptr::null_mut()) };
    }
}

/// Ignore `sig` in the whole process.
pub fn ignore(sig: c_int) {
    // SAFETY: `SIG_IGN` runs no code.
    unsafe { libc::signal(sig, libc::SIG_IGN) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked(sig: c_int) -> bool {
        let now = block(&[]);
        // SAFETY: a local set.
        unsafe { libc::sigismember(&now, sig) == 1 }
    }

    /// Block, see it blocked, restore, see it not; and unblock undoes a block.
    #[test]
    fn a_block_is_undone_by_restoring_or_unblocking() {
        std::thread::spawn(|| {
            assert!(!blocked(libc::SIGUSR2));
            let old = block(&[libc::SIGUSR2, libc::SIGHUP]);
            assert!(blocked(libc::SIGUSR2) && blocked(libc::SIGHUP));
            restore(&old);
            assert!(!blocked(libc::SIGUSR2) && !blocked(libc::SIGHUP));
            block(&[libc::SIGUSR2]);
            unblock(&[libc::SIGUSR2]);
            assert!(!blocked(libc::SIGUSR2));
        })
        .join()
        .unwrap();
    }

    fn pair() -> (std::os::unix::net::UnixStream, std::os::unix::net::UnixStream) {
        std::os::unix::net::UnixStream::pair().unwrap()
    }

    /// The signal that arrives between the question and the sleep, made to
    /// arrive exactly there: `stop` sends it and answers no.
    #[test]
    fn a_signal_sent_after_the_last_look_still_ends_the_wait() {
        use std::os::fd::AsFd;
        extern "C" fn noop(_: c_int) {}
        std::thread::spawn(|| {
            // SAFETY: no-op handler, avoids touching shared `SEEN` used by sibling tests.
            unsafe { install(&[libc::SIGWINCH], Handler::Plain(noop), &[], false) };
            let (a, _b) = pair();
            let long = Some(Duration::from_secs(20));
            let start = std::time::Instant::now();
            let ended = park(Some((a.as_fd(), For::Reading)), long, libc::SIGWINCH, || {
                // SAFETY: this thread, and a handler is installed.
                unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGWINCH) };
                false
            });
            assert_eq!(ended, Parked::Interrupted);
            assert!(start.elapsed() < Duration::from_secs(10), "it slept: {:?}", start.elapsed());
            assert!(!blocked(libc::SIGWINCH), "and the mask is what it was");
            assert_eq!(park(None, long, libc::SIGWINCH, || true), Parked::Interrupted);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_wait_ends_when_the_descriptor_is_ready_or_the_time_is_up() {
        use std::io::Write;
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        let (a, mut b) = pair();
        let wait = |on, ms| park(on, Some(Duration::from_millis(ms)), libc::SIGWINCH, || false);
        for on in [None, Some((a.as_fd(), For::Reading))] {
            let start = std::time::Instant::now();
            assert_eq!(wait(on, 50), Parked::TimedOut);
            assert!(start.elapsed() >= Duration::from_millis(50), "{:?}", start.elapsed());
        }
        assert_eq!(wait(Some((a.as_fd(), For::Writing)), 5000), Parked::Ready, "there is room");
        b.write_all(b"x").unwrap();
        assert_eq!(wait(Some((a.as_fd(), For::Reading)), 5000), Parked::Ready);
        // A number `fd_set` has no bit for.
        // SAFETY: raises this process's own limit, and owns what it duplicates.
        let high = unsafe {
            let mut limit: libc::rlimit = std::mem::zeroed();
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
            limit.rlim_cur = limit.rlim_max.min(4096);
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
            libc::fcntl(a.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 2000)
        };
        assert!(high >= 2000, "a high descriptor: {}", std::io::Error::last_os_error());
        // SAFETY: just made.
        let high = unsafe { OwnedFd::from_raw_fd(high) };
        assert_eq!(wait(Some((high.as_fd(), For::Reading)), 5000), Parked::Ready);
        drop(b);
    }

    static SEEN: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

    extern "C" fn plain(sig: c_int) {
        SEEN.store(sig, std::sync::atomic::Ordering::SeqCst);
    }

    extern "C" fn info(_: c_int, si: *mut libc::siginfo_t, _: *mut c_void) {
        // SAFETY: the kernel's argument to an `SA_SIGINFO` handler.
        SEEN.store(unsafe { (*si).si_signo }, std::sync::atomic::Ordering::SeqCst);
    }

    fn flags(sig: c_int) -> c_int {
        let mut old = std::mem::MaybeUninit::<libc::sigaction>::uninit();
        // SAFETY: a query; `old` is filled on success.
        assert_eq!(unsafe { libc::sigaction(sig, std::ptr::null(), old.as_mut_ptr()) }, 0);
        // SAFETY: filled above.
        unsafe { old.assume_init() }.sa_flags
    }

    /// Both kinds run, and the flags follow the kind: Darwin's trampoline
    /// passes a `siginfo_t` either way, so only the flag shows a mismatch.
    /// One test, since handlers are process-wide.
    #[test]
    fn install_runs_each_kind_of_handler() {
        use std::sync::atomic::Ordering::SeqCst;
        // SAFETY: both handlers store one atomic.
        unsafe { install(&[libc::SIGUSR1], Handler::Info(info), &[], true) };
        assert_eq!(flags(libc::SIGUSR1), libc::SA_SIGINFO | libc::SA_ONSTACK);
        // SAFETY: a handler is installed.
        unsafe { libc::raise(libc::SIGUSR1) };
        assert_eq!(SEEN.swap(0, SeqCst), libc::SIGUSR1, "siginfo carries the signal");
        // SAFETY: as above.
        unsafe { install(&[libc::SIGUSR1], Handler::Plain(plain), &[], false) };
        assert_eq!(flags(libc::SIGUSR1), 0);
        // SAFETY: as above.
        unsafe { libc::raise(libc::SIGUSR1) };
        assert_eq!(SEEN.swap(0, SeqCst), libc::SIGUSR1);
    }
}
