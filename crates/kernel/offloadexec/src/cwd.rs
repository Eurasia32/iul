//! The host process's working directory, for an in-process handler to run in.
//!
//! A handler resolves its own relative paths, so it needs the host's working
//! directory changed under it — and there is nothing to pass it instead, since
//! it is an arbitrary function. The directory is the process's, and this is a
//! multithreaded process.
//!
//! # Lent to every handler that wants the same one
//!
//! Two offloads at once used to interleave: the second read the *first's*
//! changed cwd as its "original", and restoring afterwards left the process in
//! the guest's directory permanently. One lock across a handler's whole run
//! fixed that, and stopped every handler while one ran: `tool | tool2` filled its
//! pipe and waited for a reader that was waiting for it, and a program that
//! serves until it is stopped kept every other from starting. So the directory is
//! counted: handlers started in one place run together, and one from another
//! place waits until they are done.
//!
//! That wait is the guest's to end. Nothing the process has done by then is an
//! exec, and a signal that kills it does.
//!
//! What remains, and is recorded rather than closed:
//!
//! - Another thread's *relative* host path resolves against the handler's cwd
//!   while it runs. The engine's own file operations do not — realfs opens
//!   through `openat(mount->root_fd, …)` — so this is a hazard for work an
//!   embedder does on its own threads.
//! - `(cd a; tool) | (cd b; tool2)` still waits for itself once the pipe is full.
//!   Darwin has a working directory per thread and does not publish it.
//!
//! The spawn path needs none of it: the child has its own cwd and never touches
//! the parent's.

use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// The directory handlers are running in.
struct Lent {
    /// Its device and inode, which is what makes two of them the same one.
    dir: (u64, u64),
    /// How many. Never 0.
    handlers: usize,
    /// Where the process was.
    home: OwnedFd,
}

static LENT: Mutex<Option<Lent>> = Mutex::new(None);
static GIVEN_BACK: Condvar = Condvar::new();

fn lent() -> MutexGuard<'static, Option<Lent>> {
    LENT.lock().unwrap_or_else(|e| e.into_inner())
}

/// The process is in the directory asked for while this lives.
#[must_use = "the directory goes back when it drops"]
pub(super) struct Cwd(());

impl Cwd {
    /// `None` if the calling task was killed before it had it.
    pub(super) fn take(dir: BorrowedFd<'_>) -> std::io::Result<Option<Cwd>> {
        let st = rustix::fs::fstat(dir)?;
        let id = (st.st_dev as u64, st.st_ino);
        let mut lent = lent();
        loop {
            match &mut *lent {
                Some(l) if l.dir == id => {
                    l.handlers += 1;
                    return Ok(Some(Cwd(())));
                }
                None => {
                    let home = util_fchdir::change(dir)?;
                    *lent = Some(Lent { dir: id, handlers: 1, home });
                    return Ok(Some(Cwd(())));
                }
                Some(_) => {}
            }
            if taskview::current_must_leave().is_some() {
                return Ok(None);
            }
            // Not for ever: what kills this process does not know to look here.
            lent = GIVEN_BACK.wait_timeout(lent, Duration::from_millis(100)).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

impl Drop for Cwd {
    fn drop(&mut self) {
        let mut lent = lent();
        let l = lent.as_mut().expect("lent to the handler that is giving it back");
        l.handlers -= 1;
        if l.handlers == 0 {
            util_fchdir::put_back(lent.take().expect("as above").home);
            GIVEN_BACK.notify_all();
        }
    }
}
