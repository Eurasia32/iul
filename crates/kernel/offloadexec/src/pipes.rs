//! Pipe forwarding between native processes and guest file descriptors.

use super::*;

// ---------------------------------------------------------------------------
// Forwarding a pipe to where the guest's output goes
// ---------------------------------------------------------------------------

/// Where a forwarding thread writes.
pub(super) enum Sink {
    /// A guest descriptor, written through its `fd_ops` — which is the tty
    /// driver, and on iOS is what reaches the terminal UI. Held by the
    /// thread and released when it ends.
    Guest(fs_fdobj::Owned),
}

/// What a thread is to do.
pub(super) type Work = Box<dyn FnOnce() + Send>;
type Thread = std::thread::JoinHandle<()>;

/// A host thread for `work`, if the host has one: a process may have only so
/// many, and every guest thread is one. `std::thread::spawn` panics when it has
/// not, which on a guest thread ended the emulator, every other session with it.
///
/// What asks for one takes this as a parameter, so that a test can refuse
/// without using up the machine's.
pub(super) fn host_thread(work: Work) -> std::io::Result<Thread> {
    std::thread::Builder::new().name("iul-offload".into()).spawn(work)
}

/// Read a pipe until EOF and write everything to `sink`, converting a bare
/// `\r` to `\n` so progress-bar output does not overwrite itself.
///
/// Consumes `pipe_rd` however it ends.
fn forward(pipe_rd: OwnedFd, sink: Sink) -> Work {
    Box::new(move || {
        let sink = sink;
        let mut pipe = std::fs::File::from(pipe_rd);
        let mut buf = [0u8; 4096];
        loop {
            let n = match std::io::Read::read(&mut pipe, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            for i in 0..n {
                // `\r\n` is fine; a lone `\r` becomes a newline.
                if buf[i] == b'\r' && !(i + 1 < n && buf[i + 1] == b'\n') {
                    buf[i] = b'\n';
                }
            }
            write_all(&sink, &buf[..n]);
        }
        // The read end closes with `pipe`, and a `Sink::Guest`'s reference
        // goes with `sink`.
    })
}

fn write_all(sink: &Sink, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let w = match sink {
            Sink::Guest(fd) => match fd.ops.filter(|ops| ops.caps().write) {
                Some(ops) => ops.write(fd, bytes),
                None => break,
            },
        };
        if w <= 0 {
            break;
        }
        bytes = &bytes[w as usize..];
    }
}

/// A standard stream of a native program: the write end it is given, and the
/// thread that carries what it writes to where the guest's own goes. `None` for
/// a stream the guest has closed.
pub(super) type Output = Option<(OwnedFd, Thread)>;

/// The guest's stdout and stderr as a native program has them. An error is the
/// guest's to be told: the host has no pipe or no thread for one, and then
/// neither is left behind.
pub(super) fn outputs(
    stdio: &Stdio,
    mut thread: impl FnMut(Work) -> std::io::Result<Thread>,
) -> Result<(Output, Output), c_int> {
    let mut output = |to: &Option<fs_fdobj::Owned>| -> Result<Output, c_int> {
        let Some(to) = to else { return Ok(None) };
        let (rd, wr) = make_pipe().ok_or(guest_errno::c_int_::EMFILE)?;
        let thread = thread(forward(rd, Sink::Guest(to.clone()))).map_err(|_| guest_errno::c_int_::EAGAIN)?;
        Ok(Some((wr, thread)))
    };
    Ok((output(&stdio.stdout)?, output(&stdio.stderr)?))
}

/// Held where a host process is made, and where a descriptor is not
/// close-on-exec yet: Darwin has no `pipe2`, so a pipe is made and then marked,
/// and a program started in between took the write end of another's output with
/// it. That one's end was not seen until this one ended too.
pub(super) fn nothing_inherits() -> std::sync::MutexGuard<'static, ()> {
    static SPAWNING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SPAWNING.lock().unwrap_or_else(|e| e.into_inner())
}

/// A pipe, read end then write end, or nothing if the host refused one.
///
/// `OwnedFd`s since 2026-09-29. The two ends were `c_int`s closed by hand in
/// four places across two files, one per path out of a spawn.
///
/// Close-on-exec, both ends: a spawned child gets the write end as its
/// stdout or stderr through `dup2`, which clears the flag on the copy, and
/// must not inherit the read end, which would keep the pipe open past its
/// own exit.
pub(super) fn make_pipe() -> Option<(OwnedFd, OwnedFd)> {
    let _unmarked = nothing_inherits();
    let (rd, wr) = rustix::pipe::pipe().ok()?;
    for end in [&rd, &wr] {
        rustix::io::fcntl_setfd(end, rustix::io::FdFlags::CLOEXEC).ok()?;
    }
    Some((rd, wr))
}
