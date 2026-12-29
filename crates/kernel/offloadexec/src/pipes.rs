//! Pipe forwarding between native processes and guest file descriptors.

use super::*;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;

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

/// A host thread for `work`, if the host has one: a process may have only so
/// many, and every guest thread is one. `std::thread::spawn` panics when it has
/// not, which on a guest thread ended the emulator, every other session with it.
///
/// What asks for one takes this as a parameter, so that a test can refuse
/// without using up the machine's.
pub(super) fn host_thread(work: Work) -> std::io::Result<()> {
    std::thread::Builder::new().name("iul-offload".into()).spawn(work).map(drop)
}

/// Read a pipe until EOF and write everything to `sink`, converting a bare
/// `\r` to `\n` so progress-bar output does not overwrite itself.
///
/// Or until `sink` takes no more, which is how a program finds that its reader
/// has gone: the read end closes, and its next write is a `SIGPIPE` or, in this
/// process, where that is ignored, an `EPIPE`. Every error was passed over until
/// 2026-12-26, so `yes | head -1` with `yes` offloaded did not end.
///
/// Or until `left` says that nobody waits for the rest: a program that was killed
/// with a reader that never reads left this thread in its write until 2026-12-26,
/// one more each time, out of as many as the host lets this process have.
///
/// Consumes `pipe_rd` however it ends, and lets go of `running` last.
fn forward(pipe_rd: OwnedFd, sink: Sink, running: Sender<Infallible>, left: Arc<AtomicBool>) -> Work {
    Box::new(move || {
        let _running = running;
        let sink = sink;
        let room = Room::of(&sink);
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
            if !write_all(&sink, room, &buf[..n], &left) {
                break;
            }
        }
        // The read end closes with `pipe`, and a `Sink::Guest`'s reference
        // goes with `sink`.
    })
}

/// How to write to a guest descriptor without waiting in it, where nothing could end
/// the wait.
#[derive(Clone, Copy)]
enum Room {
    /// A pipe of the guest's, which is told not to wait.
    Pipe,
    /// A datagram socket of the host's, asked first and always sent whole so message
    /// boundaries are never split.
    Datagram,
    /// A FIFO or stream socket of the host's, which is asked first, and then given so many
    /// bytes at the most.
    Host(usize),
    /// A terminal, told not to wait either: the reader of a pty may be a guest program that has
    /// stopped reading.
    Terminal,
    /// A file.
    Ample,
}

/// What a pipe of Darwin's has room for when `poll` says that it has: `PIPE_BUF`.
const HOST_ROOM: usize = 512;

impl Room {
    fn of(sink: &Sink) -> Room {
        let Sink::Guest(fd) = sink;
        if pipecalls::capacity(fd).is_some() {
            return Room::Pipe;
        }
        if fd.driver_state::<fs_tty::tty::Open>().is_some() {
            return Room::Terminal;
        }
        // A datagram goes whole. In pieces it was that many datagrams until 2026-12-26.
        let whole = |fd| rustix::net::sockopt::socket_type(fd).is_ok_and(|t| t != rustix::net::SocketType::STREAM);
        let kind = fd.host().and_then(|h| rustix::fs::fstat(h).ok()).map(|st| rustix::fs::FileType::from_raw_mode(st.st_mode));
        match kind {
            Some(rustix::fs::FileType::Socket) if fd.host().is_some_and(whole) => Room::Datagram,
            Some(rustix::fs::FileType::Fifo | rustix::fs::FileType::Socket) => Room::Host(HOST_ROOM),
            _ => Room::Ample,
        }
    }

    /// As the descriptor's own `write`, and `EAGAIN` where that would wait.
    fn write(self, fd: &ffi::fd, ops: &dyn ffi::FdOps, bytes: &[u8]) -> isize {
        use guest_errno::isize_::EAGAIN;
        match self {
            Room::Pipe => pipecalls::vmsplice_write(fd, bytes, true).unwrap_or(EAGAIN),
            Room::Datagram => {
                use rustix::event::{PollFd, PollFlags, Timespec, poll};
                let Some(host) = fd.host() else { return EAGAIN };
                let mut asked = [PollFd::new(&host, PollFlags::OUT)];
                match poll(&mut asked, Some(&Timespec::default())) {
                    Ok(1..) => ops.write(fd, bytes),
                    _ => EAGAIN,
                }
            }
            Room::Terminal => {
                fd.driver_state().map_or(EAGAIN, |open: &fs_tty::tty::Open| fs_tty::tty::write(open, bytes, true))
            }
            Room::Host(most) => {
                use rustix::event::{PollFd, PollFlags, Timespec, poll};
                let Some(host) = fd.host() else { return EAGAIN };
                let mut asked = [PollFd::new(&host, PollFlags::OUT)];
                match poll(&mut asked, Some(&Timespec::default())) {
                    Ok(1..) => ops.write(fd, &bytes[..bytes.len().min(most)]),
                    _ => EAGAIN,
                }
            }
            Room::Ample => ops.write(fd, bytes),
        }
    }
}

/// Whether all of it was taken.
fn write_all(sink: &Sink, room: Room, mut bytes: &[u8], left: &AtomicBool) -> bool {
    use guest_errno::isize_::{EAGAIN, EINTR};
    let Sink::Guest(fd) = sink;
    // The guest's own flags, as its `write` asks them: a file that it opened to read
    // or with O_PATH may be open for more on the host.
    let flags = fd.flags();
    if flags & ffi::O_PATH_ != 0 || flags & ffi::O_ACCMODE_ == ffi::O_RDONLY_ {
        return false;
    }
    let Some(ops) = fd.ops.filter(|ops| ops.caps().write) else {
        return false;
    };
    const SHORTEST: Duration = Duration::from_millis(1);
    const LONGEST: Duration = Duration::from_millis(50);
    let (mut most, mut pause) = (usize::MAX, SHORTEST);
    while !bytes.is_empty() {
        let n = most.min(bytes.len());
        match room.write(fd, ops, &bytes[..n]) {
            w if w > 0 => {
                bytes = &bytes[w as usize..];
                (most, pause) = (usize::MAX, SHORTEST);
            }
            // No room, or the guest made its stdout non-blocking, which the program
            // here has no way to know: its own is not. A pipe with a little room
            // answers this to a write that needs more, so less is offered before
            // there is nothing for it but to wait. Never split host datagrams or
            // poll-gated host descriptors.
            EAGAIN if matches!(room, Room::Pipe | Room::Ample) && n > 1 => most = n / 2,
            EAGAIN if left.load(Ordering::Relaxed) => return false,
            // A reader that is only slow is not kept waiting, and one that has
            // stopped reading costs twenty looks a second.
            EAGAIN => {
                std::thread::sleep(pause);
                (most, pause) = (usize::MAX, (pause * 2).min(LONGEST));
            }
            EINTR => {}
            _ => return false,
        }
    }
    true
}

/// The end of a forwarding thread, and the word that nobody waits for it.
pub(super) struct Ended(Receiver<Infallible>, Arc<AtomicBool>);

impl Ended {
    /// Wait until everything the program wrote is where the guest's output goes,
    /// which has to be before anybody is told that it has exited.
    ///
    /// Unless it was killed, `killed` says, and then for a second at most: the
    /// rest may be waiting for a reader that never reads, and a process that has
    /// been killed goes all the same. What is on its way still arrives then, as
    /// it does from a pipe whose writer is gone.
    pub(super) fn wait(self, killed: impl Fn() -> bool) {
        const SLICE: Duration = Duration::from_millis(100);
        let mut slices = 10;
        while slices > 0 {
            match self.0.recv_timeout(SLICE) {
                Err(RecvTimeoutError::Timeout) => slices -= i32::from(killed()),
                _ => return,
            }
        }
        self.1.store(true, Ordering::Relaxed);
    }
}

/// A standard stream of a native program: the write end it is given, and the
/// end of the thread that carries what it writes to where the guest's own goes.
/// `None` for a stream the guest has closed.
pub(super) type Output = Option<(OwnedFd, Ended)>;

/// The guest's stdout and stderr as a native program has them. An error is the
/// guest's to be told: the host has no pipe or no thread for one, and then
/// neither is left behind.
pub(super) fn outputs(
    stdio: &Stdio,
    mut thread: impl FnMut(Work) -> std::io::Result<()>,
) -> Result<(Output, Output), c_int> {
    let mut output = |to: &Option<fs_fdobj::Owned>| -> Result<Output, c_int> {
        let Some(to) = to else { return Ok(None) };
        let (rd, wr) = make_pipe().ok_or(guest_errno::c_int_::EMFILE)?;
        let (running, ended) = channel();
        let left = Arc::new(AtomicBool::new(false));
        thread(forward(rd, Sink::Guest(to.clone()), running, left.clone())).map_err(|_| guest_errno::c_int_::EAGAIN)?;
        Ok(Some((wr, Ended(ended, left))))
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
