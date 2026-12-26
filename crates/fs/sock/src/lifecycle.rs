//! Socket descriptor lifecycle and the driver a socket descriptor carries.

use super::*;

fn sock_close(fd: &mut ffi::fd) -> c_int {
    sockrestart::sockrestart_end_listen(fd);
    // The names this socket bound, in the two namespaces. Taken out under
    // the lock so that this and a `bind` still unwinding its own failure
    // cannot both get them, and dropped outside it -- which is the release.
    if let Some(state) = state_of(fd) {
        drop(std::mem::take(&mut *state.names()));
    }
    // The kernel's end of a netlink pair closes with the state, below.
    // Without that every `ip addr` in a guest leaked a host descriptor,
    // which is the shape `eventfd_leak` exists for.
    // The endpoint, which takes the peer's edge back to us with it and
    // withdraws any handshake still outstanding. A peer that reads the edge
    // afterwards gets a handle that is not in the table, which is what makes
    // the raw `struct fd *` this used to hold unnecessary.
    //
    // What comes back is what nothing will collect now: messages this socket
    // never received, and those it sent to a connection nobody will accept.
    // They hold descriptors, one of which may be a unix socket and close
    // through here, so they go once the table is unlocked.
    let peer = state_of(fd).map_or(0, SocketState::peer);
    //
    // And senders waiting for this one to read, who are to ask the host again.
    let (senders, left) = unixpeer::with_table(|t| (t.read(peer), t.close(peer)));
    drop(left);
    senders.into_iter().for_each(|then| then());
    // The state itself, last: everything above reads it.
    drop(fd.take_driver_state::<SocketState>());
    realfs::realfs_close(fd)
}

/// A socket's driver: three operations of its own and the rest realfs's,
/// because a socket here *is* a host socket reached through `real_fd`.
///
/// It used to copy realfs's table and overwrite three fields, so that an
/// operation added there arrived here rather than being silently null. That is
/// four explicit delegations instead — see the note on `crates/fs/fake`'s
/// driver for why inheriting silently is the weaker property.
pub(crate) struct SocketFd;

static SOCKET_FDOPS: SocketFd = SocketFd;

impl ffi::FdOps for SocketFd {
    /// A stream in both directions and no position: a socket cannot seek,
    /// which is what makes `sendfile` *from* one `EINVAL`.
    fn caps(&self) -> ffi::Caps {
        ffi::Caps::STREAM
    }
    fn read(&self, fd: &ffi::fd, buf: &mut [u8]) -> isize {
        sock_read(fd, buf)
    }
    fn write(&self, fd: &ffi::fd, buf: &[u8]) -> isize {
        sock_write(fd, buf)
    }
    fn poll(&self, fd: &ffi::fd) -> Option<c_int> {
        realfs::REALFS_FDOPS.poll(fd)
    }
    fn host_revents(&self, fd: &ffi::fd, revents: c_int) -> c_int {
        crate::state::host_revents(fd, revents)
    }
    /// See `SocketState::refused`.
    fn holds_back_writable(&self, fd: &ffi::fd) -> bool {
        Sock::of(fd).is_some_and(|s| s.is_unix() && s.ty() != guest::SOCK_STREAM)
    }
    fn carries_urgent(&self, fd: &ffi::fd) -> bool {
        Sock::of(fd).is_some_and(|s| s.is_tcp())
    }
    fn urgent(&self, fd: &ffi::fd) -> bool {
        Sock::of(fd).is_some_and(|s| s.is_tcp() && s.real().is_ok_and(|real| s.state().urgent.pending(real)))
    }
    /// Yes: readiness is the host's answer about the socket's `real_fd`.
    fn poll_follows_host_fd(&self) -> bool {
        realfs::REALFS_FDOPS.poll_follows_host_fd()
    }
    fn ioctl_size(&self, cmd: c_int) -> isize {
        if cmd == guest::SIOCATMARK { size_of::<c_int>() as isize } else { realfs::REALFS_FDOPS.ioctl_size(cmd) }
    }
    fn ioctl(&self, fd: &ffi::fd, cmd: c_int, mut arg: ffi::IoctlArg<'_>) -> c_int {
        if cmd == guest::SIOCATMARK {
            let Some(sock) = Sock::of(fd).filter(|s| s.is_tcp()) else {
                return Errno::ENOTTY.as_c_int();
            };
            return match sock.real().and_then(|real| sock.state().urgent.at_mark(real).map_err(crate::rx_err)) {
                Ok(at) if arg.write(c_int::from(at)) => 0,
                Ok(_) => Errno::EFAULT.as_c_int(),
                Err(e) => e.as_c_int(),
            };
        }
        realfs::REALFS_FDOPS.ioctl(fd, cmd, arg)
    }
    fn close(&self, fd: &mut ffi::fd) -> c_int {
        sock_close(fd)
    }
    fn setflags(&self, fd: &ffi::fd, flags: u32) -> c_int {
        // See `sys_listen`.
        let listening = state_of(fd).is_some_and(|s| s.listening.load(Ordering::Relaxed));
        realfs::REALFS_FDOPS.setflags(fd, if listening { flags | O_NONBLOCK_GUEST } else { flags })
    }
    /// `unix_show_fdinfo`, for a unix socket: the descriptors queued for it
    /// to receive. Linux counts a *listening* socket's pending connections
    /// there instead; a host listener does not say how many it has, so a
    /// listener here shows its (empty) queue.
    fn show_fdinfo(&self, fd: &ffi::fd, out: &mut String) {
        let Some(h) = crate::state::state_of(fd).map(|s| s.peer()).filter(|&h| h != 0) else {
            return;
        };
        let n = unixpeer::with_table(|t| t.queued_fds(h));
        out.push_str(&format!("scm_fds: {n}\n"));
    }
}

/// The driver a socket descriptor carries.
///
/// It was `#[no_mangle]` for "the C that still installs a socket descriptor",
/// and there has been no such C since 2026-09-06. Its one remaining caller was
/// `crates/fs/sockrestart`, reaching it by symbol to tell a socket from any
/// other descriptor; that crate is told once, here.
pub fn socket_fdops_get() -> Option<&'static dyn ffi::FdOps> {
    // Tell `crates/fs/sockrestart` which driver means "socket", so it can pick
    // the descriptors its accept-restart bracket applies to. A hook, because
    // that crate is *below* this one — this crate calls its bracket around
    // every blocking accept — and it was a `socket_fdops_get` declared there in
    // an `extern "C"` block until 2026-09-09.
    //
    // This function is the only way the driver is obtained and every socket
    // goes through it, so "not installed" still means "no socket exists".
    //
    // It used to install an *address*, and getting that right needed a note:
    // the first attempt installed it from inside a `LazyLock` initialiser,
    // which publishes the address of a **local** that is then moved into the
    // lock's storage, so what was installed was not the table any descriptor
    // carried. A `TypeId` has no such failure mode.
    sockrestart::set_socket_fdops(&SOCKET_FDOPS);
    Some(&SOCKET_FDOPS)
}
