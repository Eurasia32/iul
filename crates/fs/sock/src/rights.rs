//! What stands in for the descriptors a unix message carries.
//!
//! The host's sockets carry the host's descriptors, and a guest's is not one.
//! So the descriptors one `SCM_RIGHTS` passes wait in `crates/fs/unixpeer`'s
//! table, and the message on the wire has a single host descriptor that says
//! which entry of it: a *ticket*. The host keeps it with the bytes it was sent
//! with, through a partial read or a connection that closes with them unread,
//! and so whoever receives those bytes is told which descriptors came with them.
//!
//! It was one descriptor shared by every message, which said only that there
//! was *something*, and the table was read in the order it was written.
//!
//! # The number is the file position
//!
//! `/dev/null`, opened once per message, with `lseek` to the number. Asking for
//! it never waits, whoever the descriptor came from. Not a number written into a
//! socket: Darwin's collector of descriptors in flight empties the buffer of one
//! whose sender has closed its copy.

use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{Mode, OFlags, SeekFrom};
use rustix::io::Errno as HostErrno;
use unixpeer::ScmId;

use crate::host::HostResult;

/// A descriptor to send with the message whose descriptors are entry `id`.
pub(crate) fn ticket(id: ScmId) -> HostResult<OwnedFd> {
    #[cfg(target_os = "linux")]
    let fd = rustix::fs::memfd_create(c"scm-ticket", rustix::fs::MemfdFlags::CLOEXEC)?;
    #[cfg(not(target_os = "linux"))]
    let fd = rustix::fs::open(c"/dev/null", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
    // A device that did not keep it would hand out another message's.
    match rustix::fs::seek(&fd, SeekFrom::Start(id.number()))? {
        at if at == id.number() => Ok(fd),
        _ => Err(HostErrno::SPIPE),
    }
}

/// The entry a received descriptor names. A descriptor another process sent
/// names one that is not there.
pub(crate) fn redeem(fd: impl AsFd) -> Option<ScmId> {
    rustix::fs::seek(fd, SeekFrom::Current(0)).ok().map(ScmId::from_number)
}
