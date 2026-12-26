//! `sendmsg` and `recvmsg` with guest iovec and control-message translation.

use std::ffi::c_int;
use std::io::{IoSlice, IoSliceMut};
use std::os::fd::AsFd;

use sockabi::guest;
use strace::strace;
use usercopy::GuestMem;

use crate::receive::{Ask, receive};
use crate::send::{With, send};
use crate::{
    Errno, SOCKADDR_MAX, Sock, netlink_send, put_u32, read_addr, rights, rx_err, to_real_flags,
    write_host_addr,
};

// Descriptors in flight over a unix socket wait in `crates/fs/unixpeer`'s
// table, with a reference taken, and the message on the wire says which entry:
// see `crate::rights`.
//
// **The table owns them, since 2026-09-16.** `Table::queue` takes the
// `Vec<Owned>` and hands back a `ScmId`; every way a message can end -- taken
// by the receiver, taken back by a failed send, dropped when the endpoint
// closes -- is that value going out of scope and releasing what it holds.

/// Linux's limit on the descriptors one `SCM_RIGHTS` message may carry.
const SCM_MAX_FD: usize = 253;

/// Reads the guest's iovec array and gives back `(guest base, length)` per
/// entry, with the running total checked against the crate's bound.
fn read_iovecs(hdr: &msghdr::Checked) -> Result<Vec<(u64, usize)>, Errno> {
    let n = hdr.iovlen as usize;
    let mut raw = vec![0u8; n * msghdr::IOVEC_SIZE];
    if n > 0 && GuestMem.read(hdr.iov, &mut raw) != 0 {
        return Err(Errno::EFAULT);
    }
    let mut out = Vec::with_capacity(n);
    let mut total = 0u64;
    for i in 0..n {
        let at = i * msghdr::IOVEC_SIZE;
        let base = u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[at + 8..at + 16].try_into().unwrap());
        msghdr::iov_entry(len, &mut total).map_err(Errno::from_negative_or_eio)?;
        out.push((base, len as usize));
    }
    Ok(out)
}

fn read_header(msghdr_addr: u64, dir: msghdr::Direction) -> Result<msghdr::Checked, Errno> {
    // Read as bytes rather than as a struct because two of its three lengths
    // are 64 bits wide and the comparisons that bound them have to see the
    // whole value -- narrowing first is how `msg_iovlen = 0x1_0000_0001` came
    // to send one vector.
    let mut bytes = [0u8; msghdr::SIZE];
    if GuestMem.read(msghdr_addr, &mut bytes) != 0 {
        return Err(Errno::EFAULT);
    }
    let raw = msghdr::Raw::decode(&bytes).ok_or(Errno::EINVAL)?;
    msghdr::check(&raw, dir).map_err(Errno::from_negative_or_eio)
}

pub fn sys_sendmsg(sock_fd: c_int, msghdr_addr: u64, flags: c_int) -> Result<i64, Errno> {
    sendmsg(sock_fd, msghdr_addr, flags).map(|(n, _)| n)
}

/// [`sys_sendmsg`], and whether all of the message went: `sendmmsg` stops at
/// one that did not.
pub(crate) fn sendmsg(sock_fd: c_int, msghdr_addr: u64, flags: c_int) -> Result<(i64, bool), Errno> {
    strace!("sendmsg({sock_fd}, {msghdr_addr:#x}, {flags})");
    let sock = Sock::get(sock_fd)?;
    let hdr = read_header(msghdr_addr, msghdr::Direction::Send)?;

    // A unix stream socket does not take a destination address, and which error
    // it answers depends only on whether it is connected:
    //
    //     if (msg->msg_namelen) {
    //         err = sk->sk_state == TCP_ESTABLISHED ? -EISCONN : -EOPNOTSUPP;
    //
    // That is asked *before* the address is looked at, which is why it is here:
    // this used to read the address first, so `sendmsg` on a connected socket
    // with a 16-byte name tried to connect somewhere and reported ECONNREFUSED,
    // and with a 128-byte one reported EINVAL. Both are EISCONN.
    if sock.is_unix() && sock.ty() == guest::SOCK_STREAM && hdr.namelen != 0 {
        let connected = sock.real().is_ok_and(|h| crate::host::peername(h).is_ok());
        return Err(if connected {
            Errno::EISCONN
        } else {
            Errno::EOPNOTSUPP
        });
    }

    // msg_name. A length of zero is "no address" rather than an error, which is
    // what `move_addr_to_kernel` does and what this refused: a connected socket
    // sent with `msg_namelen = 0` got EINVAL.
    // A netlink socket's `msg_name` is a `sockaddr_nl`, and `read_addr` refuses
    // it: `family_to_real(AF_NETLINK)` is NONE, which is EINVAL. `sendto`
    // answers netlink *before* reading the address for that reason and this did
    // not, so `ip route get 8.8.8.8` failed at its `sendmsg` with "can't talk
    // to rtnetlink: Invalid argument" — while `ip route`, whose request carries
    // no name, worked. Nothing in a netlink destination is actionable anyway:
    // the kernel is the only place a request can go, and it is this.
    let name = if sock.is_netlink() {
        None
    } else if hdr.name != 0 && hdr.namelen != 0 {
        Some(read_addr(hdr.name, hdr.namelen)?)
    } else {
        None
    };

    let entries = read_iovecs(&hdr)?;
    let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
    for (base, len) in &entries {
        let mut b = Vec::new();
        if b.try_reserve(*len).is_err() {
            return Err(Errno::ENOMEM);
        }
        b.resize(*len, 0u8);
        if *len > 0 && GuestMem.read(*base, &mut b) != 0 {
            return Err(Errno::EFAULT);
        }
        bufs.push(b);
    }

    // Netlink, answered here for the same reason `sendto` answers it: `ip`
    // sends its request with `sendmsg` and Go with `sendto`, so a route through
    // only one of them works for one of the two callers this exists for.
    if sock.is_netlink() {
        let flat: Vec<u8> = bufs.concat();
        return Errno::split(netlink_send(sock, &flat) as i64).map(|n| (n, true));
    }

    // msg_control. The crate has refused anything above INT_MAX with ENOBUFS,
    // which is where Linux refuses; below that the answer comes from the
    // allocation, exactly as `____sys_sendmsg` gets it from sock_kmalloc. A cap
    // of 2048 here was visible to the guest -- `msg_controllen = 2049` was
    // ENOBUFS where Linux allocates and then answers EINVAL for the malformed
    // message inside.
    let mut control = Vec::new();
    if hdr.controllen != 0 {
        if control.try_reserve(hdr.controllen as usize).is_err() {
            return Err(Errno::ENOBUFS);
        }
        control.resize(hdr.controllen as usize, 0u8);
        if GuestMem.read(hdr.control, &mut control) != 0 {
            return Err(Errno::EFAULT);
        }
    }

    // The descriptors, if any, and what stands in for them on the wire.
    let mut passed = None;
    if sock.is_unix() && !control.is_empty() {
        // A malformed message is an error here rather than at a second pass,
        // and both leave with the buffers already allocated: a guest could
        // otherwise leak a host buffer per vector on every bad control message
        // it sent.
        let guest_fds =
            cmsg::parse_rights(&control).map_err(Errno::from_negative_or_eio)?;
        if guest_fds.len() > SCM_MAX_FD {
            return Err(Errno::EINVAL);
        }
        if !guest_fds.is_empty() {
            let mut fds: Vec<fs_fdobj::Owned> = Vec::with_capacity(guest_fds.len());
            for num in &guest_fds {
                strace!(" sending fd {num}");
                // An invalid descriptor in SCM_RIGHTS crashed the emulator
                // once, where it should answer EBADF. The ones already taken
                // are released by `fds` going out of scope here.
                let sent = fs_fdobj::f_get(*num).ok_or(Errno::EBADF)?;
                fds.push(sent.retain());
            }
            // Before the message goes, so that whoever receives it finds them.
            // If nobody has accepted this connection yet they wait on this
            // socket's own list, which accept moves to the socket it creates.
            // This used to wait until a peer appeared, which a listener that
            // simply stops accepting never ends. Linux does not wait either.
            let to = name.as_ref().and_then(|name| name.unix_id);
            let queued = unixpeer::with_table(|t| t.queue(sock.peer(), to, fds));
            let id = queued.map_err(|_| Errno::ENOMEM)?.id();
            let ticket = rights::ticket(id).map_err(|e| {
                take_back(id);
                rx_err(e)
            })?;
            passed = Some((id, ticket));
        }
    }

    // msg_flags in the guest's struct is an output field. Linux never reads it
    // on a send, and this did: a guest that left junk there had its message
    // refused, because a flag with no host equivalent came back negative.
    let with = With {
        name: name.as_ref().map(|name| &name.bytes[..]),
        ticket: passed.as_ref().map(|(_, ticket)| ticket.as_fd()),
    };
    let mut iov: Vec<IoSlice<'_>> = bufs.iter().map(|b| IoSlice::new(b)).collect();
    match send(&sock, &mut iov, with, flags) {
        Ok(n) => Ok((n as i64, n == bufs.iter().map(Vec::len).sum())),
        Err(e) => {
            if let Some((id, _)) = passed {
                take_back(id);
            }
            Err(e)
        }
    }
}

/// Release the descriptors of a message that did not go after all.
fn take_back(id: unixpeer::ScmId) {
    // Out of the table first: closing one can come back to it.
    let message = unixpeer::with_table(|t| t.unqueue(id));
    drop(message);
}

pub fn sys_recvmsg(sock_fd: c_int, msghdr_addr: u64, flags: c_int) -> Result<i64, Errno> {
    strace!("recvmsg({sock_fd}, {msghdr_addr:#x}, {flags})");
    let sock = Sock::get(sock_fd)?;
    // On this side the crate *clamps* an over-large msg_namelen rather than
    // refusing it -- and refuses a negative one, which this read as unsigned
    // and accepted.
    let hdr = read_header(msghdr_addr, msghdr::Direction::Recv)?;
    let real_flags = to_real_flags(flags);

    // How much room the guest has. The host's `msg_namelen` is the buffer's
    // size on the way in and the address's real length on the way out, so by
    // the time the result is written back there is nothing left that says what
    // the guest asked for -- and the buffer's own size was passed as the
    // capacity instead, writing a full address into however little it had.
    let guest_namelen = hdr.namelen.min(SOCKADDR_MAX as u32);

    let entries = read_iovecs(&hdr)?;
    let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
    for (_, len) in &entries {
        let mut b = Vec::new();
        if b.try_reserve(*len).is_err() {
            return Err(Errno::ENOMEM);
        }
        b.resize(*len, 0u8);
        bufs.push(b);
    }

    let (got, passed) = {
        let mut iov: Vec<IoSliceMut<'_>> = bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
        let ask = Ask { flags: real_flags, name: hdr.name != 0, control: hdr.controllen != 0, report: true };
        receive(&sock, &mut iov, ask)?
    };

    // The vectors, filled to whatever was received.
    let mut left = got.bytes;
    for (i, (base, _)) in entries.iter().enumerate() {
        let chunk = bufs[i].len().min(left);
        if chunk > 0 && GuestMem.write(*base, &bufs[i][..chunk]) != 0 {
            return Err(Errno::EFAULT);
        }
        left -= chunk;
    }

    // The control message. `hdr.controllen` is what the guest has room for and
    // `wrote` is what this call put there, which is what gets written back --
    // one field asking two questions is how the capacity used to be lost before
    // the answer needed it.
    //
    // A peek at a message with descriptors is given duplicates of them on Linux.
    // The host does not say which they are, so this says that there are some.
    let mut ctrunc = got.rights_unseen;
    struct InstalledFds(Vec<c_int>);
    impl Drop for InstalledFds {
        fn drop(&mut self) {
            for fd in self.0.drain(..) {
                let _ = fs_fdobj::f_close(fd);
            }
        }
    }
    let mut installed_guard = InstalledFds(Vec::new());

    let mut wrote_controllen = 0u32;
    // The descriptors the message brought. Whatever is not installed below is
    // closed as it goes out of scope, on every path.
    if !passed.is_empty() {
        // How many the guest has room to be *told* about. Working this out
        // first is what Linux's scm_detach_fds does, and what this did not: it
        // installed every descriptor and then truncated the buffer, so the
        // guest was left holding descriptors whose numbers it had no way to
        // learn and therefore no way to close. With no buffer at all that is
        // none of them, and still MSG_CTRUNC.
        let room = cmsg::rights_capacity(hdr.controllen as usize);
        // MSG_CMSG_CLOEXEC is the caller asking for these to arrive with
        // close-on-exec already set, so that no window exists between the
        // descriptor appearing and an fcntl closing it -- a fork on another
        // thread in that window leaks it into the child.
        let install_flags = if flags & MSG_CMSG_CLOEXEC != 0 { O_CLOEXEC_GUEST } else { 0 };
        let sent = passed.len();
        installed_guard.0.reserve(sent.min(room));
        for fd in passed.into_iter().take(room) {
            // `f_install` consumes the reference **however it ends**: it
            // installs, or it releases and answers a negative errno.
            let n = fs_fdobj::f_install(fd, install_flags);
            if n < 0 {
                // The fd table is full. Report the ones that made it and flag
                // the control message truncated, which is what Linux's
                // scm_detach_fds does -- the negative errno used to go into the
                // array and reach the guest as a descriptor number.
                break;
            }
            strace!(" receiving fd {n}");
            installed_guard.0.push(n);
        }
        ctrunc |= installed_guard.0.len() < sent;
        if !installed_guard.0.is_empty() {
            let whole = cmsg::build_rights(&installed_guard.0);
            let write_len = whole.len().min(hdr.controllen as usize);
            if GuestMem.write(hdr.control, &whole[..write_len]) != 0 {
                return Err(Errno::EFAULT);
            }
            wrote_controllen = write_len as u32;
        }
    }

    // An internet socket's control messages, in Linux's terms; see
    // `crate::ancillary`. Written as far as the guest has room, and truncation
    // reported, as Linux's `put_cmsg` does.
    if !sock.is_unix() && hdr.controllen != 0 {
        let v6 = (sock.domain() == guest::PF_INET6).then(|| sock.state().v6_wants());
        let whole = crate::ancillary::to_guest(&got.control, v6);
        let write_len = whole.len().min(hdr.controllen as usize);
        ctrunc |= whole.len() > write_len;
        if write_len > 0 && GuestMem.write(hdr.control, &whole[..write_len]) != 0 {
            return Err(Errno::EFAULT);
        }
        wrote_controllen = write_len as u32;
    }

    // msg_name. Only when the guest gave a buffer *and* the host put an address
    // in it: `msg_namelen` was written unconditionally, so a receive on a
    // connected socket -- which never has a peer address to report -- overwrote
    // whatever the guest had left in the field. Linux touches it only through
    // move_addr_to_user, which is not reached when msg_name is null.
    let mut wrote_namelen = 0u32;
    if sock.is_netlink() && hdr.name != 0 {
        // The sender is this kernel, and a netlink reader checks that: busybox
        // `ip` refuses anything whose `msg_namelen` is not a `sockaddr_nl`'s
        // twelve with "sender address length == 2" -- two being the unnamed
        // unix end the pair underneath reports. `sendto`'s side of this is the
        // same answer; `ip` uses `recvmsg` and Go uses `recvfrom`, so a route
        // through only one of them works for one of the two.
        let mut nl = [0u8; 12];
        nl[..2].copy_from_slice(&(guest::PF_NETLINK as u16).to_le_bytes());
        let copy = (guest_namelen as usize).min(nl.len());
        if copy > 0 && GuestMem.write(hdr.name, &nl[..copy]) != 0 {
            return Err(Errno::EFAULT);
        }
        wrote_namelen = nl.len() as u32;
    } else if hdr.name != 0 && !got.name.as_slice().is_empty() {
        // Bounded by what the guest has room for. The translation copies
        // the smaller of that and the address's real length, and reports
        // the real one whether or not it all fitted -- which is what
        // Linux's move_addr_to_user does.
        wrote_namelen = write_host_addr(hdr.name, got.name.as_slice(), guest_namelen)?;
    }

    // msg_flags. Masked to the four bits that are a *report* about this
    // message, because Darwin echoes the input flags back here: a
    // recvmsg(MSG_DONTWAIT) came back with msg_flags == MSG_DONTWAIT, and a
    // guest reading that as "something happened" found something on every
    // ordinary receive. The truncation this call found is put back afterwards:
    // written the other way round, the host's flags overwrote MSG_CTRUNC and
    // the guest was told a control message was complete when descriptors had
    // been dropped from it.
    // The host's MSG_CTRUNC is about the host's buffer, not the guest's; this
    // call decided the guest's truncation above.
    let host_flags = got.flags & !libc::MSG_CTRUNC;
    let mut out_flags = msghdr::recv_flags(sockabi::flags_from_real(host_flags).real);
    if ctrunc {
        out_flags |= msghdr::MSG_CTRUNC;
    }

    // The three fields this call owns, each at its offset, rather than reading
    // the header again and putting it back whole.
    if hdr.name != 0 {
        put_u32(msghdr_addr + msghdr::NAMELEN_OFFSET, wrote_namelen)?;
    }
    put_u32(msghdr_addr + msghdr::CONTROLLEN_OFFSET, wrote_controllen)?;
    put_u32(msghdr_addr + msghdr::FLAGS_OFFSET, out_flags as u32)?;
    // Guest has been given the descriptors; keep them open.
    installed_guard.0.clear();
    // The received count, or the whole datagram's length under `MSG_TRUNC`.
    Ok(got.full_len as i64)
}

/// `MSG_CMSG_CLOEXEC`, from the guest's `sys/socket.h`.
const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;
/// The guest's `O_CLOEXEC`. 0o2000000 on aarch64.
const O_CLOEXEC_GUEST: c_int = 0o2000000;
