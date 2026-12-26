//! What a netlink socket is asked besides a dump: one interface, and more than
//! it takes. And that the three places an interface is listed in list the same.
//!
//! `RTM_GETLINK` without `NLM_F_DUMP` answered the whole dump until 2026-12-25,
//! so `ip link show dev X` took the first message and showed another interface.
//! A send of any size was answered whole, a dump for every sixteen bytes of it.

use guest_tests::{Harness, check, cpath, sys};

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_DUMP: u16 = 0x300;
const IFLA_IFNAME: u16 = 3;

fn socket() -> i32 {
    unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) }
}

fn request(flags: u16, index: i32, name: Option<&str>) -> Vec<u8> {
    let mut m = vec![0u8; 32];
    m[4..6].copy_from_slice(&RTM_GETLINK.to_le_bytes());
    m[6..8].copy_from_slice(&(NLM_F_REQUEST | flags).to_le_bytes());
    m[8..12].copy_from_slice(&7u32.to_le_bytes());
    m[20..24].copy_from_slice(&index.to_le_bytes());
    if let Some(name) = name {
        m.extend_from_slice(&(4 + name.len() as u16 + 1).to_le_bytes());
        m.extend_from_slice(&IFLA_IFNAME.to_le_bytes());
        m.extend_from_slice(name.as_bytes());
        m.push(0);
        m.resize(m.len().next_multiple_of(4), 0);
    }
    let len = m.len() as u32;
    m[..4].copy_from_slice(&len.to_le_bytes());
    m
}

struct Message {
    kind: u16,
    /// `ifi_index` of a link, or the errno of an error.
    value: i32,
    name: String,
}

/// Sends one request and reads what comes back until it is all there: the end
/// of a dump, or `count` messages.
fn ask(req: &[u8], count: usize) -> Vec<Message> {
    let fd = socket();
    let mut out: Vec<Message> = Vec::new();
    unsafe { libc::send(fd, req.as_ptr().cast(), req.len(), 0) };
    let mut buf = vec![0u8; 1 << 16];
    while out.len() < count && out.last().is_none_or(|m| m.kind != NLMSG_DONE) {
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        if unsafe { libc::poll(&mut p, 1, 1000) } != 1 {
            break;
        }
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) }.max(0) as usize;
        let mut at = 0;
        while at + 16 <= n {
            let len = u32::from_le_bytes(buf[at..at + 4].try_into().unwrap()) as usize;
            let m = &buf[at..at + len];
            let kind = u16::from_le_bytes(m[4..6].try_into().unwrap());
            let i32_at = |o: usize| i32::from_le_bytes(m[o..o + 4].try_into().unwrap());
            let mut name = String::new();
            let mut a = 32;
            while kind == RTM_NEWLINK && a + 4 <= len {
                let alen = u16::from_le_bytes(m[a..a + 2].try_into().unwrap()) as usize;
                if u16::from_le_bytes(m[a + 2..a + 4].try_into().unwrap()) == IFLA_IFNAME {
                    name = String::from_utf8_lossy(&m[a + 4..a + alen - 1]).into_owned();
                }
                a += alen.next_multiple_of(4);
            }
            out.push(Message { kind, value: i32_at(if kind == RTM_NEWLINK { 20 } else { 16 }), name });
            at += len.next_multiple_of(4);
        }
    }
    unsafe { libc::close(fd) };
    out
}

fn main() {
    let mut h = Harness::new();

    h.group("one interface");
    let dump: Vec<Message> = ask(&request(NLM_F_DUMP, 0, None), 4096).into_iter().filter(|m| m.kind == RTM_NEWLINK).collect();
    check!(h, !dump.is_empty(), "the dump lists something");
    // The last one, which the first of a dump is not when there are two.
    let last = &dump[dump.len() - 1];
    for (what, req) in [("index", request(0, last.value, None)), ("name", request(0, 0, Some(&last.name)))] {
        let got = ask(&req, 1);
        check!(
            h,
            got.len() == 1 && got[0].kind == RTM_NEWLINK && got[0].name == last.name && got[0].value == last.value,
            "asked for {} by its {what}: {} messages, the first {} {}",
            last.name, got.len(), got.first().map_or(0, |m| m.value), got.first().map_or("", |m| &m.name)
        );
    }
    let got = ask(&request(NLM_F_ACK, last.value, None), 2);
    check!(
        h,
        got.len() == 2 && got[1].kind == NLMSG_ERROR && got[1].value == 0,
        "NLM_F_ACK is answered after it: {} messages", got.len()
    );
    for (what, req, errno) in [
        ("no such name", request(0, 0, Some("nope999")), libc::ENODEV),
        ("no such index", request(0, 0x7fff_0000, None), libc::ENODEV),
        ("neither", request(0, 0, None), libc::EINVAL),
    ] {
        let got = ask(&req, 1);
        check!(
            h,
            got.len() == 1 && got[0].kind == NLMSG_ERROR && got[0].value == -errno,
            "{what}: {:?}", got.first().map(|m| (m.kind, m.value))
        );
    }

    h.group("more than it takes");
    let fd = socket();
    let one = request(NLM_F_DUMP, 0, None);
    let many: Vec<u8> = one.iter().copied().cycle().take(1 << 20).collect();
    sys::clear_errno();
    let r = unsafe { libc::send(fd, many.as_ptr().cast(), many.len(), 0) };
    check!(h, r == -1 && sys::errno() == libc::EMSGSIZE, "a send of 1 MiB: {r} errno {}", sys::errno());
    let iov = libc::iovec { iov_base: many.as_ptr() as *mut _, iov_len: many.len() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = (&raw const iov).cast_mut();
    msg.msg_iovlen = 1;
    sys::clear_errno();
    let r = unsafe { libc::sendmsg(fd, &msg, 0) };
    check!(h, r == -1 && sys::errno() == libc::EMSGSIZE, "and with sendmsg: {r} errno {}", sys::errno());
    unsafe { libc::close(fd) };

    h.group("the same interfaces everywhere");
    let mut listed: Vec<String> = dump.into_iter().map(|m| m.name).collect();
    listed.sort();
    for path in ["/proc/net/dev", "/proc/self/net/dev"] {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let mut names: Vec<String> = text.lines().skip(2).filter_map(|l| Some(l.split_once(':')?.0.trim().to_string())).collect();
        names.sort();
        check!(h, names == listed, "{path} lists {names:?}, netlink {listed:?}");
        let columns = text.lines().nth(2).map_or(0, |l| l.split_whitespace().count());
        check!(h, columns == 17, "a name and sixteen counts: {columns}");
    }
    let v6 = std::fs::read_to_string("/proc/net/if_inet6");
    check!(h, v6.is_ok(), "/proc/net/if_inet6 is there: {:?}", v6.as_ref().err());
    for line in v6.unwrap_or_default().lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        check!(
            h,
            f.len() == 6 && f[0].len() == 32 && listed.contains(&f[5].to_string()),
            "an address, four numbers and a name that is listed: {line:?}"
        );
        let index = unsafe { libc::if_nametoindex(cpath(f[5]).as_ptr()) };
        check!(h, u32::from_str_radix(f[1], 16) == Ok(index), "and the name's own index: {line:?} {index}");
    }
    std::process::exit(h.finish());
}
