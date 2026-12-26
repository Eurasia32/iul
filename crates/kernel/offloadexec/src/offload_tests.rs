//! Tests for native offload path and signal forwarding setup.

use super::*;

#[test]
fn a_url_is_not_a_path() {
    // ffmpeg is routinely handed an http:// source, and translating it as a
    // guest path would hand the host a filename that does not exist.
    assert!(registration::contains(b"https://example.com/a.mp4", b"://"));
    assert!(!registration::contains(b"/tmp/a.mp4", b"://"));
    assert!(!registration::contains(b"/", b"://"), "shorter than the needle");
    assert!(!registration::contains(b"", b"://"));
}

/// The guest's own settings cross, except what would mean something else on this
/// side. A prefix compare is only a *name* compare if it includes the `=`:
/// without it, `PYTHONMALLOC=` would also drop `PYTHONMALLOCSTATS`.
///
/// `DYLD_LIBRARY_PATH` crossed until 2026-12-26, and the rest of the linker's
/// but one: a guest chose which libraries a host program loaded.
#[cfg(target_os = "macos")]
#[test]
fn the_host_linker_is_not_the_guests_to_configure() {
    let env = [
        "PATH=/bin",
        "DYLD_INSERT_LIBRARIES=/tmp/a.dylib",
        "DYLD_LIBRARY_PATH=/tmp",
        "DYLD_FRAMEWORK_PATH=/tmp",
        "FAKEFS_ROOT=/",
        "PYTHONMALLOC=malloc",
        "PYTHONMALLOCSTATS=1",
        "no equals sign",
    ];
    let env: Vec<Vec<u8>> = env.iter().map(|e| e.as_bytes().to_vec()).collect();
    let pair = |k: &str, v: &str| (k.into(), v.into());
    assert_eq!(crate::spawn_support::what_crosses(&env), vec![pair("PATH", "/bin"), pair("PYTHONMALLOCSTATS", "1")]);
}

/// Registering an offload binary arms signal forwarding, and nothing else
/// can catch it if it stops.
///
/// With no hook installed `crates/kernel/signaldeliver` delivers the signal
/// to the emulated task — which is exactly what an *unregistered* binary
/// gets and what a forward that answered `false` gets. So no assertion
/// about a delivered signal distinguishes a missing install, and the
/// consequence in a running guest is quiet: a `kill` on an offloaded
/// ffmpeg queues a signal the host process never sees.
///
/// `native_offload_add_handler` rather than `native_offload_add`, because
/// the latter is macOS-only and prints to stderr elsewhere; both call
/// `arm_signal_forwarding` and this asserts the arming, not the platform.
#[test]
fn registering_a_handler_arms_signal_forwarding() {
    extern "C" fn nothing(
        _argc: i32,
        _argv: *mut *mut std::ffi::c_char,
        _in: i32,
        _out: i32,
        _err: i32,
    ) -> i32 {
        0
    }
    let name = c"a-name-no-guest-will-execve";
    assert_eq!(
        unsafe { crate::native_offload_add_handler(name.as_ptr(), Some(nothing)) },
        0
    );
    assert!(signaldeliver::offload_hooks_installed());
}

/// A counted list stops at the count; an uncounted one at the empty string.
/// Bounded by the buffer either way, which is what the slice is for: it was
/// `ARGV_MAX` bytes viewed over a buffer sized to its contents.
#[test]
fn a_packed_list_is_read_within_its_buffer() {
    assert_eq!(super::unpack(b"ls\0-l\0\0", Some(2)), vec![b"ls".to_vec(), b"-l".to_vec()]);
    assert_eq!(super::unpack(b"A=1\0B=2\0\0", None), vec![b"A=1".to_vec(), b"B=2".to_vec()]);
    assert_eq!(super::unpack(b"\0", None), Vec::<Vec<u8>>::new(), "an empty environment");
    // No terminator inside the buffer: what is complete is kept, nothing past
    // the end is read.
    assert_eq!(super::unpack(b"A=1\0B=", None), vec![b"A=1".to_vec()]);
    assert_eq!(super::unpack(b"", Some(3)), Vec::<Vec<u8>>::new());
}

/// A guest's descriptor that it opened to write.
fn to_write(ops: Option<&'static dyn ffi::FdOps>) -> fs_fdobj::Owned {
    let fd = fs_fdobj::NewFd::new(ops);
    fd.set_flags(ffi::O_WRONLY_);
    fd.into_owned()
}

/// What the guest opened to read is not written, whatever the host has it open for.
#[test]
fn a_descriptor_opened_to_read_takes_nothing() {
    struct Never;
    impl ffi::FdOps for Never {
        fn caps(&self) -> ffi::Caps {
            ffi::Caps::STREAM
        }
        fn write(&self, _: &ffi::fd, buf: &[u8]) -> isize {
            WRITTEN.fetch_add(buf.len(), std::sync::atomic::Ordering::SeqCst);
            buf.len() as isize
        }
    }
    static WRITTEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    for (flags, taken) in [(ffi::O_RDONLY_, 0), (ffi::O_RDWR_, 4)] {
        let fd = fs_fdobj::NewFd::new(Some(&Never));
        fd.set_flags(flags);
        let stdio = Stdio { stdin: None, stdout: Some(fd.into_owned()), stderr: None };
        let (pipe, ended) = pipes::outputs(&stdio, pipes::host_thread).unwrap().0.unwrap();
        assert_eq!(rustix::io::write(&pipe, b"four"), Ok(4));
        drop(pipe);
        ended.wait(|| false);
        assert_eq!(WRITTEN.load(std::sync::atomic::Ordering::SeqCst), taken);
    }
}

/// The host has no thread for one of the two that carry a program's output. The
/// `execve` is told, and what was made for the other goes: its thread ends, and
/// gives back the guest's descriptor.
#[test]
fn a_refused_thread_is_eagain_and_leaves_nothing() {
    let fd = || Some(to_write(None));
    let stdio = Stdio { stdin: None, stdout: fd(), stderr: fd() };
    let holders = |fd: &Option<fs_fdobj::Owned>| std::sync::Weak::strong_count(&fd.as_ref().unwrap().downgrade());

    for refuse_at in [1, 2] {
        let mut asked = 0;
        let ended = pipes::outputs(&stdio, |work| {
            asked += 1;
            if asked == refuse_at { Err(std::io::ErrorKind::WouldBlock.into()) } else { pipes::host_thread(work) }
        });
        assert_eq!(ended.map(drop), Err(guest_errno::c_int_::EAGAIN));
        assert_eq!(asked, refuse_at, "and no more are asked for");
        for _ in 0..500 {
            if (holders(&stdio.stdout), holders(&stdio.stderr)) == (1, 1) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!((holders(&stdio.stdout), holders(&stdio.stderr)), (1, 1));
    }

    // A stream the guest has closed asks for none.
    let closed = Stdio { stdin: None, stdout: None, stderr: None };
    let both = pipes::outputs(&closed, |_| panic!("a thread for nothing")).unwrap();
    assert!(both.0.is_none() && both.1.is_none());
}

/// A guest descriptor that takes three bytes at a time, answers `EAGAIN` now and
/// then as a non-blocking pipe does, and has no reader once it has ten.
struct Reluctant {
    taken: std::sync::Mutex<Vec<u8>>,
    asked: std::sync::atomic::AtomicUsize,
}

static RELUCTANT: Reluctant =
    Reluctant { taken: std::sync::Mutex::new(Vec::new()), asked: std::sync::atomic::AtomicUsize::new(0) };

impl ffi::FdOps for &'static Reluctant {
    fn caps(&self) -> ffi::Caps {
        ffi::Caps::STREAM
    }
    fn write(&self, _: &ffi::fd, buf: &[u8]) -> isize {
        let mut taken = self.taken.lock().unwrap();
        if taken.len() == 10 {
            return guest_errno::isize_::EPIPE;
        }
        // Not even one byte, every other time.
        if self.asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed).is_multiple_of(2) || buf.len() > 3 {
            return guest_errno::isize_::EAGAIN;
        }
        let n = buf.len().min(10 - taken.len());
        taken.extend_from_slice(&buf[..n]);
        n as isize
    }
}

/// Nothing is lost to a guest descriptor that is non-blocking, and a program
/// whose reader has gone is told: the pipe it writes to breaks. Both were passed
/// over until 2026-12-26 -- what an `EAGAIN` refused was dropped, and a program
/// that writes for as long as it is read never ended.
#[test]
fn output_waits_for_room_and_stops_when_nobody_reads() {
    static OPS: &Reluctant = &RELUCTANT;
    let stdio = Stdio { stdin: None, stdout: Some(to_write(Some(&OPS))), stderr: None };
    let (out, _) = pipes::outputs(&stdio, pipes::host_thread).unwrap();
    let (pipe, ended) = out.unwrap();

    assert_eq!(rustix::io::write(&pipe, b"0123456789"), Ok(10));
    // Not one byte more, and the write after it finds the pipe broken. `std` has
    // SIGPIPE ignored in a test, as the engine has.
    let mut refused = Ok(1);
    for _ in 0..500 {
        refused = rustix::io::write(&pipe, b"x");
        if refused.is_err() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(refused, Err(rustix::io::Errno::PIPE));
    ended.wait(|| false);
    assert_eq!(*RELUCTANT.taken.lock().unwrap(), b"0123456789");
}

/// What a program sends in one write is one datagram, up to what the thread reads at once.
#[test]
fn a_datagram_is_not_cut() {
    struct Host;
    impl ffi::FdOps for Host {
        fn caps(&self) -> ffi::Caps {
            ffi::Caps::STREAM
        }
        fn write(&self, fd: &ffi::fd, buf: &[u8]) -> isize {
            rustix::io::write(fd.host().unwrap(), buf).map_or(-1, |n| n as isize)
        }
    }
    let (ours, theirs) = std::os::unix::net::UnixDatagram::pair().unwrap();
    ours.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
    let mut fd = fs_fdobj::NewFd::new(Some(&Host));
    fd.set_flags(ffi::O_RDWR_);
    fd.real_fd = Some(theirs.into());
    let stdio = Stdio { stdin: None, stdout: Some(fd.into_owned()), stderr: None };
    let (out, _) = pipes::outputs(&stdio, pipes::host_thread).unwrap();
    let (pipe, ended) = out.unwrap();
    assert_eq!(rustix::io::write(&pipe, &[7; 1400]), Ok(1400));
    drop(pipe);
    ended.wait(|| false);
    assert_eq!(ours.recv(&mut [0; 4096]).unwrap(), 1400);
}

/// A process that has been killed does not wait for a reader that never reads;
/// one that has not been, does. Nor does the thread that carries its output stay
/// behind in the write.
#[test]
fn only_a_killed_process_leaves_its_output_behind() {
    let fd = Some(to_write(None));
    let stdio = Stdio { stdin: None, stdout: fd, stderr: None };
    // Work that is not done: it is kept here instead.
    let mut kept = None;
    let mut keep = |work| {
        kept = Some(work);
        Ok(())
    };
    let (out, _) = pipes::outputs(&stdio, &mut keep).unwrap();
    let began = std::time::Instant::now();
    out.unwrap().1.wait(|| true);
    assert!(began.elapsed() < std::time::Duration::from_secs(10));
    drop(kept);

    let began = std::time::Instant::now();
    let (out, _) = pipes::outputs(&stdio, |work| {
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(work);
        });
        Ok(())
    })
    .unwrap();
    out.unwrap().1.wait(|| false);
    assert!(began.elapsed() >= std::time::Duration::from_millis(300));

    let (reads, writes) = pipecalls::pair(0);
    let stdio = Stdio { stdin: None, stdout: Some(writes), stderr: None };
    let writer = stdio.stdout.as_ref().unwrap().downgrade();
    let (out, _) = pipes::outputs(&stdio, pipes::host_thread).unwrap();
    drop(stdio);
    let (pipe, ended) = out.unwrap();
    // More than the guest's pipe holds, and no more than it and the host's do.
    let room = pipecalls::capacity(&reads).unwrap();
    rustix::io::write(&pipe, &vec![0; room + 4096]).unwrap();
    ended.wait(|| true);
    for _ in 0..500 {
        if writer.strong_count() == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(writer.strong_count(), 0, "with the write end, which the reader waits for");
}
