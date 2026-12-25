//! Tests for native offload path and signal forwarding setup.

use super::*;
#[test]
fn a_url_is_not_a_path() {
    // ffmpeg is routinely handed an http:// source, and translating it as a
    // guest path would hand the host a filename that does not exist.
    assert!(contains(b"https://example.com/a.mp4", b"://"));
    assert!(!contains(b"/tmp/a.mp4", b"://"));
    assert!(!contains(b"/", b"://"), "shorter than the needle");
    assert!(!contains(b"", b"://"));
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
    // No task here, so no root and nothing to add for one.
    let got = build_native_env(Path::new("/bin/echo"), &env);
    let pair = |k: &str, v: &str| (k.into(), v.into());
    assert_eq!(got, vec![pair("PATH", "/bin"), pair("PYTHONMALLOCSTATS", "1")]);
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
        unsafe { crate::native_offload_add_handler(name.as_ptr(), nothing) },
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

/// The host has no thread for one of the two that carry a program's output. The
/// `execve` is told, and what was made for the other goes: its thread ends, and
/// gives back the guest's descriptor.
#[test]
fn a_refused_thread_is_eagain_and_leaves_nothing() {
    let fd = || Some(fs_fdobj::NewFd::new(None).into_owned());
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

    // And a stream the guest has closed asks for none.
    let closed = Stdio { stdin: None, stdout: None, stderr: None };
    let both = pipes::outputs(&closed, |_| panic!("a thread for nothing")).unwrap();
    assert!(both.0.is_none() && both.1.is_none());
}
