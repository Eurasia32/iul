//! A booted kernel, and processes that `execve` a registered name.
//!
//! A native handler runs no guest code, so neither does anything here: each
//! process is a host thread bound to a task, which makes the call `execve`
//! would and leaves as the call does.

#![allow(dead_code)]

use std::ffi::{CString, c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

use fs_fdobj::Owned;
use taskview::ffi;

pub const SIGKILL: c_int = 9;

/// The guest's root, on the host. The directory it is in is this process's too.
pub fn root() -> &'static Path {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    ROOT.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("iul-offload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dir = dir.join("root");
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        exitcalls::set_exit_hook(Some(exited));
        let source = CString::new(dir.to_str().unwrap()).unwrap();
        // SAFETY: `realfs` is a static table and `source` a NUL-terminated path.
        assert_eq!(unsafe { kernel_boot::mount_root(&realfs::realfs, source.as_ptr()) }, 0);
        let (ready, booted) = channel();
        // Which is where init stays.
        on_a_thread(move || {
            assert_eq!(kernel_boot::become_first_process(), 0);
            ready.send(()).unwrap();
            loop {
                std::thread::park();
            }
        });
        booted.recv().unwrap();
        dir
    })
}

static EXITED: Mutex<Vec<(c_int, c_int)>> = Mutex::new(Vec::new());
static HEARD: Condvar = Condvar::new();

extern "C" fn exited(pid: c_int, status: c_int) {
    EXITED.lock().unwrap().push((pid, status));
    HEARD.notify_all();
}

/// Run `body`, which may leave through `pthread_exit`: `std` ends the process
/// when a thread of its own does that.
pub fn on_a_thread(body: impl FnOnce() + Send + 'static) {
    extern "C" fn start(body: *mut c_void) -> *mut c_void {
        // SAFETY: the box `on_a_thread` let go of, once.
        let body = unsafe { Box::from_raw(body.cast::<Box<dyn FnOnce() + Send>>()) };
        body();
        std::ptr::null_mut()
    }
    let body: Box<Box<dyn FnOnce() + Send>> = Box::new(Box::new(body));
    let body = Box::into_raw(body);
    let mut thread = std::mem::MaybeUninit::uninit();
    // SAFETY: `start` takes what it is given here.
    let made = unsafe { libc::pthread_create(thread.as_mut_ptr(), std::ptr::null(), start, body.cast()) };
    assert_eq!(made, 0);
}

/// A process that has made the call.
pub struct Process {
    pub pid: c_int,
    /// The errno, if it came back.
    refused: Receiver<c_int>,
}

impl Process {
    /// The `wait` status it ended with, in the time a test can take.
    pub fn status(&self) -> Option<c_int> {
        self.status_within(Duration::from_secs(20))
    }

    pub fn status_within(&self, time: Duration) -> Option<c_int> {
        let told = |seen: &Vec<(c_int, c_int)>| seen.iter().find(|s| s.0 == self.pid).map(|s| s.1);
        let (seen, _) =
            HEARD.wait_timeout_while(EXITED.lock().unwrap(), time, |seen| told(seen).is_none()).unwrap();
        told(&seen)
    }

    pub fn errno(&self) -> Option<c_int> {
        self.refused.recv_timeout(Duration::from_secs(20)).ok()
    }

    pub fn kill(&self, sig: c_int) {
        assert_eq!(kernel_boot::iul_kill_process_group(self.pid, sig), 0);
    }
}

/// A child of init that does `first`, with its descriptor table empty, and then
/// `execve(args[0], args)`.
pub fn exec(args: &[&str], first: impl FnOnce() + Send + 'static) -> Process {
    root();
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let (ready, pid) = channel();
    let (refuse, refused) = channel();
    on_a_thread(move || {
        assert_eq!(kernel_boot::become_new_init_child(), 0);
        first();
        ready.send(taskview::current_pid()).unwrap();
        let path = CString::new(args[0].as_str()).unwrap();
        let mut packed = Vec::new();
        for arg in &args {
            packed.extend_from_slice(arg.as_bytes());
            packed.push(0);
        }
        packed.push(0);
        let native = offloadexec::native_offload_lookup(&path).expect("a registered name");
        let errno = offloadexec::native_offload_exec(native, &path, args.len(), &packed, b"\0");
        refuse.send(errno).unwrap();
        // SAFETY: this thread's task, which does not run again.
        unsafe { exitcalls::do_exit(127 << 8) }
    });
    Process { pid: pid.recv().unwrap(), refused }
}

/// A child of init that does `body` and exits, answering what it came to.
pub fn process<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> Receiver<T> {
    root();
    let (done, came_to) = channel();
    on_a_thread(move || {
        assert_eq!(kernel_boot::become_new_init_child(), 0);
        let _ = done.send(body());
        // SAFETY: as in `exec`.
        unsafe { exitcalls::do_exit(0) }
    });
    came_to
}

/// Put `fd` at the lowest free number, which in a new process is 0, 1, 2.
pub fn install(fd: &Owned) {
    assert!(fs_fdobj::f_install(fd.clone(), 0) >= 0);
}

/// A guest file under [`root`], open for writing.
pub fn guest_file(name: &str) -> Owned {
    let flags = ffi::O_CREAT_ | ffi::O_RDWR_ | ffi::O_TRUNC_;
    fs_generic::generic_openat(ffi::At::Pwd, &CString::new(name).unwrap(), flags as c_int, 0o644).unwrap()
}

/// `argv` as a handler has it.
///
/// # Safety
/// The arguments of a handler that is running.
pub unsafe fn args(argc: c_int, argv: *mut *mut c_char) -> Vec<String> {
    (0..argc as usize)
        // SAFETY: the caller's.
        .map(|i| unsafe { std::ffi::CStr::from_ptr(*argv.add(i)) }.to_str().unwrap().to_owned())
        .collect()
}

pub fn register(name: &str, handler: offloadreg::HandlerFn) {
    let name = CString::new(name).unwrap();
    // SAFETY: NUL-terminated.
    assert_eq!(unsafe { offloadexec::native_offload_add_handler(name.as_ptr(), Some(handler)) }, 0);
}
