//! What an embedder is told when a guest process ends, and what it may do about
//! it: the exit hook holds none of the engine's locks, is given the status
//! `wait` would report, and hears of init like any other process -- after which
//! the guest is over and the application is not.
//!
//! The processes here are host threads bound to tasks. They run no guest code,
//! which is what a process inside a native handler looks like too, and leave the
//! way one does.
//!
//! One test in a binary of its own: there is one boot in a process, and this
//! ends it.

use asbestos_gadgets as _;
use iul as _;

use std::ffi::{CString, c_int, c_void};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

const SIGHUP: c_int = 1;
const SIGKILL: c_int = 9;
/// What a native handler that answered 7 exits with.
const HANDLERS_ANSWER: c_int = 7 << 8;

static SEEN: Mutex<Vec<(c_int, c_int)>> = Mutex::new(Vec::new());
static HEARD: Condvar = Condvar::new();

/// Closes the session it is told about, as an embedder would. Each of the two
/// calls takes `pids_lock`.
extern "C" fn exited(pid: c_int, status: c_int) {
    kernel_boot::iul_leave_terminal(pid);
    kernel_boot::iul_kill_session(pid, SIGHUP);
    SEEN.lock().unwrap().push((pid, status));
    HEARD.notify_all();
}

/// The status the hook was given for `pid`, once it has been.
fn status_of(pid: c_int) -> c_int {
    let told = |seen: &Vec<(c_int, c_int)>| seen.iter().find(|s| s.0 == pid).map(|s| s.1);
    let (seen, _) = HEARD
        .wait_timeout_while(SEEN.lock().unwrap(), Duration::from_secs(20), |seen| told(seen).is_none())
        .unwrap();
    told(&seen).unwrap_or_else(|| panic!("the hook was not told of process {pid}, only of {seen:?}"))
}

/// Run `body`, which leaves through `pthread_exit`: `std` ends the process when
/// a thread of its own does that.
fn on_a_thread(body: impl FnOnce() + Send + 'static) {
    extern "C" fn start(body: *mut c_void) -> *mut c_void {
        // SAFETY: the box `on_a_thread` let go of, once.
        let body = unsafe { Box::from_raw(body.cast::<Box<dyn FnOnce() + Send>>()) };
        body();
        std::ptr::null_mut()
    }
    let body: Box<Box<dyn FnOnce() + Send>> = Box::new(Box::new(body));
    let mut thread = std::mem::MaybeUninit::uninit();
    // SAFETY: `start` takes what it is given here.
    let made = unsafe { libc::pthread_create(thread.as_mut_ptr(), std::ptr::null(), start, Box::into_raw(body).cast()) };
    assert_eq!(made, 0);
}

/// A process that goes when it is killed, and not before, answering as a native
/// handler would.
fn a_session() -> c_int {
    let (ready, pid) = channel();
    on_a_thread(move || {
        assert_eq!(kernel_boot::become_new_init_child(), 0);
        // What the embedder's path hooks are told of this session, and no other.
        assert_eq!(taskview::current_fs_context(), 0);
        kernel_boot::iul_set_fs_context(7);
        assert_eq!(taskview::current_fs_context(), 7);
        ready.send(taskview::current_pid()).unwrap();
        while taskview::current_must_leave().is_none() {
            std::thread::sleep(Duration::from_millis(1));
        }
        // SAFETY: this thread's task, which does not run again.
        unsafe { exitcalls::do_exit(HANDLERS_ANSWER) }
    });
    pid.recv().unwrap()
}

/// Boot, on a thread that ends init with status 3 when the answer is sent to.
fn boot(source: &CString) -> Sender<()> {
    // SAFETY: `realfs` is a static table and `source` a NUL-terminated path.
    assert_eq!(unsafe { kernel_boot::mount_root(&realfs::realfs, source.as_ptr()) }, 0);
    let (end, told_to_end) = channel::<()>();
    let (ready, booted) = channel();
    on_a_thread(move || {
        assert_eq!(kernel_boot::become_first_process(), 0);
        ready.send(()).unwrap();
        told_to_end.recv().unwrap();
        // SAFETY: as above.
        unsafe { exitcalls::do_exit_group(3 << 8) }
    });
    booted.recv().unwrap();
    // The log's descriptor, taken before a guest's file could be given it.
    // SAFETY: a question about a number.
    assert_ne!(unsafe { libc::fcntl(666, libc::F_GETFD) }, -1);
    end
}

#[test]
fn the_exit_hook_may_call_the_engine_and_outlives_init() {
    let root = std::env::temp_dir().join(format!("iul-exit-hook-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    exitcalls::set_exit_hook(Some(exited));
    assert_eq!(kernel_boot::become_new_init_child(), guest_errno::c_int_::ESRCH, "before there is an init");
    let end_init = boot(&CString::new(root.to_str().unwrap()).unwrap());

    let killed = a_session();
    assert_eq!(kernel_boot::iul_kill_session(killed, SIGKILL), 0);
    assert_eq!(status_of(killed), SIGKILL, "what `wait` says, and not what the thread exited with");

    // init goes with a session still running, which goes after it.
    let left = a_session();
    end_init.send(()).unwrap();
    assert_eq!(status_of(1), 3 << 8);
    assert_eq!(status_of(left), SIGKILL);

    // And this is still here to ask, of an engine that still answers.
    assert_eq!(kernel_boot::become_new_init_child(), guest_errno::c_int_::ESRCH);
    assert_eq!(kernel_boot::iul_kill_session(left, SIGKILL), guest_errno::c_int_::ESRCH);
    let _ = std::fs::remove_dir_all(&root);
}
