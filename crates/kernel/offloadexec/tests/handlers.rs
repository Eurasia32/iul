//! What a process inside a native handler does for the others: runs beside
//! them, stops when it is killed, and carries what it reads and writes.

use asbestos_gadgets as _;
use iul as _;

mod common;

use std::ffi::{CString, c_char, c_int};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, Once};
use std::time::Duration;

use taskview::ffi;

use common::{Process, SIGKILL, exec, guest_file, install, register, root};

static CALLS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn answers_5(_: c_int, _: *mut *mut c_char, _: c_int, _: c_int, _: c_int) -> c_int {
    CALLS.fetch_add(1, Ordering::SeqCst);
    5
}

/// Whether `holds` is in, and whether it may leave.
static HELD: Mutex<(bool, bool)> = Mutex::new((false, false));
static CHANGED: Condvar = Condvar::new();

extern "C" fn holds(_: c_int, _: *mut *mut c_char, _: c_int, _: c_int, _: c_int) -> c_int {
    let mut held = HELD.lock().unwrap();
    held.0 = true;
    CHANGED.notify_all();
    drop(CHANGED.wait_while(held, |held| !held.1).unwrap());
    6
}

fn handlers() {
    static MADE: Once = Once::new();
    MADE.call_once(|| {
        register("answers-5", answers_5);
        register("holds", holds);
        std::fs::create_dir_all(root().join("dir")).unwrap();
    });
}

fn enter(cwd: &str) {
    let cwd = CString::new(cwd).unwrap();
    let dir = fs_generic::generic_openat(ffi::At::Pwd, &cwd, ffi::O_RDONLY_ as c_int, 0).unwrap();
    taskview::with_current_fs(|fs| fs.chdir(dir)).unwrap();
}

/// `args` in `cwd`, writing where nothing looks.
fn run(args: &[&str], cwd: &'static str) -> Process {
    exec(args, move || {
        let out = guest_file("/out");
        (0..3).for_each(|_| install(&out));
        enter(cwd);
    })
}

#[test]
fn a_handler_that_runs_on_does_not_stop_the_others() {
    handlers();
    let home = std::env::current_dir().unwrap();
    let first = run(&["holds"], "/dir");
    drop(CHANGED.wait_while(HELD.lock().unwrap(), |held| !held.0).unwrap());
    assert_eq!(std::env::current_dir().unwrap(), root().join("dir"));

    assert_eq!(run(&["answers-5"], "/dir").status(), Some(5 << 8), "beside it, in one directory");

    // From another directory it waits, and can be killed while it does.
    let calls = CALLS.load(Ordering::SeqCst);
    let waits = run(&["answers-5"], "/");
    assert_eq!(waits.status_within(Duration::from_millis(300)), None);
    waits.kill(SIGKILL);
    assert_eq!(waits.status(), Some(SIGKILL));
    let next = run(&["answers-5"], "/");
    assert_eq!(next.status_within(Duration::from_millis(300)), None);

    HELD.lock().unwrap().1 = true;
    CHANGED.notify_all();
    assert_eq!(first.status(), Some(6 << 8));
    assert_eq!(next.status(), Some(5 << 8), "its turn");
    assert_eq!(CALLS.load(Ordering::SeqCst), calls + 1, "and the one that was killed never ran");
    assert_eq!(std::env::current_dir().unwrap(), home);
}
