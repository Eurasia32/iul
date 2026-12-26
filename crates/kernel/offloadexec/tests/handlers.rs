//! What a process inside a native handler is to the others: it runs beside them,
//! and stops when it is killed.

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

/// The signal `until_asked` was asked to return for, or 0.
static ASKED: Mutex<c_int> = Mutex::new(0);
static ASKING: Condvar = Condvar::new();

extern "C" fn until_asked(_: c_int, _: *mut *mut c_char, _: c_int, _: c_int, _: c_int) -> c_int {
    let mut held = HELD.lock().unwrap();
    held.0 = true;
    CHANGED.notify_all();
    drop(held);
    drop(ASKING.wait_while(ASKED.lock().unwrap(), |asked| *asked == 0).unwrap());
    7
}

extern "C" fn ask(sig: c_int) -> bool {
    *ASKED.lock().unwrap() = sig;
    ASKING.notify_all();
    true
}

static FLOOD: AtomicUsize = AtomicUsize::new(0);

/// Writes more than a pipe of the guest's has room for, and no more than it and the host's
/// have, and returns.
extern "C" fn floods(_: c_int, _: *mut *mut c_char, _: c_int, out: c_int, _: c_int) -> c_int {
    // SAFETY: open until this returns.
    let out = unsafe { std::os::fd::BorrowedFd::borrow_raw(out) };
    let wrote = rustix::io::write(out, &vec![b'x'; FLOOD.load(Ordering::SeqCst)]);
    HELD.lock().unwrap().0 = true;
    CHANGED.notify_all();
    c_int::from(wrote != Ok(FLOOD.load(Ordering::SeqCst)))
}

fn handlers() {
    static MADE: Once = Once::new();
    MADE.call_once(|| {
        register("answers-5", answers_5);
        register("holds", holds);
        register("until-asked", until_asked);
        register("floods", floods);
        // SAFETY: NUL-terminated.
        assert_eq!(unsafe { offloadexec::native_offload_set_abort_handler(c"until-asked".as_ptr(), Some(ask)) }, 0);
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

/// One test at a time: they share `HELD`, and the working directory.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    let held = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    *HELD.lock().unwrap_or_else(|e| e.into_inner()) = (false, false);
    held
}

/// Wait until a handler that says so is in.
fn wait_until_held() {
    drop(CHANGED.wait_while(HELD.lock().unwrap(), |held| !held.0).unwrap());
}

/// The handler is asked for whatever ends its process, a SIGUSR1 or a SIGQUIT --
/// which an emulated program's own thread would take, and dump core -- and not
/// for what the guest ignores. It was asked for five signals, ignored or not.
#[test]
fn a_handler_is_asked_to_stop_for_the_signal_that_ends_its_process() {
    let _serial = serial();
    handlers();
    const SIGQUIT: c_int = 3;
    const SIGUSR1: c_int = 10;
    const SIGTERM: c_int = 15;
    for fatal in [SIGUSR1, SIGQUIT] {
        HELD.lock().unwrap().0 = false;
        *ASKED.lock().unwrap() = 0;
        let process = exec(&["until-asked"], || {
            let out = guest_file("/out");
            (0..3).for_each(|_| install(&out));
            let ignored = kernel_sigdisp::Disposition { handler: kernel_sigdisp::SIG_IGN, ..Default::default() };
            let set = taskview::with_current_queue(|queue| queue.lock().table_mut().set(SIGTERM, ignored));
            assert_eq!(set, Some(true));
        });
        wait_until_held();
        process.kill(SIGTERM);
        assert_eq!(process.status_within(Duration::from_millis(200)), None);
        assert_eq!(*ASKED.lock().unwrap(), 0, "the guest ignores it");
        process.kill(fatal);
        assert_eq!(process.status(), Some(fatal), "and not the 7 it returned");
        assert_eq!(*ASKED.lock().unwrap(), fatal);
    }
}

/// A SIGQUIT is left for the thread that dumps the core, and this one takes no signal
/// once it is in the handler: it is looked for before.
#[test]
fn a_signal_that_came_before_the_handler_is_not_lost() {
    let _serial = serial();
    handlers();
    const SIGQUIT: c_int = 3;
    let calls = CALLS.load(Ordering::SeqCst);
    let late = exec(&["answers-5"], || {
        let out = guest_file("/out");
        (0..3).for_each(|_| install(&out));
        assert_eq!(kernel_boot::iul_kill_process_group(taskview::current_pid(), SIGQUIT), 0);
    });
    assert_eq!(late.status(), Some(SIGQUIT));
    assert_eq!(CALLS.load(Ordering::SeqCst), calls, "it was not called");

    // Nor by one that waits for its directory.
    let first = run(&["holds"], "/dir");
    wait_until_held();
    let waits = run(&["answers-5"], "/");
    assert_eq!(waits.status_within(Duration::from_millis(300)), None);
    waits.kill(SIGQUIT);
    assert_eq!(waits.errno(), Some(guest_errno::c_int_::EINTR), "which goes back to the guest to die");
    HELD.lock().unwrap().1 = true;
    CHANGED.notify_all();
    assert_eq!(first.status(), Some(6 << 8));
    assert_eq!(CALLS.load(Ordering::SeqCst), calls);
}

/// Its handler has returned, and what it wrote waits for a reader who does not read. A
/// SIGQUIT was only queued then until 2026-12-26.
#[test]
fn a_signal_ends_a_process_whose_output_nobody_reads() {
    let _serial = serial();
    handlers();
    const SIGQUIT: c_int = 3;
    let (reads, writes) = pipecalls::pair(0);
    FLOOD.store(pipecalls::capacity(&reads).unwrap() + 4096, Ordering::SeqCst);
    let process = exec(&["floods"], move || {
        (0..3).for_each(|_| install(&writes));
        drop(writes);
    });
    wait_until_held();
    assert_eq!(process.status_within(Duration::from_millis(300)), None, "it waits for the reader");
    process.kill(SIGQUIT);
    assert_eq!(process.status(), Some(SIGQUIT));
}

/// Nor does the thread that carries the output stay behind in a terminal whose other end
/// has stopped reading: one was lost with each such process until 2026-12-26.
#[test]
fn the_output_thread_lets_go_of_a_terminal_nobody_reads() {
    let _serial = serial();
    handlers();
    FLOOD.store(16384, Ordering::SeqCst);
    let (send, opened) = std::sync::mpsc::channel();
    let process = exec(&["floods"], move || {
        let master = fs_tty::pty::open_master().unwrap();
        let slave = master.tty().other().unwrap();
        slave.lock().locked = false;
        let device = &fs_ttydev::TTY_DEV;
        let mut fd = fs_fdobj::NewFd::new(device.fd);
        fd.set_flags(ffi::O_RDWR_ | ffi::O_NOCTTY_);
        assert_eq!((device.open.unwrap())(fs_tty::tty::PTY_SLAVE_MAJOR, slave.num, &mut fd), 0);
        let fd = fd.into_owned();
        (0..3).for_each(|_| install(&fd));
        send.send((fd.downgrade(), master)).unwrap();
    });
    // The other end stays open for as long as this test has it.
    let (open, _master) = opened.recv().unwrap();
    wait_until_held();
    assert_eq!(process.status_within(Duration::from_millis(300)), None, "it waits for the reader");
    process.kill(SIGKILL);
    assert_eq!(process.status(), Some(SIGKILL));
    for _ in 0..500 {
        if open.strong_count() == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(open.strong_count(), 0);
}

#[test]
fn a_handler_that_runs_on_does_not_stop_the_others() {
    let _serial = serial();
    handlers();
    let home = std::env::current_dir().unwrap();
    let first = run(&["holds"], "/dir");
    wait_until_held();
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
