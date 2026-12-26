//! The way back to the guest: with nothing to deliver it takes no lock another
//! thread can hold, and with something to deliver it does not miss it.
//!
//! Every system call and every timer tick goes through it. It took five
//! mutexes each time, all of them the process's rather than the thread's, to
//! find out that no signal was pending and nothing was stopped; eight threads
//! making system calls got less done between them than one.
//!
//! A binary of its own because `become_first_process` is process-wide.

use asbestos_gadgets as _;
use iul as _;

use std::ffi::{CString, c_int};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use taskview::ffi;

const SIGUSR1: c_int = 10;
const SIGUSR2: c_int = 12;
const SIGCONT: c_int = 18;
const SIGSTOP: u32 = 19;

fn back_to_the_guest() -> Duration {
    let start = Instant::now();
    // SAFETY: on the thread whose task this is.
    unsafe { syscalldispatch::handle_interrupt(ffi::INT_TIMER as c_int) };
    start.elapsed()
}

/// Send this process `sig` from another host thread, as `kill` would.
fn kill(sig: c_int) {
    std::thread::spawn(move || {
        let pids = kernel_pids::PidsGuard::take();
        signaldeliver::send_process_signal(pids.find(1).unwrap(), sig, ffi::siginfo_::default());
    })
    .join()
    .unwrap();
}

/// The guest's pc, which a delivered signal points at its handler.
fn pc() -> u64 {
    // SAFETY: this thread's own registers.
    taskview::with_current_task(|t| unsafe { (*t.cpu.get()).pc }).unwrap()
}

fn set_pc(to: u64) {
    // SAFETY: as `pc`.
    taskview::with_current_task(|t| unsafe { (*t.cpu.get()).pc = to }).unwrap();
}

fn blocked(mask: u64) {
    taskview::with_current_queue(|q| q.lock().queue_mut().set_blocked(mask)).unwrap();
}

#[test]
fn a_return_with_nothing_pending_waits_for_nobody_and_one_with_something_delivers() {
    let root = std::env::temp_dir().join(format!("iul-return-to-guest-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let source = CString::new(root.to_str().unwrap()).unwrap();
    // SAFETY: `realfs` is a static table and `source` a NUL-terminated path.
    assert_eq!(unsafe { kernel_boot::mount_root(&realfs::realfs, source.as_ptr()) }, 0);
    assert_eq!(kernel_boot::become_first_process(), 0);
    // Whatever a new task has to look at once.
    back_to_the_guest();

    // SAFETY: this task's own slot, on its own thread.
    let hand = taskview::with_current_task(|t| unsafe { t.sighand.clone_arc() }).flatten().unwrap();
    let (held, is_held) = mpsc::channel();
    let (release, wait_release) = mpsc::channel();
    let holder = std::thread::spawn(move || {
        let guard = hand.lock();
        held.send(()).unwrap();
        let _ = wait_release.recv_timeout(Duration::from_secs(5));
        drop(guard);
    });
    is_held.recv().unwrap();
    // `holder` keeps `sighand->lock` held until we send on `release`, so
    // `back_to_the_guest()` returning here proves it did not acquire the lock.
    let took = back_to_the_guest();
    let _ = release.send(());
    holder.join().unwrap();
    assert!(took < Duration::from_secs(2), "the signal lock was somebody else's, and this waited {took:?} for it");

    // A stack for the frames, and handlers for two signals.
    let rw = ffi::P_READ | ffi::P_WRITE;
    let anon = ffi::MMAP_PRIVATE | ffi::MMAP_ANONYMOUS;
    let stack = mmapcalls::sys_mmap64(0, 1 << 16, rw, anon, -1, 0).unwrap() as u64;
    // SAFETY: as `pc`.
    taskview::with_current_task(|t| unsafe { (*t.cpu.get()).sp = stack + (1 << 16) }).unwrap();
    let handler = |sig: c_int| 0x10_0000 + sig as u64 * 0x1000;
    taskview::with_current_sighand(|sh| {
        for sig in [SIGUSR1, SIGUSR2] {
            let d = kernel_sigdisp::Disposition { handler: handler(sig), ..Default::default() };
            assert_eq!(sh.get_set(sig, None, Some(&d)), 0);
        }
    })
    .unwrap();
    let bit = kernel_sigqueue::mask_of;

    // Sent while the thread runs.
    set_pc(0x1000);
    kill(SIGUSR1);
    back_to_the_guest();
    assert_eq!(pc(), handler(SIGUSR1), "a signal sent since the last look");

    // Sent while blocked: nothing to do now, and everything once it is not.
    blocked(bit(SIGUSR1) | bit(SIGUSR2));
    set_pc(0x1000);
    kill(SIGUSR2);
    back_to_the_guest();
    assert_eq!(pc(), 0x1000, "a blocked signal stays pending");
    back_to_the_guest();
    blocked(0);
    back_to_the_guest();
    assert_eq!(pc(), handler(SIGUSR2), "unblocked, it is delivered");

    // A temporary mask is put back whether or not a signal came of it.
    blocked(bit(SIGUSR1));
    back_to_the_guest();
    signaldeliver::sigmask_set_temp(bit(SIGUSR2));
    back_to_the_guest();
    let now = taskview::with_current_queue(|q| q.lock().queue().blocked()).unwrap();
    assert_eq!(now, bit(SIGUSR1), "sigsuspend's mask was left in place");

    // Stopped by a signal another thread took: sat out until the continue,
    // which is claimed on the way.
    blocked(0);
    back_to_the_guest();
    let (stopped, is_stopped) = mpsc::channel();
    let continued = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let continued_other = std::sync::Arc::clone(&continued);
    let other = std::thread::spawn(move || {
        let pids = kernel_pids::PidsGuard::take();
        pids.find(1).unwrap().group().unwrap().stop().stop(SIGSTOP << 8 | 0x7f);
        drop(pids);
        stopped.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        continued_other.store(true, std::sync::atomic::Ordering::Release);
        kill(SIGCONT);
    });
    is_stopped.recv().unwrap();
    let _took = back_to_the_guest();
    assert!(
        continued.load(std::sync::atomic::Ordering::Acquire),
        "ran on in a stopped group before SIGCONT was sent"
    );
    other.join().unwrap();
    assert_eq!(taskview::with_current_group(|g| g.stop.engaged()), Some(false), "the continue was claimed");

    let _ = std::fs::remove_dir_all(&root);
}
