//! A signal that lands just as a thread blocks must still interrupt it.
//!
//! A blocking call here asks whether a signal is pending and then parks on a
//! condition variable, and a sender records the signal and then broadcasts
//! that condition. The waiter published which condition it was about to park
//! on *after* asking, and the sender broadcast without the waiter's lock, so a
//! signal sent between the question and the park was recorded, announced to
//! nobody, and left the thread asleep until something else woke it.
//!
//! The window is well under a microsecond, so this sends many signals at
//! random distances from a `read` of an empty pipe. What is counted is a
//! handler that has **not run** a second after its signal was sent: a signal
//! that arrives before the `read` runs its handler and leaves the `read`
//! blocked, which is Linux's behaviour too and is not a loss.

use guest_tests::{Harness, check};
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

const ROUNDS: u32 = 60_000;
/// Enough to say it is broken without waiting a second for each.
const ENOUGH: u32 = 3;

static HANDLED: AtomicU32 = AtomicU32::new(0);
static READY: AtomicU32 = AtomicU32::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);
static NEXT: AtomicU32 = AtomicU32::new(0);
static READER: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_usr1(_sig: i32) {
    HANDLED.fetch_add(1, SeqCst);
}

fn reached(word: &AtomicU32, want: u32, limit: Duration) -> bool {
    let start = Instant::now();
    let mut spins = 0u32;
    while word.load(SeqCst) < want {
        spins += 1;
        if spins.is_multiple_of(256) {
            if start.elapsed() > limit {
                return false;
            }
            std::thread::yield_now();
        }
        std::hint::spin_loop();
    }
    true
}

fn drain_pipe(read_end: i32) {
    let mut pfd = libc::pollfd { fd: read_end, events: libc::POLLIN, revents: 0 };
    while unsafe { libc::poll(&mut pfd, 1, 0) } > 0 && (pfd.revents & libc::POLLIN) != 0 {
        let mut b = 0u8;
        if unsafe { libc::read(read_end, (&raw mut b).cast(), 1) } <= 0 {
            break;
        }
    }
}

fn main() {
    let mut h = Harness::new();
    h.group("signal-against-a-blocking-read");
    let mut pipe = [0i32; 2];
    unsafe {
        libc::pipe(pipe.as_mut_ptr());
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_usr1 as *const () as usize; // no SA_RESTART
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
    }
    let (read_end, write_end) = (pipe[0], pipe[1]);
    std::thread::spawn(move || {
        READER.store(unsafe { libc::syscall(libc::SYS_gettid) } as i32, SeqCst);
        for i in 1..=ROUNDS {
            READY.store(i, SeqCst);
            let mut b = 0u8;
            unsafe { libc::read(read_end, (&raw mut b).cast(), 1) };
            DONE.store(i, SeqCst);
            while NEXT.load(SeqCst) < i {
                std::hint::spin_loop();
            }
        }
    });

    let pid = unsafe { libc::getpid() };
    let (mut lost, mut rng, mut ran) = (0, 0x9e37_79b9u32, 0);
    for i in 1..=ROUNDS {
        if !reached(&READY, i, Duration::from_secs(10)) {
            break;
        }
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        for _ in 0..rng % 256 {
            std::hint::spin_loop();
        }
        let before = HANDLED.load(SeqCst);
        unsafe { libc::syscall(libc::SYS_tgkill, pid, READER.load(SeqCst), libc::SIGUSR1) };
        if !reached(&HANDLED, before + 1, Duration::from_secs(1)) {
            lost += 1;
        }
        // Handled before the `read` was entered, or lost: unblock it with a
        // rescue byte, wait until the reader parks at `NEXT`, and drain any
        // unused rescue byte before releasing it for the next round.
        if !reached(&DONE, i, Duration::from_micros(500)) {
            unsafe { libc::write(write_end, b"x".as_ptr().cast(), 1) };
            let _ = reached(&DONE, i, Duration::from_secs(10));
            drain_pipe(read_end);
        }
        NEXT.store(i, SeqCst);
        ran = i;
        if lost == ENOUGH {
            NEXT.store(ROUNDS, SeqCst);
            break;
        }
    }
    check!(h, lost == 0, "{lost} of {ran} signals did not reach a thread that was about to block");
    check!(h, ran == ROUNDS || lost == ENOUGH, "every round ran: {ran} of {ROUNDS}");
    std::process::exit(h.finish());
}
