//! A wake runs the threads it chose and no others.
//!
//! There was one condition variable for every parked thread in the process, so
//! each `FUTEX_WAKE` ran all of them, to find that nothing had been decided
//! about them and park again: with 256 threads parked on other addresses a
//! ping-pong between two took eighty times as long.
//!
//! What is counted is how often a parked thread asks whether a signal ended
//! its wait, which `waitfor` does once on the way in and once each time it
//! comes back. A binary of its own because the hook that counts is installed
//! once per process.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use kernel_futex::{Backing, Space, Word, wait, wake};

const IDLE: usize = 8;
const WAKES: u32 = 300;

/// One word per futex; the address is the index.
static WORDS: [AtomicU32; IDLE + 2] = [const { AtomicU32::new(0) }; IDLE + 2];
/// How often each idle thread has looked.
static LOOKS: [AtomicUsize; IDLE] = [const { AtomicUsize::new(0) }; IDLE];

thread_local! {
    static IDLE_THREAD: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

struct Words;

impl Space for Words {
    fn id(&self) -> usize {
        1
    }
    fn read_word(&self, addr: u64) -> Option<u32> {
        Some(WORDS[addr as usize].load(Ordering::SeqCst))
    }
    fn cmpxchg_word(&self, _: u64, _: u32, _: u32) -> Option<Result<(), u32>> {
        None
    }
    fn backing(&self, _: u64) -> Backing {
        Backing::Private
    }
}

fn word(addr: usize) -> Word {
    Word { addr: addr as u64, private: true }
}

fn park(addr: usize, val: u32) -> c_int {
    wait(&Words, word(addr), val, !0, None)
}

fn looked(_: &util_synctypes::lock_t) -> bool {
    if let Some(i) = IDLE_THREAD.get() {
        LOOKS[i].fetch_add(1, Ordering::Relaxed);
    }
    false
}

fn looks() -> usize {
    LOOKS.iter().map(|n| n.load(Ordering::Relaxed)).sum()
}

#[test]
fn threads_parked_elsewhere_are_not_run() {
    waitfor::set_signal_pending_hook(looked);
    let idle: Vec<_> = (0..IDLE)
        .map(|i| {
            std::thread::spawn(move || {
                IDLE_THREAD.set(Some(i));
                park(2 + i, 0)
            })
        })
        .collect();
    while LOOKS.iter().any(|n| n.load(Ordering::Relaxed) == 0) {
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(50));
    let before = looks();

    // Two threads handing a count back and forth over words 0 and 1.
    let partner = std::thread::spawn(|| {
        for n in 1..=WAKES {
            while WORDS[0].load(Ordering::SeqCst) < n {
                park(0, n - 1);
            }
            WORDS[1].store(n, Ordering::SeqCst);
            wake(&Words, word(1), 1, !0).unwrap();
        }
    });
    for n in 1..=WAKES {
        WORDS[0].store(n, Ordering::SeqCst);
        wake(&Words, word(0), 1, !0).unwrap();
        while WORDS[1].load(Ordering::SeqCst) < n {
            park(1, n - 1);
        }
    }
    partner.join().unwrap();

    let extra = looks() - before;
    // A condition variable may wake for no reason, so not zero.
    assert!(extra < IDLE * 4, "{IDLE} threads parked elsewhere were run {extra} times by {WAKES} round trips");

    for (i, t) in idle.into_iter().enumerate() {
        assert_eq!(wake(&Words, word(2 + i), 1, !0), Ok(1), "idle thread {i} is still parked where it was");
        assert_eq!(t.join().unwrap(), 0);
    }
}
