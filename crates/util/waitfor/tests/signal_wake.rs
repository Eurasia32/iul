//! A thread that is parking hears a signal sent at any point of it.
//!
//! Its own test binary, because the two hooks are process-wide and this
//! crate's unit tests rely on nothing having installed them. The hooks here
//! are the shape `crates/kernel/taskview` and `crates/kernel/taskcalls`
//! install: a pending word under one lock and the parked record under another.

use std::hint::spin_loop;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::{Duration, Instant};

use util_synctypes::{cond_t, lock_t};
use waitfor::Parked;

static PENDING: Mutex<bool> = Mutex::new(false);
static RECORD: Mutex<Option<Parked>> = Mutex::new(None);

/// `taskcalls::task_wake_waiting`, over this file's record.
fn wake() {
    loop {
        match &*RECORD.lock().unwrap() {
            None => return,
            // SAFETY: published, and `RECORD`'s lock is held.
            Some(parked) if unsafe { parked.try_wake() } => return,
            Some(_) => {}
        }
        std::thread::yield_now();
    }
}

/// The two hooks, both ways round, and a third thread taking the waiter's lock
/// throughout -- which is what a sender must not wait for and must not mistake
/// for the waiter.
#[test]
fn a_signal_sent_while_a_thread_parks_ends_its_wait() {
    waitfor::set_signal_pending_hook(|_| *PENDING.lock().unwrap());
    waitfor::set_parked_hook(|p| *RECORD.lock().unwrap() = p);

    const ROUNDS: u32 = 100_000;
    let (lock, cond) = (lock_t::new(), cond_t::default());
    let (ready, done) = (AtomicU32::new(0), AtomicU32::new(0));
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 1..=ROUNDS {
                let held = locks::guard!(&lock);
                ready.store(i, SeqCst);
                // For ever, but for the signal. A spurious wake goes round, as
                // every caller's loop does.
                while waitfor::wait_for(&cond, &held, None) != -4 {}
                assert!(locks::mutex::held_by_this_thread(&lock), "the owner word is put back");
                *PENDING.lock().unwrap() = false;
                drop(held);
                done.store(i, SeqCst);
            }
        });
        s.spawn(|| {
            while done.load(SeqCst) < ROUNDS {
                drop(locks::guard!(&lock));
                std::thread::yield_now();
            }
        });

        let mut rng = 0x9e37_79b9u32;
        for i in 1..=ROUNDS {
            while ready.load(SeqCst) < i {
                spin_loop();
            }
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            for _ in 0..rng % 300 {
                spin_loop();
            }
            *PENDING.lock().unwrap() = true;
            wake();
            let start = Instant::now();
            while done.load(SeqCst) < i {
                if start.elapsed() > Duration::from_secs(5) {
                    // Nothing can end that thread's wait, so nothing can join it.
                    eprintln!("round {i}: the signal was recorded and the thread is still parked");
                    std::process::abort();
                }
                spin_loop();
            }
        }
    });
}
