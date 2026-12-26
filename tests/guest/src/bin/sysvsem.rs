//! System V semaphores, the parts a probe cannot assert: blocking, waking,
//! atomicity across two processes, and `SEM_UNDO`.
//!
//! `tests/guest/src/bin/sysvsem_probe.rs` covers the answer table — every
//! argument shape and what errno it gets — and is compared against a real
//! kernel line by line. What is here is the behaviour *between* processes,
//! which needs a second process and a clock and so is a test rather than a
//! probe.

use guest_tests::{Harness, check};

const IPC_PRIVATE: i32 = 0;
const IPC_CREAT: i32 = 0o1000;
const IPC_NOWAIT: i16 = 0o4000;
const IPC_RMID: i32 = 0;
const GETVAL: i32 = 12;
const GETNCNT: i32 = 14;
const SETVAL: i32 = 16;
const SETALL: i32 = 17;
const SEM_UNDO: i16 = 0x1000;

#[repr(C)]
#[derive(Clone, Copy)]
struct Sembuf {
    sem_num: u16,
    sem_op: i16,
    sem_flg: i16,
}

fn semget(key: i32, nsems: i32, flags: i32) -> i64 {
    unsafe { libc::syscall(libc::SYS_semget, key as u64, nsems as u64, flags as u64) as i64 }
}

fn semctl(id: i64, num: i32, cmd: i32, arg: u64) -> i64 {
    unsafe { libc::syscall(libc::SYS_semctl, id as u64, num as u64, cmd as u64, arg) as i64 }
}

fn semop(id: i64, ops: &[Sembuf]) -> (i64, i32) {
    unsafe {
        *libc::__errno_location() = 0;
        let r = libc::syscall(libc::SYS_semop, id as u64, ops.as_ptr() as u64, ops.len() as u64)
            as i64;
        (r, if r < 0 { *libc::__errno_location() } else { 0 })
    }
}

fn op(num: u16, o: i16, flg: i16) -> Sembuf {
    Sembuf { sem_num: num, sem_op: o, sem_flg: flg }
}

fn main() {
    let mut h = Harness::new();
    // Every wait here is one another process ends; a kernel that never wakes
    // would otherwise hang the suite rather than fail a check.
    unsafe { libc::alarm(30) };

    // ------------------------------------------------------------- blocking
    h.group("blocking");

    let id = semget(IPC_PRIVATE, 1, 0o600 | IPC_CREAT);
    check!(h, id >= 0, "semget IPC_PRIVATE: {id}");
    if id < 0 {
        std::process::exit(h.finish());
    }

    // A child parks on a semaphore worth nothing; the parent sees it counted,
    // releases, and the child gets through. The count is the load-bearing
    // part: without it a kernel that answered EAGAIN instead of blocking would
    // pass a test that only checked the child finished.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let (r, _) = semop(id, &[op(0, -1, 0)]);
        unsafe { libc::_exit(if r == 0 { 0 } else { 1 }) };
    }
    unsafe { libc::usleep(300_000) };
    check!(h, semctl(id, 0, GETNCNT, 0) == 1, "one caller is parked on the decrement");
    check!(h, semctl(id, 0, GETVAL, 0) == 0, "and the value is still zero");
    semop(id, &[op(0, 1, 0)]);
    let mut st = 0;
    let w = unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, w == pid && libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
        "the release wakes it: status={st:#x}");
    check!(h, semctl(id, 0, GETVAL, 0) == 0, "and it took the value: {}", semctl(id, 0, GETVAL, 0));
    check!(h, semctl(id, 0, GETNCNT, 0) == 0, "nobody is parked any more");

    // ------------------------------------------------------------ atomicity
    h.group("atomicity");

    // Two semaphores, one available. A batch that wants both must take
    // *neither* -- which is what makes `semop` a way to lock two things
    // without deadlocking, and what a loop of single operations cannot do.
    let two = semget(IPC_PRIVATE, 2, 0o600 | IPC_CREAT);
    semctl(two, 0, SETVAL, 1);
    semctl(two, 1, SETVAL, 0);
    let (r, e) = semop(two, &[op(0, -1, IPC_NOWAIT), op(1, -1, IPC_NOWAIT)]);
    check!(h, r == -1 && e == libc::EAGAIN, "a batch that cannot complete is refused: r={r} e={e}");
    check!(h, semctl(two, 0, GETVAL, 0) == 1,
        "and the one it *could* have taken is untouched: {}", semctl(two, 0, GETVAL, 0));

    // The same batch once both are available takes both.
    semctl(two, 1, SETVAL, 1);
    let (r, _) = semop(two, &[op(0, -1, 0), op(1, -1, 0)]);
    check!(h, r == 0, "and succeeds once both are: {r}");
    check!(h, semctl(two, 0, GETVAL, 0) == 0 && semctl(two, 1, GETVAL, 0) == 0,
        "with both taken");
    semctl(two, 0, IPC_RMID, 0);

    // --------------------------------------------------------------- undo
    h.group("SEM_UNDO");

    // The reason the family is still used for locking: a process that dies
    // holding one does not leave it held.
    semctl(id, 0, SETVAL, 1);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        semop(id, &[op(0, -1, SEM_UNDO)]);
        // Killed rather than exiting cleanly, because "it crashed" is the case
        // this exists for.
        unsafe { libc::raise(libc::SIGKILL) };
        unsafe { libc::_exit(0) };
    }
    let mut st = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, semctl(id, 0, GETVAL, 0) == 1,
        "a killed process gives its semaphore back: {}", semctl(id, 0, GETVAL, 0));

    // And without the flag it does not, which is the other half: a caller that
    // did not ask for the undo must not get one.
    semctl(id, 0, SETVAL, 1);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        semop(id, &[op(0, -1, 0)]);
        unsafe { libc::_exit(0) };
    }
    let mut st = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, semctl(id, 0, GETVAL, 0) == 0,
        "and one that did not ask for it keeps the semaphore held: {}",
        semctl(id, 0, GETVAL, 0));

    // An acquire and a release with SEM_UNDO cancel, so nothing is given back
    // twice. A kernel that recorded only the acquire would raise the value on
    // exit past where it started.
    semctl(id, 0, SETVAL, 1);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        semop(id, &[op(0, -1, SEM_UNDO)]);
        semop(id, &[op(0, 1, SEM_UNDO)]);
        unsafe { libc::_exit(0) };
    }
    let mut st = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, semctl(id, 0, GETVAL, 0) == 1,
        "an acquire and a release cancel rather than adding: {}", semctl(id, 0, GETVAL, 0));

    // An adjustment that no longer fits is applied as far as it goes: what the
    // process gave comes back out, and there is only so much to take. It was
    // dropped whole, which left a dead process's units behind.
    semctl(id, 0, SETVAL, 0);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        semop(id, &[op(0, 5, SEM_UNDO)]);
        unsafe { libc::_exit(0) };
    }
    unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, semctl(id, 0, GETVAL, 0) == 0, "an undo that fits is exact: {}", semctl(id, 0, GETVAL, 0));
    // `gate` holds the child between its operation and its exit.
    let gate = semget(IPC_PRIVATE, 2, 0o600 | IPC_CREAT);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        semop(id, &[op(0, 5, SEM_UNDO)]);
        semop(gate, &[op(0, 1, 0)]);
        semop(gate, &[op(1, -1, 0)]);
        unsafe { libc::_exit(0) };
    }
    semop(gate, &[op(0, -1, 0)]);
    semop(id, &[op(0, -3, 0)]);
    semop(gate, &[op(1, 1, 0)]);
    unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, semctl(id, 0, GETVAL, 0) == 0, "taking back 5 of 2 stops at zero: {}", semctl(id, 0, GETVAL, 0));
    // The other end: 32767 is the most a semaphore holds.
    semctl(id, 0, SETVAL, 32767);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        semop(id, &[op(0, -5, SEM_UNDO)]);
        semop(gate, &[op(0, 1, 0)]);
        semop(gate, &[op(1, -1, 0)]);
        unsafe { libc::_exit(0) };
    }
    semop(gate, &[op(0, -1, 0)]);
    semop(id, &[op(0, 3, 0)]);
    semop(gate, &[op(1, 1, 0)]);
    unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, semctl(id, 0, GETVAL, 0) == 32767, "and giving back past the maximum there: {}", semctl(id, 0, GETVAL, 0));

    // `SETVAL` and `SETALL` say what the value is, whoever had taken from it:
    // the adjustment a process made before is not applied on top.
    for (name, set) in [("SETVAL", SETVAL), ("SETALL", SETALL)] {
        semctl(id, 0, SETVAL, 1);
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            semop(id, &[op(0, -1, SEM_UNDO)]);
            let values = [5u16];
            semctl(id, 0, set, if set == SETVAL { 5 } else { values.as_ptr() as u64 });
            unsafe { libc::_exit(0) };
        }
        unsafe { libc::waitpid(pid, &mut st, 0) };
        check!(h, semctl(id, 0, GETVAL, 0) == 5, "{name} forgets earlier adjustments: {}", semctl(id, 0, GETVAL, 0));
    }

    // ------------------------------------------------------ a shared list
    h.group("CLONE_SYSVSEM");

    // The adjustments belong to whoever shares the list, and are applied when
    // the last of them goes. Every thread library asks for it; a process can.
    for (name, flags, during, after) in [
        ("CLONE_SYSVSEM", libc::CLONE_SYSVSEM, 0, 1),
        ("a plain fork", 0, 1, 1),
    ] {
        semctl(id, 0, SETVAL, 1);
        // Everything in a child, so that the list's last holder can exit.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let sharer = unsafe { libc::syscall(libc::SYS_clone, (flags | libc::SIGCHLD) as u64, 0, 0, 0, 0) };
            if sharer == 0 {
                semop(id, &[op(0, -1, SEM_UNDO)]);
                unsafe { libc::_exit(0) };
            }
            unsafe { libc::waitpid(sharer as i32, &mut st, 0) };
            let held = semctl(id, 0, GETVAL, 0);
            unsafe { libc::_exit(held as i32) };
        }
        let w = unsafe { libc::waitpid(pid, &mut st, 0) };
        let (seen, now) = (libc::WEXITSTATUS(st), semctl(id, 0, GETVAL, 0));
        check!(h, w == pid && libc::WIFEXITED(st) && seen == during, "{name}: with the child gone and its parent not, the value is {seen}, wanted {during} (w={w}, st={st:#x})");
        check!(h, now == after, "{name}: and with both gone {now}, wanted {after}");
    }

    // Two threads are one list, and a thread that takes and one that gives
    // cancel in it.
    semctl(id, 0, SETVAL, 1);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        std::thread::spawn(move || semop(id, &[op(0, -1, SEM_UNDO)])).join().ok();
        let held = semctl(id, 0, GETVAL, 0);
        std::thread::spawn(move || semop(id, &[op(0, 1, SEM_UNDO)])).join().ok();
        unsafe { libc::_exit(held as i32) };
    }
    let w = unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, w == pid && libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0, "a thread's exit gives nothing back: w={w} st={st:#x}");
    check!(h, semctl(id, 0, GETVAL, 0) == 1, "and the process's has nothing left to: {}", semctl(id, 0, GETVAL, 0));

    // `unshare(CLONE_SYSVSEM)` leaves the list, and with nobody else in it
    // that applies it.
    semctl(id, 0, SETVAL, 1);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        semop(id, &[op(0, -1, SEM_UNDO)]);
        let r = unsafe { libc::unshare(libc::CLONE_SYSVSEM) };
        unsafe { libc::_exit(if r == 0 { semctl(id, 0, GETVAL, 0) as i32 } else { 100 }) };
    }
    let w = unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, w == pid && libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 1, "unshare applies a list of one's own: w={w} st={st:#x}");
    semctl(gate, 0, IPC_RMID, 0);

    // ------------------------------------------------------------- timeout
    h.group("semtimedop");

    // The timeout is the call's. It started again whenever anything happened
    // to any semaphore of the set, so on a busy one it never came.
    let busy = semget(IPC_PRIVATE, 2, 0o600 | IPC_CREAT);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // Two seconds of somebody else's business, a change every 100 ms.
        for i in 0..20 {
            semop(busy, &[op(1, if i % 2 == 0 { 1 } else { -1 }, 0)]);
            unsafe { libc::usleep(100_000) };
        }
        unsafe { libc::_exit(0) };
    }
    let start = std::time::Instant::now();
    let ts = libc::timespec { tv_sec: 0, tv_nsec: 500_000_000 };
    let ops = [op(0, -1, 0)];
    let r = unsafe { libc::syscall(libc::SYS_semtimedop, busy as u64, ops.as_ptr() as u64, 1u64, &ts) };
    let (e, took) = (unsafe { *libc::__errno_location() }, start.elapsed().as_millis());
    check!(h, r == -1 && e == libc::EAGAIN, "a wait that runs out is EAGAIN: {r} errno {e}");
    check!(h, (450..1200).contains(&took), "after the half second it was given: {took} ms");
    unsafe { libc::waitpid(pid, &mut st, 0) };
    semctl(busy, 0, IPC_RMID, 0);

    // ------------------------------------------------------------ removal
    h.group("removal wakes waiters");

    // A blocked caller woken by IPC_RMID answers EIDRM, which is the one errno
    // it must be able to tell from EINVAL: "somebody removed what you were
    // waiting on" against "you asked wrongly".
    let doomed = semget(IPC_PRIVATE, 1, 0o600 | IPC_CREAT);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let (r, e) = semop(doomed, &[op(0, -1, 0)]);
        unsafe { libc::_exit(if r == -1 && e == libc::EIDRM { 0 } else { 1 }) };
    }
    unsafe { libc::usleep(300_000) };
    check!(h, semctl(doomed, 0, GETNCNT, 0) == 1, "the waiter is parked");
    semctl(doomed, 0, IPC_RMID, 0);
    let mut st = 0;
    let w = unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, w == pid && libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
        "and IPC_RMID wakes it with EIDRM: status={st:#x}");

    // ------------------------------------------------------------ the key
    h.group("keys");

    // Two processes finding the same set by key is the whole point of a key.
    let key = 0x5eab_7777u32 as i32;
    let existing = semget(key, 0, 0);
    if existing >= 0 {
        semctl(existing, 0, IPC_RMID, 0);
    }
    let a = semget(key, 1, 0o600 | IPC_CREAT);
    check!(h, a >= 0, "create by key: {a}");
    semctl(a, 0, SETVAL, 3);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // A child that never saw the id finds it by key, and sees the value
        // the parent set -- so it is one object and not a copy.
        let b = semget(key, 1, 0);
        let v = semctl(b, 0, GETVAL, 0);
        unsafe { libc::_exit(if b == a && v == 3 { 0 } else { 1 }) };
    }
    let mut st = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
    check!(h, libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
        "another process finds the same set by key and sees its value");
    semctl(a, 0, IPC_RMID, 0);
    semctl(id, 0, IPC_RMID, 0);

    std::process::exit(h.finish());
}
