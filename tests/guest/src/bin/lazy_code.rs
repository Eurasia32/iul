//! Code that is not there until it is run: a program that maps the page, or lets it be
//! read, from its `SIGSEGV` handler and goes back to the instruction.
//!
//! The interpreter compiled the *fault*, and found it again when there was code to run:
//!
//! - `unmapped`: nothing is mapped where the branch goes. The page is mapped, written and
//!   made executable by the handler, none of which asked for the blocks of a page that
//!   nothing had been compiled from.
//! - `prot-none`: there is code, on a page that may not be read. `mprotect` throws no
//!   blocks away, because it does not change what a page says.
//! - `runs-on`: the code before it runs into the page. The fault was the end of a block of
//!   the page before, which did not change at all: the first call was right, for it came
//!   back from the handler to the second page, and the next one faulted.
//!
//! - `reserved`: the code runs into a page of a reservation that nothing has touched, which
//!   is mapped by being read. The compiler read it while it held the lock on the blocks, and
//!   mapping it waits for every other thread that is running, any of which may be waiting
//!   for that lock: the program stopped for good.
//!
//! The handler has no `IC IVAU` to do. Linux makes the caches agree when it maps a page
//! that may be executed.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use guest_tests::{Harness, check};
use libc::{MAP_ANONYMOUS, MAP_FIXED, MAP_NORESERVE, MAP_PRIVATE, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE};

const PAGE: usize = 4096;
const NOP: u32 = 0xd503_201f;

/// `mov w0, #imm; ret`.
fn returns(imm: u16) -> [u32; 2] {
    [0x5280_0000 | ((imm as u32) << 5), 0xd65f_03c0]
}

/// The page to be made, what is to be in it, and how often that was asked for.
static AT: AtomicUsize = AtomicUsize::new(0);
static VALUE: AtomicI32 = AtomicI32::new(0);
static FAULTS: AtomicI32 = AtomicI32::new(0);

fn map(at: usize, prot: i32) {
    // SAFETY: a page of the range the test reserved.
    let p = unsafe { libc::mmap(at as *mut _, PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) };
    assert_eq!(p as usize, at);
}

fn protect(at: usize, prot: i32) {
    // SAFETY: as above.
    assert_eq!(unsafe { libc::mprotect(at as *mut _, PAGE, prot) }, 0);
}

/// A page with `code` at `offset`, that may be executed and not written.
fn code_page(at: usize, offset: usize, code: &[u32]) {
    map(at, PROT_READ | PROT_WRITE);
    // SAFETY: just mapped, and `code` ends in the page.
    unsafe { std::ptr::copy_nonoverlapping(code.as_ptr(), (at + offset) as *mut u32, code.len()) };
    protect(at, PROT_READ | PROT_EXEC);
}

/// A signal that keeps coming ends the child, or it would for ever.
fn asked(info: *mut libc::siginfo_t) -> usize {
    let at = AT.load(SeqCst);
    // SAFETY: the kernel's siginfo; `_exit` may be called here.
    unsafe {
        if FAULTS.fetch_add(1, SeqCst) >= 3 {
            libc::_exit(100);
        }
        if (*info).si_addr() as usize & !(PAGE - 1) != at {
            libc::_exit(101);
        }
    }
    at
}

extern "C" fn map_it(_s: i32, info: *mut libc::siginfo_t, _c: *mut libc::c_void) {
    code_page(asked(info), 0, &returns(VALUE.load(SeqCst) as u16));
}

extern "C" fn let_it_be_read(_s: i32, info: *mut libc::siginfo_t, _c: *mut libc::c_void) {
    protect(asked(info), PROT_READ | PROT_EXEC);
}

fn call(at: usize) -> i32 {
    // SAFETY: two instructions that return, there or put there by the handler.
    unsafe { std::mem::transmute::<usize, extern "C" fn() -> i32>(at)() }
}

/// What `f` answers for two pages nothing is mapped at, in a child with `handler`.
fn in_child(handler: extern "C" fn(i32, *mut libc::siginfo_t, *mut libc::c_void), f: fn(usize) -> i32) -> i32 {
    // SAFETY: fork in a single-threaded test program; the child ends in `_exit`.
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handler as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO;
            libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGILL, &sa, std::ptr::null_mut());
            let p = libc::mmap(std::ptr::null_mut(), 2 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            libc::munmap(p, 2 * PAGE);
            libc::_exit(f(p as usize));
        }
        let mut status = 0;
        let start = Instant::now();
        while libc::waitpid(pid, &mut status, libc::WNOHANG) == 0 {
            if start.elapsed() > Duration::from_secs(60) {
                libc::kill(pid, libc::SIGKILL);
                return 102;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { -libc::WTERMSIG(status) }
    }
}

/// 0, or which step went wrong.
fn answer(steps: &[(i32, i32)]) -> i32 {
    steps.iter().position(|(got, want)| got != want).map_or(0, |i| i as i32 + 1)
}

fn unmapped(at: usize) -> i32 {
    AT.store(at, SeqCst);
    VALUE.store(7, SeqCst);
    let first = call(at);
    let faults = FAULTS.load(SeqCst);
    // Again, with something else there.
    // SAFETY: the page is this test's.
    unsafe { libc::munmap(at as *mut _, PAGE) };
    VALUE.store(8, SeqCst);
    let second = call(at);
    answer(&[(first, 7), (faults, 1), (second, 8), (FAULTS.load(SeqCst), 2)])
}

fn prot_none(at: usize) -> i32 {
    AT.store(at, SeqCst);
    code_page(at, 0, &returns(9));
    protect(at, PROT_NONE);
    let first = call(at);
    let faults = FAULTS.load(SeqCst);
    let second = call(at);
    answer(&[(first, 9), (faults, 1), (second, 9), (FAULTS.load(SeqCst), 1)])
}

fn runs_on(at: usize) -> i32 {
    let entry = PAGE - 8;
    AT.store(at + PAGE, SeqCst);
    VALUE.store(10, SeqCst);
    code_page(at, entry, &[NOP, NOP]);
    let first = call(at + entry);
    let faults = FAULTS.load(SeqCst);
    let second = call(at + entry);
    let after = FAULTS.load(SeqCst);
    // And with other code on the second page, and none.
    code_page(at + PAGE, 0, &returns(11));
    let third = call(at + entry);
    // SAFETY: the page is this test's.
    unsafe { libc::munmap((at + PAGE) as *mut _, PAGE) };
    VALUE.store(12, SeqCst);
    let fourth = call(at + entry);
    answer(&[(first, 10), (faults, 1), (second, 10), (after, 1), (third, 11), (fourth, 12), (FAULTS.load(SeqCst), 2)])
}

/// The zeroes of the page that was mapped are no instruction, and the call is over.
extern "C" fn return_from_it(_s: i32, _info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // SAFETY: the kernel's, of this signal.
    let m = unsafe { &mut (*context.cast::<libc::ucontext_t>()).uc_mcontext };
    if m.pc as usize != AT.load(SeqCst) {
        // SAFETY: may be called here.
        unsafe { libc::_exit(103) };
    }
    (m.pc, m.regs[0]) = (m.regs[30], 42);
}

/// Write `code` at `at`, as a JIT does.
fn publish(at: usize, code: &[u32]) {
    // SAFETY: a page that may be written and executed.
    unsafe {
        std::ptr::copy_nonoverlapping(code.as_ptr(), at as *mut u32, code.len());
        std::arch::asm!("dc cvau, {p}", "dsb ish", "ic ivau, {p}", "dsb ish", "isb", p = in(reg) at);
    }
}

fn reserved(_: usize) -> i32 {
    const RWX: i32 = PROT_READ | PROT_WRITE | PROT_EXEC;
    static OVER: AtomicBool = AtomicBool::new(false);
    // Large enough for nothing of it to be mapped before it is touched.
    // SAFETY: a mapping of its own.
    let at = unsafe { libc::mmap(std::ptr::null_mut(), 512 << 20, RWX, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0) };
    assert_ne!(at, libc::MAP_FAILED);
    let at = at as usize;
    let others: Vec<_> = (0..3u16)
        .map(|i| {
            std::thread::spawn(move || {
                let mine = at + (400 << 20) + i as usize * PAGE;
                let mut right = true;
                while !OVER.load(SeqCst) {
                    publish(mine, &returns(i));
                    right &= call(mine) == i as i32;
                }
                right
            })
        })
        .collect();
    let mut wrong = 0;
    for i in 0..500 {
        let entry = at + 2 * i * PAGE + PAGE - 8;
        AT.store(entry + 8, SeqCst);
        publish(entry, &[NOP, NOP]);
        wrong += (call(entry) != 42) as i32;
    }
    OVER.store(true, SeqCst);
    answer(&[(wrong, 0), (others.into_iter().map(|t| t.join().unwrap() as i32).sum(), 3)])
}

fn main() {
    let mut t = Harness::new();
    let cases: [(&str, extern "C" fn(i32, *mut libc::siginfo_t, *mut libc::c_void), fn(usize) -> i32); 4] = [
        ("unmapped", map_it, unmapped),
        ("prot-none", let_it_be_read, prot_none),
        ("runs-on", map_it, runs_on),
        ("reserved", return_from_it, reserved),
    ];
    for (name, handler, case) in cases {
        t.group(name);
        let r = in_child(handler, case);
        check!(t, r == 0, "answered {r}: the step that went wrong, 100 for a fault that keeps coming, 102 for no end, or minus a signal");
    }
    std::process::exit(t.finish());
}
