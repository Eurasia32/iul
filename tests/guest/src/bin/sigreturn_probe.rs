//! What `rt_sigreturn` takes for a frame.
//!
//! **A report, not a check** — one line per case, never fails, run here and on a real
//! arm64 kernel and diffed by `tests/integration/probe_diff.sh`.
//!
//! The frame is the program's to change, and a program that calls `rt_sigreturn` with no
//! frame at all has whatever its stack held. Linux looks at it before it goes by it: the
//! chain of records behind the registers, the bits of `pstate`, the alignment of `sp`. A
//! frame that is none is a `SIGSEGV`, and what it says of the registers is not run. Here a
//! record that made no sense ended the chain, and the program went on at whatever `pc` the
//! stack had.
//!
//! Most cases are a handler that changes its own frame and returns. Each is a forked
//! child; what the signal says that it ends with is reported from an alternate stack.

use std::arch::asm;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst};

const PAGE: usize = 4096;
const FPSIMD: u32 = 0x4650_8001;
const ESR: u32 = 0x4553_5201;
const EXTRA: u32 = 0x4558_5401;
/// `struct fpsimd_context`, which is as long as its record.
const FPSIMD_SIZE: usize = 528;
const RESERVED: usize = 4096;

/// The mcontext up to `__reserved`, which is where the records are.
#[repr(C, align(16))]
struct Context {
    fault_address: u64,
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
    _to_sixteen: u64,
    records: [u8; RESERVED],
}

impl Context {
    fn record(&mut self, at: usize, magic: u32, size: u32) {
        self.records[at..at + 4].copy_from_slice(&magic.to_le_bytes());
        self.records[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
    }
    /// What follows the FPSIMD record, which the kernel writes first, and the end.
    fn then(&mut self, magic: u32, size: u32) {
        self.record(FPSIMD_SIZE, magic, size);
        self.record(FPSIMD_SIZE + 16, 0, 0);
    }
}

type Change = fn(&mut Context);

const CHANGES: &[(&str, Change)] = &[
    ("nothing but the FPSIMD record", |c| c.then(0, 0)),
    ("no record", |c| c.record(0, 0, 0)),
    ("an ESR record", |c| c.then(ESR, 16)),
    ("a record nobody knows", |c| c.then(0x1234_5678, 16)),
    ("a record of no bytes", |c| c.then(ESR, 0)),
    ("a record of four bytes", |c| c.then(ESR, 4)),
    ("a record of eight bytes", |c| {
        c.record(FPSIMD_SIZE, ESR, 8);
        c.record(FPSIMD_SIZE + 8, 0, 0);
    }),
    ("a record that goes past the end", |c| c.then(ESR, RESERVED as u32)),
    ("a record of nearly four gigabytes", |c| c.then(ESR, 0xffff_fff0)),
    ("an end that has a size", |c| c.then(0, 16)),
    ("no end", |c| {
        for at in (FPSIMD_SIZE..RESERVED).step_by(16) {
            c.record(at, ESR, 16);
        }
    }),
    ("an FPSIMD record of 16 bytes", |c| {
        c.record(0, FPSIMD, 16);
        c.record(16, 0, 0);
    }),
    ("an FPSIMD record that is 16 bytes too long", |c| {
        c.record(0, FPSIMD, FPSIMD_SIZE as u32 + 16);
        c.record(FPSIMD_SIZE + 16, 0, 0);
    }),
    ("two FPSIMD records", |c| {
        c.record(FPSIMD_SIZE, FPSIMD, FPSIMD_SIZE as u32);
        c.record(2 * FPSIMD_SIZE, 0, 0);
    }),
    ("the FPSIMD record second", |c| {
        c.records.copy_within(0..FPSIMD_SIZE, 16);
        c.record(0, ESR, 16);
        c.record(FPSIMD_SIZE + 16, 0, 0);
    }),
    ("an EXTRA record that points nowhere", |c| {
        c.records[FPSIMD_SIZE..FPSIMD_SIZE + 32].fill(0);
        c.record(FPSIMD_SIZE, EXTRA, 32);
        c.record(FPSIMD_SIZE + 32, 0, 0);
    }),
    ("pstate: EL1", |c| c.pstate |= 0b0101),
    ("pstate: AArch32", |c| c.pstate |= 0b1_0000),
    ("pstate: interrupts masked", |c| c.pstate |= 0x3c0),
    ("pstate: a bit that means nothing", |c| c.pstate |= 1 << 20),
    ("pc between two instructions", |c| c.pc += 2),
    ("pc above the address space", |c| c.pc |= 1 << 52),
];

static CASE: AtomicUsize = AtomicUsize::new(0);
static FRAME: AtomicU64 = AtomicU64::new(0);
static SP: AtomicU64 = AtomicU64::new(0);
static PC: AtomicU64 = AtomicU64::new(0);

/// Print through `write`, which a signal handler may call.
fn say(s: &str) {
    // SAFETY: as many bytes as there are.
    unsafe { libc::write(1, s.as_ptr().cast(), s.len()) };
}

extern "C" fn change(_s: i32, _i: *mut libc::siginfo_t, context: *mut c_void) {
    // SAFETY: the ucontext is this handler's, and its mcontext is at 176 for every program.
    let c = unsafe { &mut *context.cast::<u8>().add(176).cast::<Context>() };
    c.then(0, 0);
    CHANGES[CASE.load(SeqCst)].1(c);
    // The frame begins with the siginfo, 128 bytes before the ucontext.
    FRAME.store(context as u64 - 128, SeqCst);
    SP.store(c.sp, SeqCst);
    PC.store(c.pc, SeqCst);
}

extern "C" fn report(sig: i32, info: *mut libc::siginfo_t, _c: *mut c_void) {
    // SAFETY: the kernel's siginfo.
    let (code, addr) = unsafe { ((*info).si_code, (*info).si_addr() as u64) };
    let name = match sig {
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGBUS => "SIGBUS",
        _ => "SIGILL",
    };
    let code = match (sig, code) {
        (libc::SIGSEGV, 1) => "SEGV_MAPERR",
        (libc::SIGSEGV, 2) => "SEGV_ACCERR",
        (libc::SIGBUS, 1) => "BUS_ADRALN",
        (_, 128) => "SI_KERNEL",
        _ => "another code",
    };
    let at = [(&SP, "sp"), (&FRAME, "the frame"), (&PC, "pc")];
    let at = match at.iter().find(|(v, _)| v.load(SeqCst) == addr) {
        _ if addr == 0 => "0",
        Some((_, name)) => name,
        None => "somewhere else",
    };
    for s in [name, ", ", code, ", at ", at, "\n"] {
        say(s);
    }
    // SAFETY: may be called here.
    unsafe { libc::_exit(0) }
}

/// Run `body` in a child that says how it ends.
fn in_child(what: &str, body: impl Fn()) {
    print!("{what:<46} -> ");
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    // SAFETY: fork in a single-threaded test program; the child ends in `_exit`.
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            let stack = libc::mmap(std::ptr::null_mut(), 16 * PAGE, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
            let alternate = libc::stack_t { ss_sp: stack, ss_flags: 0, ss_size: 16 * PAGE };
            libc::sigaltstack(&alternate, std::ptr::null_mut());
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = report as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            for sig in [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL] {
                libc::sigaction(sig, &sa, std::ptr::null_mut());
            }
            sa.sa_sigaction = change as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO;
            libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
            libc::alarm(10);
            body();
            say("it goes on\n");
            libc::_exit(0);
        }
        let mut status = 0;
        libc::waitpid(pid, &mut status, 0);
        if libc::WIFSIGNALED(status) {
            println!("died of signal {}", libc::WTERMSIG(status));
        }
    }
}

/// `rt_sigreturn` with `sp` at `at`.
fn sigreturn_at(at: u64) {
    FRAME.store(at, SeqCst);
    SP.store(at, SeqCst);
    // SAFETY: the child's stack is not used again, whatever comes of it.
    unsafe { asm!("mov sp, {0}", "mov x8, #139", "svc #0", "brk #0", in(reg) at, options(noreturn)) }
}

/// Where a frame that a program has made goes.
extern "C" fn arrive() -> ! {
    say("it goes there\n");
    // SAFETY: ends the child.
    unsafe { libc::_exit(0) }
}

/// A frame at `at` in the pages at `pages`, as far as it goes: the registers, an FPSIMD
/// record and the end, if there is room for that before the third page.
fn made(pages: u64, at: usize) -> u64 {
    let room = 2 * PAGE - at;
    let mut frame = [0u8; 1136];
    let stack = Box::leak(Box::new([0u64; 512]));
    let mut put = |at: usize, bytes: &[u8]| frame[at..at + bytes.len()].copy_from_slice(bytes);
    const CONTEXT: usize = 128 + 176;
    let sp = stack.as_ptr_range().end as u64 & !15;
    put(CONTEXT + 256, &sp.to_le_bytes());
    put(CONTEXT + 264, &(arrive as *const () as u64).to_le_bytes());
    put(CONTEXT + 288, &FPSIMD.to_le_bytes());
    put(CONTEXT + 292, &(FPSIMD_SIZE as u32).to_le_bytes());
    let len = frame.len().min(room);
    // SAFETY: as much as there is room for.
    unsafe { std::ptr::copy_nonoverlapping(frame.as_ptr(), (pages as usize + at) as *mut u8, len) };
    pages + at as u64
}

fn main() {
    println!("## a handler that changes its frame, and returns");
    for (i, (what, _)) in CHANGES.iter().enumerate() {
        CASE.store(i, SeqCst);
        // SAFETY: raises a signal there is a handler for.
        in_child(what, || unsafe {
            libc::raise(libc::SIGUSR1);
        });
    }

    println!("## a program that calls it");
    let map = |prot: i32| {
        // SAFETY: a mapping of its own, at the size of two frames.
        unsafe { libc::mmap(std::ptr::null_mut(), 4 * PAGE, prot, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) as u64 }
    };
    let (zeroes, none) = (map(libc::PROT_READ | libc::PROT_WRITE), map(libc::PROT_NONE));
    in_child("on a frame of its own", || sigreturn_at(made(zeroes, 0)));
    in_child("on one that ends with its mapping", || {
        // SAFETY: the page behind the first two.
        unsafe { libc::munmap((zeroes + 2 * PAGE as u64) as *mut _, 2 * PAGE) };
        // The records are the last 536 bytes of a frame that is 1128 long.
        sigreturn_at(made(zeroes, 2 * PAGE - 1136));
    });
    in_child("on one whose end is behind its mapping", || {
        // SAFETY: as above.
        unsafe { libc::munmap((zeroes + 2 * PAGE as u64) as *mut _, 2 * PAGE) };
        sigreturn_at(made(zeroes, 2 * PAGE - 1120));
    });
    in_child("on zeroes", || sigreturn_at(zeroes));
    in_child("on zeroes, sp eight bytes off", || sigreturn_at(zeroes + 8));
    in_child("on a page that cannot be read", || sigreturn_at(none));
    // SAFETY: the page is this program's.
    unsafe { libc::munmap(none as *mut _, 4 * PAGE) };
    in_child("on nothing", || sigreturn_at(none));
    // SAFETY: the last two pages of the mapping.
    unsafe { libc::munmap((zeroes + 2 * PAGE as u64) as *mut _, 2 * PAGE) };
    in_child("on a frame of which half is there", || sigreturn_at(zeroes + PAGE as u64));
}
