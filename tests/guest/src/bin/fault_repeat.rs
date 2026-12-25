//! A fault the guest recovers from may repeat for ever, and one it has
//! declined to hear about ends it.
//!
//! The fault handler counted identical consecutive faults on a thread and
//! ended the process with 139 at the 257th. Nothing reset the count, so a
//! program whose handler recovers every time -- a Go server that `recover()`s
//! the same nil dereference per request, a JVM's implicit null check -- was
//! killed for it. A real kernel does not count.
//!
//! The count also stood in for something Linux does have: a synchronous fault
//! whose signal is blocked or ignored puts the disposition back to the default
//! and unblocks it (`force_sig_fault`), so the process dies at the first one.
//! `brk` had neither, and with `SIGTRAP` ignored it ran the same instruction
//! for ever.
//!
//! Every expected value here was measured on Linux 7.4.

use guest_tests::{Harness, check};
use std::arch::asm;
use std::sync::atomic::{AtomicU32, Ordering};

static HANDLED: AtomicU32 = AtomicU32::new(0);

/// Steps over the faulting instruction.
extern "C" fn skip(_sig: i32, _info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    HANDLED.fetch_add(1, Ordering::Relaxed);
    unsafe { (*ctx.cast::<libc::ucontext_t>()).uc_mcontext.pc += 4 };
}

extern "C" fn exit_9(_sig: i32) {
    unsafe { libc::_exit(9) };
}

fn install(sig: i32, handler: usize, flags: i32) {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler;
        sa.sa_flags = flags;
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

fn block(sig: i32) {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}

#[inline(never)]
fn load(addr: usize) {
    unsafe { asm!("ldr {v}, [{a}]", a = in(reg) addr, v = out(reg) _) };
}

fn breakpoint() {
    unsafe { asm!("brk #0") };
}

fn trigger_bus() {
    unsafe {
        let fd = libc::memfd_create(c"bus".as_ptr(), 0);
        if fd >= 0 {
            let p = libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_SHARED, fd, 0);
            if p != libc::MAP_FAILED {
                load(p as usize);
            }
        }
    }
}

fn trigger_seccomp_trap() {
    #[repr(C)]
    struct Insn {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct Fprog {
        len: u16,
        filter: *const Insn,
    }
    // Trap getppid (173 on aarch64) with SECCOMP_RET_TRAP (0x0003_0000).
    let prog = [
        Insn { code: 0x20, jt: 0, jf: 0, k: 0 },
        Insn { code: 0x15, jt: 0, jf: 1, k: 173 },
        Insn { code: 0x06, jt: 0, jf: 0, k: 0x0003_0000 },
        Insn { code: 0x06, jt: 0, jf: 0, k: 0x7fff_0000 },
    ];
    let fp = Fprog { len: prog.len() as u16, filter: prog.as_ptr() };
    unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        libc::prctl(libc::PR_SET_SECCOMP, 2, &fp as *const Fprog, 0, 0);
        libc::getppid();
    }
}

/// Runs `f` in a child and answers `(exit status, signal)`, -1 or 0 for the
/// one that does not apply. A child still going after five seconds is ended
/// with `SIGALRM`, so a loop is an answer rather than a hang.
fn child(f: impl FnOnce()) -> (i32, i32) {
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        install(libc::SIGALRM, libc::SIG_DFL, 0);
        unsafe { libc::alarm(5) };
        f();
        unsafe { libc::_exit(0) };
    }
    let mut st = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut st, 0) };
        if r == pid {
            break;
        }
        if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        panic!("waitpid({pid}) returned {r}");
    }
    if libc::WIFSIGNALED(st) { (-1, libc::WTERMSIG(st)) } else { (libc::WEXITSTATUS(st), 0) }
}

fn main() {
    let mut h = Harness::new();

    h.group("recovered-every-time");
    let hole = unsafe {
        libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_NONE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
    } as usize;
    for (name, at) in [("a PROT_NONE page", hole), ("a null pointer", 8)] {
        let (status, sig) = child(|| {
            install(libc::SIGSEGV, skip as *const () as usize, libc::SA_SIGINFO);
            for _ in 0..2000 {
                load(at);
            }
            let n = HANDLED.load(Ordering::Relaxed);
            unsafe { libc::_exit(if n == 2000 { 0 } else { 1 }) };
        });
        check!(h, (status, sig) == (0, 0), "2000 loads from {name}, each recovered: status={status} sig={sig}");
    }

    h.group("a-fault-cannot-be-declined");
    let ignore = libc::SIG_IGN;
    let cases: [(&str, i32, &dyn Fn(), &dyn Fn()); 11] = [
        ("SIGSEGV ignored", libc::SIGSEGV, &|| install(libc::SIGSEGV, ignore, 0), &|| load(8)),
        ("SIGSEGV blocked", libc::SIGSEGV, &|| block(libc::SIGSEGV), &|| load(8)),
        (
            "SIGSEGV handled but blocked",
            libc::SIGSEGV,
            &|| {
                install(libc::SIGSEGV, exit_9 as *const () as usize, 0);
                block(libc::SIGSEGV);
            },
            &|| load(8),
        ),
        ("brk with SIGTRAP ignored", libc::SIGTRAP, &|| install(libc::SIGTRAP, ignore, 0), &breakpoint),
        ("brk with SIGTRAP blocked", libc::SIGTRAP, &|| block(libc::SIGTRAP), &breakpoint),
        (
            "udf with SIGILL ignored",
            libc::SIGILL,
            &|| install(libc::SIGILL, ignore, 0),
            &|| unsafe { asm!(".inst 0x00000000") },
        ),
        (
            "udf with SIGILL blocked",
            libc::SIGILL,
            &|| block(libc::SIGILL),
            &|| unsafe { asm!(".inst 0x00000000") },
        ),
        ("SIGBUS ignored", libc::SIGBUS, &|| install(libc::SIGBUS, ignore, 0), &trigger_bus),
        ("SIGBUS blocked", libc::SIGBUS, &|| block(libc::SIGBUS), &trigger_bus),
        ("SECCOMP_RET_TRAP with SIGSYS ignored", libc::SIGSYS, &|| install(libc::SIGSYS, ignore, 0), &trigger_seccomp_trap),
        ("SECCOMP_RET_TRAP with SIGSYS blocked", libc::SIGSYS, &|| block(libc::SIGSYS), &trigger_seccomp_trap),
    ];
    for (name, want, prepare, fault) in cases {
        let (status, sig) = child(|| {
            prepare();
            fault();
        });
        check!(h, sig == want, "{name} ends the process with {want}: status={status} sig={sig}");
    }

    std::process::exit(h.finish());
}
