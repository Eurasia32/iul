//! A clone the host has no thread for is `EAGAIN`, and leaves nothing behind.
//!
//! Every guest thread is a host thread and a process may have only so many of
//! those: 4096 on a Mac, fewer on a phone. Nothing a guest is refused by comes
//! first -- `RLIMIT_NPROC` starts at 32768 and does not bind root -- so a
//! runaway script reaches the host's limit, and reaching it aborted the
//! emulator, with every other session in it.
//!
//! The limit is reached here for real, with threads of the test's own. A
//! binary of its own, because `become_first_process` is process-wide and so is
//! running out of threads.

use asbestos_gadgets as _;
use iul as _;

use std::ffi::CString;
use std::sync::{Arc, Condvar, Mutex};

use guest_errno::Errno;
use taskview::ffi;

const SIGCHLD: u32 = 17;
const CLONE_VM: u32 = 0x100;
const CLONE_PIDFD: u32 = 0x1000;
const CLONE_VFORK: u32 = 0x4000;
/// What `pthread_create` passes, less the TLS a thread that never runs has no
/// use for.
const PTHREAD: u32 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x4_0000 | 0x10_0000 | 0x20_0000;

/// Everything a clone adds to. Compared whole, so a new entry left behind
/// anywhere in it is a failure that says where.
#[derive(Debug, PartialEq)]
struct Kernel {
    /// Tasks, groups and stale entries in the process tree.
    tree: (u64, u64, u64),
    pids: usize,
    children: u32,
    threads: u32,
    host_threads: usize,
    host_mappings: usize,
    groups: usize,
    descriptor_tables: usize,
    descriptions: i64,
    pidfds: i64,
    descriptors: Vec<i32>,
}

fn kernel() -> Kernel {
    let pids = kernel_pids::PidsGuard::take();
    let me = pids.me().unwrap();
    let group = me.group().unwrap();
    let (tree, count, children, threads) =
        (proctree::counts(), pids.task_count(), proctree::children_len(me.raw()), group.thread_count());
    drop(pids);
    Kernel {
        tree,
        pids: count,
        children,
        threads,
        host_threads: taskview::with_current_group(|g| g.hosts.live()).unwrap(),
        host_mappings: pagetable::mapping_live_count(),
        groups: kernel_tgroup::tgroup_live_count(),
        descriptor_tables: fdtable::table_live_count(),
        descriptions: fs_fdobj::fd_live_count(),
        pidfds: kernel_pidfd::pidfd_live_count(),
        descriptors: (0..64).filter(|&n| fs_fdobj::f_get(n).is_some()).collect(),
    }
}

/// Host threads that do nothing, until the host will not make another.
struct Crowd {
    threads: Vec<std::thread::JoinHandle<()>>,
    gate: Arc<(Mutex<bool>, Condvar)>,
}

impl Crowd {
    fn fill() -> Crowd {
        let mut crowd = Crowd { threads: Vec::new(), gate: Arc::default() };
        loop {
            let gate = Arc::clone(&crowd.gate);
            let wait = move || {
                let mut open = gate.0.lock().unwrap();
                while !*open {
                    open = gate.1.wait(open).unwrap();
                }
            };
            match std::thread::Builder::new().stack_size(64 << 10).spawn(wait) {
                Ok(t) => crowd.threads.push(t),
                Err(_) => return crowd,
            }
            assert!(crowd.threads.len() < 100_000, "this host has no limit to reach");
        }
    }
}

impl Drop for Crowd {
    fn drop(&mut self) {
        *self.gate.0.lock().unwrap() = true;
        self.gate.1.notify_all();
        self.threads.drain(..).for_each(|t| t.join().unwrap());
    }
}

#[test]
fn a_clone_with_no_host_thread_is_eagain_and_leaves_nothing() {
    let root = std::env::temp_dir().join(format!("iul-no-host-thread-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let source = CString::new(root.to_str().unwrap()).unwrap();
    // SAFETY: `realfs` is a static table and `source` a NUL-terminated path.
    assert_eq!(unsafe { kernel_boot::mount_root(&realfs::realfs, source.as_ptr()) }, 0);
    assert_eq!(kernel_boot::become_first_process(), 0);
    let rw = ffi::P_READ | ffi::P_WRITE;
    let page = mmapcalls::sys_mmap64(0, 4096, rw, ffi::MMAP_PRIVATE | ffi::MMAP_ANONYMOUS, -1, 0).unwrap() as u64;

    let before = kernel();
    let crowd = Crowd::fill();
    println!("{} threads of the test's own", crowd.threads.len());
    let fork = |flags: u32| forkcalls::sys_clone(flags, 0, page, 0, page);
    for (name, flags) in [
        ("fork", SIGCHLD),
        ("fork with a pidfd", SIGCHLD | CLONE_PIDFD),
        ("vfork", SIGCHLD | CLONE_VM | CLONE_VFORK),
        ("vfork with a pidfd", SIGCHLD | CLONE_VM | CLONE_VFORK | CLONE_PIDFD),
        ("a thread", PTHREAD),
        ("a thread with a pidfd", PTHREAD & !0x10_0000 | CLONE_PIDFD),
    ] {
        assert_eq!(fork(flags), Err(Errno::EAGAIN), "{name}");
        assert_eq!(kernel(), before, "{name}: what it left behind");
        // A syscall's references, which the dispatcher drains as it returns.
        fs_fdobj::syscall_refs_drain();
    }

    // `struct clone_args`: flags, then exit_signal at 32; VER0 is 64 bytes.
    let mut args = [0u8; 64];
    args[32] = SIGCHLD as u8;
    assert_eq!(usercopy::usermem::write_current(page + 64, &args), 0);
    assert_eq!(forkcalls::sys_clone3(page + 64, 64), Err(Errno::EAGAIN), "clone3");
    assert_eq!(kernel(), before, "clone3: what it left behind");

    // An embedder's session, which `task_start` cannot answer an error for:
    // the process ends as if killed, and the exit hook and its parent hear it.
    exitcalls::set_exit_hook(exited);
    let init = taskview::current();
    assert_eq!(kernel_boot::become_new_init_child(), 0);
    let pid = taskview::current_pid();
    // SAFETY: the task just made, bound to this thread and never started.
    unsafe { taskcalls::task_start(taskview::current()) };
    assert_eq!(*EXITED.lock().unwrap(), [(pid, 9)], "the exit hook, before task_start returned");
    assert!(taskview::current().is_null(), "this thread is not the dead process");
    // SAFETY: init, which has been here all along.
    unsafe { taskview::bind_current(init) };
    let status = page + 128;
    assert_eq!(waitcalls::sys_wait4(pid, status, 0, 0), Ok(pid));
    let mut word = [0u8; 4];
    assert_eq!(usercopy::usermem::read_current(status, &mut word), 0);
    assert_eq!(i32::from_le_bytes(word), 9, "killed by SIGKILL");
    fs_fdobj::syscall_refs_drain();
    assert_eq!(kernel(), before, "a session that never ran: what it left behind");

    drop(crowd);
    let _ = std::fs::remove_dir_all(&root);
}

/// What the exit hook was told: each pid and status.
static EXITED: Mutex<Vec<(i32, i32)>> = Mutex::new(Vec::new());

extern "C" fn exited(pid: i32, status: i32) {
    EXITED.lock().unwrap().push((pid, status));
}
