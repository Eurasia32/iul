//! Running a registered guest binary as native host code instead of emulating
//! it.
//!
//! Two shapes, and the difference runs through the whole file:
//!
//! - **`posix_spawn`** (macOS only): a real host process, with a real host pid.
//!   Guest paths are redirected transparently by `libfakefs_redirect.dylib`,
//!   injected through `DYLD_INSERT_LIBRARIES`, so nothing rewrites `argv`.
//! - **An in-process handler** (macOS and iOS): a function this binary was
//!   linked with, called on the guest thread. There is no host pid, so paths
//!   *are* rewritten in `argv`, and a signal that should stop it has to reach
//!   an abort callback rather than a process.
//!
//! Both end in `do_exit`: an offloaded `execve` replaces the program, so the
//! guest task's whole remaining life is the native run.
//!
//! # Which host path a guest path is
//!
//! `paths.rs` is the one answer: what the guest's own `open` would come to, and
//! where the filesystem that has it keeps it. A native program that is told
//! anything else reads and writes the wrong files while the guest sees a
//! filesystem that has diverged from itself, or files that are not the guest's.
//! Where there is no answer -- a file on a tmpfs has no host path -- the program
//! is emulated, if the guest has one of that name.
//!
//! The C did this with `char[PATH_MAX]` buffers and a `snprintf` whose
//! truncation it checked in three of the five places. A truncated path is not a
//! shorter answer, it is a **different** one that usually exists — the prefix
//! of a path names a directory — so `scan_dir_for_new_files` would have
//! registered a guest path as pointing at a host file it does not name. A
//! `PathBuf` cannot truncate.

use std::ffi::{CStr, CString, OsStr, c_char, c_int};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

// The shared Rust types and constants are re-exported by kernel-taskview.
use taskview::ffi;

use guest_errno::c_int_::{EINTR, ENOEXEC};

use logline::printk;
mod registration;
use registration::register_new_files;
mod cwd;
mod paths;
mod pipes;
use pipes::{host_thread, outputs};
mod signals;
use signals::arm_signal_forwarding;
#[cfg(target_os = "macos")]
mod slices;
#[cfg(target_os = "macos")]
mod spawn_support;
#[cfg(target_os = "macos")]
use spawn_support::build_native_env;
#[cfg(target_os = "macos")]
mod spawn;
#[cfg(target_os = "macos")]
use spawn::exec_posix_spawn;

// ---------------------------------------------------------------------------
// Registration — the two entry points an embedder calls
// ---------------------------------------------------------------------------

/// The redirect dylib, resolved once from this binary's own directory.
///
/// That is the one thing the registry cannot do for itself, which is why
/// registration goes through here rather than straight to
/// `crates/kernel/offloadreg`.
#[cfg(target_os = "macos")]
fn dylib_path() -> Option<&'static Path> {
    use std::sync::OnceLock;
    static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
    PATH.get_or_init(|| {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.canonicalize().ok()?.parent()?.to_path_buf();
        let lib = dir.join("libfakefs_redirect.dylib");
        if lib.exists() {
            Some(lib)
        } else {
            eprintln!(
                "native_offload: warning: {} not found, path redirection disabled",
                lib.display()
            );
            None
        }
    })
    .as_deref()
}

/// # Safety
/// `iul.h`'s contract: `spec` is null or a NUL-terminated `name` or `name=path`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn native_offload_add(spec: *const c_char) -> c_int {
    if spec.is_null() {
        return -1;
    }
    // SAFETY: the caller's contract, and not null.
    add(unsafe { std::ffi::CStr::from_ptr(spec) })
}

/// [`native_offload_add`] for a Rust caller.
pub fn add(spec: &std::ffi::CStr) -> c_int {
    arm_signal_forwarding();
    #[cfg(target_os = "macos")]
    {
        // Resolved on the first registration, before anything can be spawned.
        let _ = dylib_path();
        offloadreg::offload_add(spec)
    }
    #[cfg(target_os = "ios")]
    {
        let _ = spec;
        eprintln!("native_offload: posix_spawn not available on this platform");
        -1
    }
}

/// # Safety
/// `guest_name` is null or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn native_offload_add_handler(
    guest_name: *const c_char,
    handler: Option<offloadreg::HandlerFn>,
) -> c_int {
    let (false, Some(handler)) = (guest_name.is_null(), handler) else {
        return -1;
    };
    arm_signal_forwarding();
    // SAFETY: the caller's contract, and not null.
    offloadreg::offload_add_handler(unsafe { std::ffi::CStr::from_ptr(guest_name) }, handler)
}

/// # Safety
/// As [`native_offload_add_handler`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn native_offload_set_abort_handler(
    guest_name: *const c_char,
    abort_fn: Option<offloadreg::AbortFn>,
) -> c_int {
    if guest_name.is_null() {
        return -1;
    }
    // SAFETY: the caller's contract, and not null.
    offloadreg::offload_set_abort_handler(unsafe { std::ffi::CStr::from_ptr(guest_name) }, abort_fn)
}

/// The host binary an `execve` of this path should run, `[builtin]` for an
/// in-process handler, or `None`.
pub fn native_offload_lookup(guest_path: &std::ffi::CStr) -> Option<&'static std::ffi::CStr> {
    offloadreg::offload_lookup(guest_path)
}

// ---------------------------------------------------------------------------
// What an offloaded execve does to the task
// ---------------------------------------------------------------------------

/// The `execve` has succeeded: end what this process was, as one that is
/// emulated does. `Err` is the status of a process that was killed first, or
/// whose other thread's `execve` is the one that succeeds.
///
/// Until 2026-12-26 the program ran beside the threads of the one it replaced,
/// and with a thread in its place the process went on when it had ended: the
/// parent waited for ever. A descriptor table shared with another process was
/// the one the close-on-exec pass closed in.
fn begin_new_exec(guest_file: &[u8]) -> Result<(), c_int> {
    let old_tid = exitcalls::de_thread()?;
    // No table for it: what an emulated exec does past the point of no return.
    fdcalls::unshare_files().map_err(|_| ffi::SIGSEGV_ as c_int)?;
    // The robust list, the PI futexes and the `set_tid_address` word, while the
    // address space they are in is still this one. As if another process shared
    // it, which nothing here has to know: with none, nobody sees the word.
    futexcalls::futex_exec_release(old_tid, true);
    apply_exec_semantics(guest_file);
    Ok(())
}

/// The status of this process, if it has been killed.
///
/// Whoever kills it looks for what it runs with `pids_lock` held. So asked once
/// that is published, either they find it or this finds them.
fn killed() -> Option<c_int> {
    let _pids = kernel_pids::PidsGuard::take();
    dying()
}

/// The status this process has been given, or will have as soon as this thread
/// looks at its signals, which it does not in a native program: a SIGQUIT is left
/// for the thread that dumps the core. Until 2026-12-26 one that came before the
/// program was running was not seen at all, and it ran to its end.
fn dying() -> Option<c_int> {
    let given = taskview::current_must_leave().map(|status| status as c_int);
    given.or_else(|| {
        // Whose tracer has it first.
        if taskview::with_current_ptrace(|p| p.is_traced()) == Some(true) {
            return None;
        }
        taskview::with_current_queue(|queue| queue.fatal()).flatten()
    })
}

/// The parts of `execve` that still apply when the program runs natively.
///
/// The thread name was `strncpy(current->comm, base, sizeof(current->comm))` —
/// the whole array, so a sixteen-character basename left no terminator and
/// every `printk("%s")` of a thread name read past it. `do_execve` had the same
/// line and was fixed; this one was missed, which is the argument for the name
/// having a type instead of being a `char` array anyone may write.
fn apply_exec_semantics(guest_file: &[u8]) {
    let base = match guest_file.iter().rposition(|&b| b == b'/') {
        Some(i) => &guest_file[i + 1..],
        None => guest_file,
    };
    taskview::with_current_attr(|a| a.set_comm(base));
    taskcalls::update_thread_name();

    taskview::with_current_task(|t| t.did_exec.set(true));
    taskcalls::vfork_notify_current();
    taskview::with_current_fdtable(|table| table.exec_close());

    // The same rules as an ordinary execve; see crates/kernel/execcalls.
    // `current_sighand()` rather than the field, for the reason that
    // accessor gives, and the null test is `sighand_on_exec`'s own now --
    // it was here and not at the other call site, which is how a guard
    // ends up covering one of two callers.
    taskview::with_current_queue(|queue| queue.on_exec());
    taskview::with_current_group(|g| {
        if let Some(timers) = g.posix_timers.as_deref() {
            timers.clear();
        }
    });
}

/// The three standard descriptors, each retained.
struct Stdio {
    stdin: Option<fs_fdobj::Owned>,
    stdout: Option<fs_fdobj::Owned>,
    stderr: Option<fs_fdobj::Owned>,
}

impl Stdio {
    fn take() -> Stdio {
        let get = |n| {
            taskview::with_current_fdtable(|table| {
                // Descriptors marked FD_CLOEXEC close across execve and must not
                // be retained for the native program or forwarding threads.
                if table.cloexec(n).unwrap_or(false) {
                    return None;
                }
                table.lookup_retain(n)
            })
            .flatten()
        };
        Stdio {
            stdin: get(0),
            stdout: get(1),
            stderr: get(2),
        }
    }

    /// The host descriptor behind stdin if opened for reading (not O_PATH / O_WRONLY).
    fn stdin_host(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        let fd = self.stdin.as_ref()?;
        let flags = fd.flags();
        if flags & ffi::O_PATH_ != 0 || flags & ffi::O_ACCMODE_ == ffi::O_WRONLY_ {
            return None;
        }
        fd.host()
    }

    /// The host descriptor behind stdin, or -1 for one with none (a guest pipe,
    /// pty, O_PATH, or write-only descriptor), which the callers read as
    /// "nothing to give the child".
    fn stdin_real_fd(&self) -> c_int {
        self.stdin_host().map_or(-1, |h| std::os::fd::AsRawFd::as_raw_fd(&h))
    }
}

// ---------------------------------------------------------------------------
// The in-process handler
// ---------------------------------------------------------------------------

/// Call a handler on this thread, with its output forwarded and its paths
/// translated. It ends in `do_exit`, and comes back only with an errno, from
/// before anything the guest can see has happened.
fn exec_handler(
    handler: offloadreg::HandlerFn,
    entry: &'static offloadreg::Entry,
    guest_file: &[u8],
    argv: &[Vec<u8>],
) -> c_int {
    let name = String::from_utf8_lossy(guest_file);
    let not_on_the_host = |what: &str| {
        printk(&format!("native_offload: [builtin] {name}: {what} is no file or directory of the host's"));
        ENOEXEC
    };
    // Unlike the spawn path, which redirects through DYLD interpose, an
    // in-process handler needs explicit translation: it calls the host's own
    // `open`.
    let mut translated = Vec::with_capacity(argv.len());
    for (i, arg) in argv.iter().enumerate() {
        // The first is what it was called, which it does not open and may go by: a program
        // of many names has each as a link to it.
        let Some(given) = (if i == 0 { Some(arg.clone()) } else { paths::argument(arg) }) else {
            return not_on_the_host(&String::from_utf8_lossy(arg));
        };
        translated.push(CString::new(given).unwrap_or_default());
    }
    let Some(pwd) = paths::host_pwd() else {
        return not_on_the_host("the working directory");
    };
    let cwd = match cwd::Cwd::take(pwd.host().expect("a directory of the host's")) {
        Ok(Some(cwd)) => cwd,
        // Killed, which it finds on its way back to the guest.
        Ok(None) => return EINTR,
        Err(e) => return not_on_the_host(&format!("the working directory ({e})")),
    };
    drop(pwd);
    let mut ptrs: Vec<*mut c_char> = translated
        .iter()
        .map(|s| s.as_ptr() as *mut c_char)
        .collect();
    ptrs.push(std::ptr::null_mut());

    printk(&format!("native_offload: [builtin] {name} (pid {})", taskview::current_pid()));

    let stdio = Stdio::take();
    let handler_stdin = stdio.stdin_real_fd();
    // The forwarding threads write through the guest's fd_ops, so the output
    // reaches a tty driver rather than a host descriptor. Before the exec is
    // one, since the host may refuse either of them.
    let (out, err) = match outputs(&stdio, host_thread) {
        Ok(both) => both,
        Err(e) => return e,
    };
    let (out_wr, out_ended) = out.unzip();
    let (err_wr, err_ended) = err.unzip();

    let mut ran = false;
    let status = begin_new_exec(guest_file).map_or_else(|status| status, |()| {
        // Publish which offload this task is running, so a signal can find the
        // abort callback while the handler is in flight, and only then. The
        // entry is leaked by the registry, which outlives every task.
        let _offload = taskview::enter_native_offload(entry);
        if let Some(status) = killed() {
            return status;
        }
        ran = true;
        let ret = handler(
            argv.len() as c_int,
            ptrs.as_mut_ptr(),
            handler_stdin,
            out_wr.as_ref().map_or(-1, |wr| wr.as_raw_fd()),
            err_wr.as_ref().map_or(-1, |wr| wr.as_raw_fd()),
        );
        printk(&format!("native_offload: [builtin] {name} exited with code {ret}"));
        // The part of it `exit` keeps.
        (ret & 0xff) << 8
    });
    drop(cwd);

    // The write ends, so the forwarding threads see EOF.
    drop((out_wr, err_wr));
    for ended in [out_ended, err_ended].into_iter().flatten() {
        ended.wait(|| dying().is_some());
    }
    // Killed while what it wrote was on its way, which is while it runs to everybody else.
    let status = dying().unwrap_or(status);
    drop(stdio);

    if ran {
        register_new_files(argv);
    }
    exit_with(status)
}

/// `do_exit`, which never returns.
///
/// It used to end in an `unreachable!` because the declaration bindgen made
/// from `kernel/calls.h` could not carry C's `noreturn`, so the promise had to
/// be restated here. Calling the Rust function directly carries `-> !`, and the
/// compiler now reports the `unreachable!` as unreachable.
fn exit_with(code: c_int) -> ! {
    unsafe { exitcalls::do_exit(code) }
}

// ---------------------------------------------------------------------------
// The dispatcher
// ---------------------------------------------------------------------------

/// Run `guest_file` natively. Does not return on success — the task's life is
/// the native run, and it ends in `do_exit`. `ENOEXEC` means the caller should
/// fall back to emulating it, and any other errno is the `execve`'s own answer.
///
/// Called on a guest thread, from `crates/kernel/execcalls`. `argv` and `envp`
/// are packed lists of `argc` and however many NUL-terminated strings.
///
/// Safe since 2026-10-17. It took the lists as pointers and viewed each as
/// `ARGV_MAX` bytes, while the caller's buffers are sized to what they hold --
/// an empty environment is one byte -- so the slice reached past the
/// allocation. The parse stopped at the terminator, so nothing out of range
/// was read, but a slice over memory that is not there is undefined behaviour
/// on its own. Found by reading.
pub fn native_offload_exec(
    native_path: &CStr,
    guest_file: &CStr,
    argc: usize,
    argv: &[u8],
    envp: &[u8],
) -> c_int {
    let file = guest_file.to_bytes().to_vec();
    let args = unpack(argv, Some(argc));
    let env = unpack(envp, None);

    // An in-process handler first: it works on iOS as well as macOS.
    if let Some(entry) = offloadreg::find(&file)
        && let Some(handler) = entry.handler()
    {
        return exec_handler(handler, entry, &file, &args);
    }

    #[cfg(target_os = "macos")]
    {
        if native_path.to_bytes() == b"[builtin]" {
            return ENOEXEC;
        }
        exec_posix_spawn(native_path, &file, &args, &env)
    }
    #[cfg(target_os = "ios")]
    {
        let _ = (native_path, env);
        ENOEXEC
    }
}

/// A packed list — `count` NUL-terminated strings, or every string up to the
/// empty one — as owned bytes.
///
/// Bounded by the slice, which is the caller's buffer. The C walked these with
/// `p += strlen(p) + 1` on the strength of a terminator nobody had looked for,
/// then with `execargs_at` through the C ABI; here the list is decoded once and
/// every later pass is over a `Vec`.
fn unpack(all: &[u8], count: Option<usize>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        if let Some(n) = count
            && out.len() == n
        {
            break;
        }
        let Some(end) = all[at..].iter().position(|&b| b == 0) else {
            break;
        };
        // The list ends with an empty string when there is no count.
        if end == 0 && count.is_none() {
            break;
        }
        out.push(all[at..at + end].to_vec());
        at += end + 1;
        if at >= all.len() {
            break;
        }
    }
    out
}

#[cfg(test)]
#[path = "offload_tests.rs"]
mod tests;
