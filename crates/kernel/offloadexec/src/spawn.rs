//! macOS `posix_spawn` execution path.

use super::*;

// ---------------------------------------------------------------------------
// posix_spawn
// ---------------------------------------------------------------------------

/// Run a host binary as this task, and wait for it. Never returns.
///
/// `std::process::Command` since 2026-10-17, which is `posix_spawn` on this
/// host. It was `posix_spawn` by hand: two zeroed attribute objects, their
/// init and destroy, file actions on raw descriptors, a hand-declared
/// `posix_spawn_file_actions_addchdir_np`, NULL-terminated pointer arrays and
/// a `waitpid` loop. One difference is deliberate: the child starts with an
/// empty signal mask and default dispositions, as a program a shell starts
/// does, where it inherited the spawning guest thread's.
#[cfg(target_os = "macos")]
pub(super) fn exec_posix_spawn(
    native_path: &CStr,
    guest_file: &[u8],
    argv: &[Vec<u8>],
    envp: &[Vec<u8>],
) -> c_int {
    use std::os::unix::process::ExitStatusExt;

    let program = Path::new(OsStr::from_bytes(native_path.to_bytes()));
    let path = |pwd: fs_fdobj::Owned| rustix::fs::getpath(pwd.host()?).ok();
    let Some(cwd) = paths::host_pwd().and_then(path) else {
        printk("native_offload: the working directory is no directory of the host's");
        return ENOEXEC;
    };
    let mut command = std::process::Command::new(program);
    // `argv[0]` is the **host** path, which `Command` sets from the program:
    // the program is being told what it is on this side.
    command.args(argv.iter().skip(1).map(|a| OsStr::from_bytes(a)));
    command.env_clear().envs(build_native_env(program, envp));

    // The program and its arguments; not the environment, which is the
    // guest's and has no place in the host's log.
    printk(&format!(
        "native_offload: exec: {}",
        std::iter::once(command.get_program())
            .chain(command.get_args())
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    ));

    let stdio = Stdio::take();
    // A dup of the readable host descriptor behind the guest's stdin, or none --
    // a guest pipe, pty, O_PATH, or write-only descriptor -- which is `/dev/null`
    // to the child.
    let stdin = stdio.stdin_host().and_then(|h| h.try_clone_to_owned().ok());
    command.stdin(stdin.map_or_else(std::process::Stdio::null, std::process::Stdio::from));

    // Output goes through a pipe and is written through the guest's own
    // descriptor, as the builtin path's always was: the child's stdout may be
    // a guest pipe or a pty, which have no host descriptor to hand it. Until
    // 2026-09-29 this path gave the child `real_fd` instead, and a description
    // with no host descriptor had a `real_fd` of **0** -- `calloc`'s -- so
    // `echo hello | cat | wc -c` with `cat` offloaded printed 0, the output
    // having gone to the emulator's own stdin.
    //
    // The threads that carry it are started first: the host may have none for
    // them, and a program that is running by then could not be taken back. A
    // stream the guest has closed is `/dev/null`; it was the emulator's own
    // until 2026-12-25.
    let (out, err) = match outputs(&stdio, host_thread) {
        Ok(both) => both,
        Err(e) => return e,
    };
    drop(stdio);
    let (out_wr, out_ended) = out.unzip();
    let (err_wr, err_ended) = err.unzip();
    command.stdout(out_wr.map_or_else(std::process::Stdio::null, std::process::Stdio::from));
    command.stderr(err_wr.map_or_else(std::process::Stdio::null, std::process::Stdio::from));

    // The child gets its own working directory and the parent's is never
    // touched, which is why the spawn path needs none of `cwd.rs`.
    command.current_dir(OsStr::from_bytes(cwd.to_bytes()));

    // Do not spawn a host process if the guest task is already dying.
    if dying().is_some() {
        return EINTR;
    }

    // The write ends belong to the child once it is spawned, and `Command`
    // closes this side's copies when it drops -- on a failed spawn too, which
    // is what ends the two threads then.
    let spawned = {
        let _all_marked = pipes::nothing_inherits();
        command.spawn()
    };
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            printk(&format!("native_offload: posix_spawn failed: {e}"));
            return ENOEXEC;
        }
    };
    drop(command);
    let native_pid = child.id() as libc::pid_t;

    printk(&format!(
        "native_offload: spawned host pid {native_pid} for guest pid {}",
        taskview::current_pid()
    ));

    // The program is running, so what this process was ends now, and not before:
    // a program that could not be started leaves it as it is.
    let mut ran = false;
    let killed = match begin_new_exec(guest_file) {
        Err(status) => Some(status),
        Ok(()) => {
            ran = true;
            // One store, where it was a pid and then a flag in a deliberate order
            // that plain writes did not deliver. See `task::native_pid`.
            taskview::set_current_native_proxy_pid(Some(native_pid));
            killed()
        }
    };
    if killed.is_some() {
        let _ = child.kill();
    }

    // Until it has ended and is still there: its number is given to another
    // process once it has been waited for, and a signal sent to this task would
    // go to that one. Senders hold the lock.
    let pid = rustix::process::Pid::from_child(&child);
    let _ = rustix::io::retry_on_intr(|| {
        use rustix::process::{WaitId, WaitIdOptions, waitid};
        waitid(WaitId::Pid(pid), WaitIdOptions::EXITED | WaitIdOptions::NOWAIT)
    });
    {
        let _pids = kernel_pids::PidsGuard::take();
        taskview::set_current_native_proxy_pid(None);
    }

    // `wait` retries `EINTR` itself; a failure is the 1 a lost child always
    // answered here.
    let status = match child.wait() {
        Ok(status) => status.into_raw(),
        Err(e) => {
            printk(&format!("native_offload: waitpid failed: {e}"));
            1 << 8
        }
    };

    for ended in [out_ended, err_ended].into_iter().flatten() {
        ended.wait(|| libc::WIFSIGNALED(status) || dying().is_some());
    }

    let exit_code = if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        printk(&format!(
            "native_offload: host pid {native_pid} exited with code {code}"
        ));
        // The wait(2) word: the status goes in the high byte and how the
        // process died in the low one. Unshifted, `exit 3` reads back as
        // "killed by signal 3" and a guest shell reports 131.
        code << 8
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        printk(&format!(
            "native_offload: host pid {native_pid} killed by signal {sig}"
        ));
        // The guest's number for it, by name: Darwin's 30 is Linux's 10.
        hostsignal::to_guest(sig).unwrap_or(sig)
    } else {
        1 << 8
    };

    if ran {
        register_new_files(argv);
    }
    exit_with(killed.or_else(dying).unwrap_or(exit_code))
}
