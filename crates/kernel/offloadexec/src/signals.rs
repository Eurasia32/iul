//! What a guest signal does to a program that runs natively: a host process is
//! sent it, and an in-process handler is asked to return.

use libc::c_int;

use logline::printk;

use crate::ffi;

/// Tell `crates/kernel/signaldeliver` what a signal does to a task that runs an
/// offloaded program.
///
/// Called from both registration entry points, which are the only two ways a
/// task can come to be running one — so a signal cannot reach a proxy before
/// this has run, and there is no ordering to get wrong. Idempotent after the
/// first, which is an acquire load that fails.
///
/// It is a hook because the alternative is a cycle: this crate ends a finished
/// offload with `do_exit`, so it depends on `kernel-exitcalls`, which depends on
/// `signaldeliver` for the five signals an exit sends.
pub(super) fn arm_signal_forwarding() {
    signaldeliver::set_offload_hooks(signaldeliver::Offload { forward, abort });
}

/// Send a guest signal to the host process `task` stands for, and answer whether
/// it stands for one: the signal is that process's then, and does nothing here.
fn forward(task: &ffi::task, sig: c_int) -> bool {
    let Some(native_pid) = task.native_pid.get() else {
        return false;
    };
    // Which *host* signal a guest one forwards as. Linux and macOS
    // agree on 1..6, 8, 9, 11, 13..15, 21, 22 and 24..28 and disagree
    // everywhere else; this used to pass the number through, so eight
    // signals arrived as a different signal and a guest SIGUSR1 to an
    // offloaded ffmpeg arrived as SIGBUS, whose default action is to
    // dump core.
    let host_sig = hostsignal::to_host(sig).and_then(rustix::process::Signal::from_named_raw);
    if let (Some(pid), Some(host_sig)) = (rustix::process::Pid::from_raw(native_pid), host_sig) {
        let _ = rustix::process::kill_process(pid, host_sig);
    }
    true
}

/// `sig` has ended the process of `task`: ask the handler it is in, if it is in
/// one that said how, to return.
///
/// There is no host pid to signal. The handler is running on this task's *own*
/// thread, which is in host code and will never look at the guest signal queue,
/// and only that thread can end the task. The process has its status already, so
/// what the handler returns is not it, and `kill -9` reports as it does for any
/// other program.
///
/// Asked from the hook every signal goes through until 2026-12-26, for five
/// signals: a SIGTERM the guest ignored stopped a transcode, and a SIGALRM or a
/// SIGUSR1 that killed the process left its handler running.
fn abort(task: &ffi::task, sig: c_int) {
    // The load is atomic: this is the *signalling* thread, while the task's own
    // sets and clears it.
    let Some(entry) = task.native_offload_entry.get() else {
        return;
    };
    let Some(abort_fn) = entry.abort() else {
        return;
    };
    let aborting = abort_fn(sig);
    printk(&format!(
        "native_offload: signal {sig} -> in-process handler {} abort ({})",
        entry.name().to_string_lossy(),
        if aborting { "accepted" } else { "declined" }
    ));
}
