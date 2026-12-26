//! `SEM_UNDO`: what is given back when its holder is gone.
//!
//! The adjustments belong to a **list**, Linux's `sem_undo_list`, and a task
//! has one from its first `SEM_UNDO` operation or its first `CLONE_SYSVSEM`.
//! That flag is what makes two tasks hold the same one -- every thread library
//! passes it -- and a `fork` without it starts the child with none. A list is
//! applied when the last task holding it leaves it: by exiting, or by
//! `unshare` or `setns`.
//!
//! The lists were keyed by thread group until 2026-12-25, which is the same
//! thing for a process whose threads are all it shares with, and not for one
//! that passes `CLONE_SYSVSEM` to a child: that child's adjustments were
//! applied at its own exit although its parent still held the list.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use taskview::ffi::task;

use plan::Op;

use super::{CHANGED, SemSet, plan};

/// What would have to be added to each semaphore, by set id and number.
///
/// A zero adjustment is removed rather than kept -- so a process that acquires
/// and releases in the ordinary way leaves nothing behind, which is what stops
/// this growing without bound in a loop.
type Adjustments = HashMap<(i32, usize), i32>;

#[derive(Default)]
struct UndoList(Mutex<Adjustments>);

impl UndoList {
    fn lock(&self) -> MutexGuard<'_, Adjustments> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Which list each task holds, in one IPC namespace -- the set ids in a list
/// are that namespace's, and a task leaves its list before it leaves the
/// namespace.
///
/// By the task's address, which is only ever compared. A task is in here from
/// its first use to [`leave_undo_list`], which every way out of a task goes
/// through, so an address is never found belonging to a task before it. Not by
/// its number: `execve` in a thread that is not the leader changes that.
#[derive(Default)]
struct UndosState {
    by_task: HashMap<usize, Arc<UndoList>>,
    /// Lists whose last holder has left and which are currently applying
    /// adjustments. Kept visible here so concurrent `SETVAL`/`SETALL`/`IPC_RMID`
    /// invalidations (`forget_undos_of`) clear pending adjustments before they
    /// land under `set.state.lock()`.
    draining: Vec<Arc<UndoList>>,
}

#[derive(Default)]
struct Undos(Mutex<UndosState>);

impl Undos {
    fn of(t: &task) -> Arc<Undos> {
        t.nsproxy().ipc.part()
    }

    fn lock(&self) -> MutexGuard<'_, UndosState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every adjustment to set `id`, of one semaphore or of all, is forgotten.
    fn forget(&self, id: i32, sem: Option<usize>) {
        // Shared lists are visited once per holder, which is harmless.
        let state = self.lock();
        for list in state.by_task.values().chain(state.draining.iter()) {
            list.lock().retain(|&(set, num), _| set != id || sem.is_some_and(|s| s != num));
        }
    }
}

fn key(t: &task) -> usize {
    std::ptr::from_ref(t).addr()
}

/// The calling task's namespace's lists.
fn undos() -> Arc<Undos> {
    taskview::current_ipc().part()
}

/// Record what the calling task's list would have to reverse.
pub(super) fn record_undo(id: i32, ops: &[Op]) {
    let undone = || ops.iter().filter(|o| o.flags & plan::SEM_UNDO != 0 && o.op != 0);
    if undone().next().is_none() {
        return;
    }
    // A task the group exit gave up on has left its list and is not to make
    // another: nobody would take it off that one.
    // Keep `Arc<UndoList>` inside `Undos`'s lock and check `t.exiting` under
    // that lock so `leave_undo_list` never races a newly created list or an
    // escaped stack clone.
    let undos = undos();
    taskview::with_current_task(|t| {
        let mut state = undos.lock();
        if t.exiting.get() {
            return;
        }
        let mut list = state.by_task.entry(key(t)).or_default().lock();
        for o in undone() {
            let slot = list.entry((id, o.num as usize)).or_insert(0);
            *slot = slot.saturating_sub(i32::from(o.op));
            if *slot == 0 {
                list.remove(&(id, o.num as usize));
            }
        }
    });
}

/// Forget everybody's adjustments to one semaphore of a set, or with `None` to
/// all of it.
///
/// For a set that is removed, and for `SETVAL` and `SETALL`: the value is what
/// the caller says from then on, whoever had taken from it before. Linux's
/// `semctl` zeroes `semadj` on every list there; this did not, and a process
/// that had taken one, seen the value set and exited gave one back on top.
pub(super) fn forget_undos_of(id: i32, sem: Option<usize>) {
    undos().forget(id, sem);
}

/// `CLONE_SYSVSEM`: `child` holds the calling task's list, Linux's
/// `copy_semundo`. The child has been made and has not started.
pub fn share_undo_list(child: &task) {
    taskview::with_current_task(|me| {
        let undos = Undos::of(me);
        let mut state = undos.lock();
        let list = Arc::clone(state.by_task.entry(key(me)).or_default());
        state.by_task.insert(key(child), list);
    });
}

/// Which list `t` holds, for `kcmp(KCMP_SYSVSEM)`: 0 for none, which is Linux's
/// NULL, and otherwise a number two tasks have in common exactly when they
/// share it.
pub fn undo_list_id(t: &task) -> usize {
    Undos::of(t).lock().by_task.get(&key(t)).map_or(0, |list| Arc::as_ptr(list).addr())
}

/// `t` lets go of its list in its current IPC namespace -- it is exiting, or
/// calling `unshare` -- and if nobody else holds it the adjustments are
/// applied: Linux's `exit_sem`.
pub fn leave_undo_list(t: &task) {
    let ns = t.nsproxy();
    leave_undo_list_in(t, &ns.ipc);
}

/// Like [`leave_undo_list`], for an explicit IPC namespace (e.g. `setns`
/// leaving the previous IPC namespace only after the switch commits).
pub fn leave_undo_list_in(t: &task, ipc: &taskview::nsproxy::Ipc) {
    let undos: Arc<Undos> = ipc.part();
    let list = {
        let mut state = undos.lock();
        let Some(held) = state.by_task.remove(&key(t)) else {
            return;
        };
        // No other task holds this list (every clone stays inside `undos.lock()`):
        // move it to `draining` so `SETVAL`/`SETALL` invalidation still sees it
        // while we apply adjustments under each set's lock.
        if Arc::strong_count(&held) != 1 {
            return;
        }
        state.draining.push(Arc::clone(&held));
        held
    };
    let table: Arc<Mutex<sysvipc::Registry<SemSet>>> = ipc.part();
    let pid = t.tgid.load(std::sync::atomic::Ordering::Relaxed);
    let keys: Vec<(i32, usize)> = list.lock().keys().copied().collect();
    for (id, num) in keys {
        let Some(set) = table.lock().unwrap_or_else(|e| e.into_inner()).get(id) else {
            list.lock().remove(&(id, num));
            continue;
        };
        let mut s = set.state.lock();
        // Re-read and remove under `set.state.lock()` (strict `set.state -> UndoList`
        // order, matching `SETVAL`/`SETALL`'s `set.state -> Undos -> UndoList`): if a
        // concurrent `SETVAL`/`SETALL` already cleared this entry, skip it.
        let Some(adj) = list.lock().remove(&(id, num)) else {
            continue;
        };
        if s.removed || num >= s.sems.len() {
            continue;
        }
        s.sems[num].value = plan::undone(s.sems[num].value, adj);
        s.sems[num].pid = pid;
        drop(s);
        set.state.notify(CHANGED);
    }
    let mut state = undos.lock();
    state.draining.retain(|d| !Arc::ptr_eq(d, &list));
}
