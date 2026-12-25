//! Handing a change to every instance, and waking the ones it queued something
//! for.

use crate::{wake, with_registry};

/// The dispatcher `crates/fs/inotify`'s hook points at.
///
/// The descriptor layer and the VFS see changes and this layer owns who is
/// watching, so the call comes back up through the hook rather than down
/// through a dependency; see `inotify::report`.
pub(super) fn report(change: &inotify::Change<'_>) {
    // Every instance that actually changed, collected while the registry is
    // stable and woken after the lock is released.
    let ready = with_registry(|entries| {
        entries
            .iter_mut()
            .filter_map(|e| {
                // Upgraded under the lock: a description whose last reference
                // has gone is closing and has no reader to wake.
                e.instance.report(change).then(|| fs_fdobj::Owned::upgrade(&e.fd)).flatten()
            })
            .collect::<Vec<_>>()
    });
    for fd in &ready {
        wake(fd);
    }
    // Outside the lock: one of these can be the last reference, and its close
    // takes the lock to deregister.
    drop(ready);
}
