//! The host is short of memory: what can be made again is given back.
//!
//! iOS ends an app that has more than its share, and says so first. An embedder hears of it
//! too, and has nothing to call here; the engine listens for itself, with the source that
//! libdispatch has for it since iOS 8. No thread waits: the handler runs on one of the
//! system's when there is something to say.

use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

/// `DISPATCH_MEMORYPRESSURE_WARN | DISPATCH_MEMORYPRESSURE_CRITICAL`. The third is that
/// everything is normal again.
const SHORT: usize = 0x02 | 0x04;

unsafe extern "C" {
    /// A `struct dispatch_source_type_s`, of which only the address is anybody's.
    static _dispatch_source_type_memorypressure: c_void;
    fn dispatch_source_create(kind: *const c_void, handle: usize, mask: usize, queue: *mut c_void) -> *mut c_void;
    fn dispatch_source_set_event_handler_f(source: *mut c_void, handler: Option<extern "C" fn(*mut c_void)>);
    fn dispatch_resume(object: *mut c_void);
    fn malloc_zone_pressure_relief(zone: *mut c_void, goal: usize) -> usize;
}

static INSTALL_LOCK: Mutex<()> = Mutex::new(());
static GIVE_BACK: OnceLock<fn()> = OnceLock::new();

/// Call `give_back` whenever the host is short of memory, on a thread of its own that has
/// no task. The first successful installation wins.
pub fn on_shortage(give_back: fn()) {
    let _guard = INSTALL_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if GIVE_BACK.get().is_some() {
        return;
    }
    // SAFETY: the calls libdispatch documents, in their order: a new source is suspended,
    // and has its handler before it is resumed. Null for the queue is the default one. The
    // source is never released, and there is one.
    unsafe {
        let source = dispatch_source_create(&raw const _dispatch_source_type_memorypressure, 0, SHORT, std::ptr::null_mut());
        if source.is_null() {
            return;
        }
        let _ = GIVE_BACK.set(give_back);
        dispatch_source_set_event_handler_f(source, Some(short));
        dispatch_resume(source);
    }
}

/// Whether [`on_shortage`] has been installed, for the test of whoever has to.
pub fn installed() -> bool {
    GIVE_BACK.get().is_some()
}

extern "C" fn short(_context: *mut c_void) {
    if let Some(&give_back) = GIVE_BACK.get() {
        // Never unwind across an `extern "C"` libdispatch callback.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(give_back));
    }
    // What was freed is the allocator's until it is asked. It hears of the shortage itself,
    // and may have done so before this.
    // SAFETY: null is every zone, and 0 as much as there is.
    unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) };
}
