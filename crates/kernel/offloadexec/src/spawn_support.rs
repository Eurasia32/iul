//! macOS support helpers for native process spawning.

use super::*;
use std::ffi::{OsStr, OsString};

/// The guest's environment, minus what must not cross.
///
/// Every prefix but the linker's ends with `=`, which is what makes a prefix
/// compare a **name** compare: `PATH=` must not match `PATHEXT=`.
#[cfg(target_os = "macos")]
pub(super) fn what_crosses(envp: &[Vec<u8>]) -> Vec<(OsString, OsString)> {
    const SKIP: &[&[u8]] = &[
        b"OPENSSL_armcap=",
        b"PYTHONMALLOC=",
        b"PYTHONDONTWRITEBYTECODE=",
        // Never the guest's values: these are this kernel's to set. All of the
        // linker's, since each names a file, and what the guest names is not in
        // the guest's tree by the time the host's linker opens it.
        b"DYLD_",
        b"FAKEFS_ROOT=",
    ];
    // An entry with no `=`, or an empty name, is not a variable; `execve`
    // passes such strings through and a host program cannot read them as one.
    let split = |e: &[u8]| {
        let eq = e.iter().position(|&b| b == b'=').filter(|&i| i > 0)?;
        Some((OsStr::from_bytes(&e[..eq]).to_owned(), OsStr::from_bytes(&e[eq + 1..]).to_owned()))
    };
    envp.iter().filter(|e| !SKIP.iter().any(|p| e.starts_with(p))).filter_map(|e| split(e)).collect()
}

/// [`what_crosses`], plus what the redirect dylib needs -- for a `program` that can
/// load it; see `slices.rs`.
#[cfg(target_os = "macos")]
pub(super) fn build_native_env(program: &Path, envp: &[Vec<u8>]) -> Vec<(OsString, OsString)> {
    let mut out = what_crosses(envp);

    // Path redirection, which fakefs and realfs both need: a guest absolute
    // path has to reach the rootfs directory on the host.
    if let (Some(root), Some(dylib)) = (paths::host_root(), dylib_path()) {
        if !slices::takes_arm64_library(program) {
            printk(&format!(
                "native_offload: {} cannot load an arm64 library, so its paths are the host's",
                program.display()
            ));
            return out;
        }
        out.push(("DYLD_INSERT_LIBRARIES".into(), dylib.as_os_str().to_owned()));
        out.push(("FAKEFS_ROOT".into(), root.into_os_string()));
    }
    out
}
