//! Whether a host program can load the redirect dylib.
//!
//! The dylib is plain `arm64`, and dyld ends a process it was told to insert a
//! library into and cannot: "incompatible architecture (have 'arm64', need
//! 'arm64e')". Everything in `/bin` and `/usr/bin` on Apple Silicon is
//! `arm64e`. With System Integrity Protection on nobody saw it, because the
//! `DYLD_` variables are taken away from Apple's own binaries before dyld looks
//! at them; with it off -- a CI runner, a developer's machine -- every offload
//! of one died of `SIGABRT` before `main` (2026-12-25).
//!
//! So the program is asked first, and one that cannot is started without the
//! library: the same process SIP would have made.

use std::io::Read;
use std::path::Path;

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
const CPU_SUBTYPE_ARM64_V8: u32 = 1;
/// Low 24 bits hold the subtype value (complement of Darwin's `CPU_SUBTYPE_MASK`).
const CPU_SUBTYPE_VALUE_MASK: u32 = 0x00ff_ffff;
/// High bit flags pointer-authentication ABI (`CPU_SUBTYPE_PTRAUTH_ABI`), set
/// on `arm64e` (subtype 2), `arm64e.x1` (subtype 12), and any future PAC ABI.
const CPU_SUBTYPE_PTRAUTH_ABI: u32 = 0x8000_0000;

/// Whether `program` runs as a process that takes an `arm64` library. A script
/// runs as its interpreter, so it is the interpreter that is asked.
///
/// `true` for a file that cannot be read or is neither: starting it is what
/// says what is wrong with it.
pub(super) fn takes_arm64_library(program: &Path) -> bool {
    let Some(head) = head_of(program) else { return true };
    match interpreter(&head) {
        Some(sh) => head_of(sh).is_none_or(|h| any_arm64_slice(&h)),
        None => any_arm64_slice(&head),
    }
}

/// The first page, which holds a `#!` line or every slice a universal binary
/// lists. Opened non-blocking and restricted to regular files so a FIFO cannot
/// hang spawn.
fn head_of(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut head = Vec::new();
    file.take(4096).read_to_end(&mut head).ok()?;
    Some(head)
}

fn interpreter(head: &[u8]) -> Option<&Path> {
    use std::os::unix::ffi::OsStrExt;
    let line = head.strip_prefix(b"#!")?.split(|&b| b == b'\n').next()?;
    let path = line.split(|b| b.is_ascii_whitespace()).find(|w| !w.is_empty())?;
    Some(Path::new(std::ffi::OsStr::from_bytes(path)))
}

/// Whether XNU will launch this Mach-O file as a plain `arm64` process that
/// can load an `arm64` dylib. `true` for a file that is not Mach-O.
///
/// Plain `arm64` is whitelisted (`ARM64_ALL` / `ARM64_V8` without
/// `CPU_SUBTYPE_PTRAUTH_ABI`), so newer PAC subtypes such as `arm64e.x1`
/// (subtype 12 on macOS 27) are not misclassified as plain `arm64`. For a
/// universal binary, XNU prefers an `arm64e*` slice over `arm64` unless spawn
/// sets a binpref, so any PAC arm64 slice disqualifies injection.
fn any_arm64_slice(head: &[u8]) -> bool {
    let be = |at: usize| Some(u32::from_be_bytes(head.get(at..at + 4)?.try_into().ok()?));
    let le = |at: usize| Some(u32::from_le_bytes(head.get(at..at + 4)?.try_into().ok()?));
    let is_plain_arm64 = |cpu: Option<u32>, sub: Option<u32>| {
        cpu == Some(CPU_TYPE_ARM64)
            && sub.is_some_and(|s| {
                s & CPU_SUBTYPE_PTRAUTH_ABI == 0
                    && matches!(s & CPU_SUBTYPE_VALUE_MASK, CPU_SUBTYPE_ARM64_ALL | CPU_SUBTYPE_ARM64_V8)
            })
    };
    let is_pac_arm64 = |cpu: Option<u32>, sub: Option<u32>| {
        cpu == Some(CPU_TYPE_ARM64) && !is_plain_arm64(cpu, sub)
    };
    // `mach-o/fat.h`, big-endian, and `mach-o/loader.h`'s 64-bit header.
    let entry = match (be(0), le(0)) {
        (Some(0xcafe_babe), _) => 20,
        (Some(0xcafe_babf), _) => 32,
        (_, Some(0xfeed_facf)) => return is_plain_arm64(le(4), le(8)),
        _ => return true,
    };
    let count = be(4).unwrap_or(0) as usize;
    let mut has_plain = false;
    let mut has_pac = false;
    for at in (0..count).map(|i| 8 + i * entry).take_while(|at| at + entry <= head.len()) {
        let (cpu, sub) = (be(at), be(at + 4));
        if is_plain_arm64(cpu, sub) {
            has_plain = true;
        } else if is_pac_arm64(cpu, sub) {
            has_pac = true;
        }
    }
    has_plain && !has_pac
}

#[cfg(test)]
mod tests {
    use super::*;

    const X86_64: (u32, u32) = (0x0100_0007, 3);
    const ARM64: (u32, u32) = (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL);
    const ARM64_V8: (u32, u32) = (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_V8);
    /// As `/bin/sh` has it: versioned ABI, version 0 (`CPU_SUBTYPE_ARM64E`).
    const ARM64E: (u32, u32) = (CPU_TYPE_ARM64, 0x8000_0002);
    /// Newer PAC slice (`CPU_SUBTYPE_ARM64E_X1 = 12`, shipped in macOS 27 `/bin/sh`).
    const ARM64E_X1: (u32, u32) = (CPU_TYPE_ARM64, 0x8000_000c);

    fn thin((cpu, sub): (u32, u32)) -> Vec<u8> {
        [0xfeed_facfu32, cpu, sub, 2].iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn fat(slices: &[(u32, u32)]) -> Vec<u8> {
        let mut out: Vec<u8> = [0xcafe_babeu32, slices.len() as u32].iter().flat_map(|w| w.to_be_bytes()).collect();
        for &(cpu, sub) in slices {
            out.extend([cpu, sub, 0x4000, 0x1000, 14].iter().flat_map(|w| w.to_be_bytes()));
        }
        out
    }

    #[test]
    fn only_a_plain_arm64_slice_takes_the_library() {
        assert!(any_arm64_slice(&thin(ARM64)));
        assert!(any_arm64_slice(&thin(ARM64_V8)));
        assert!(!any_arm64_slice(&thin(ARM64E)));
        assert!(!any_arm64_slice(&thin(ARM64E_X1)));
        assert!(!any_arm64_slice(&thin(X86_64)), "under Rosetta");
        assert!(any_arm64_slice(&fat(&[X86_64, ARM64])));
        assert!(!any_arm64_slice(&fat(&[X86_64, ARM64E])), "what is in /usr/bin");
        assert!(!any_arm64_slice(&fat(&[X86_64, ARM64E, ARM64E_X1])), "macOS 27 /bin/sh layout");
        assert!(!any_arm64_slice(&fat(&[ARM64, ARM64E])), "XNU prefers arm64e over arm64");
        assert!(!any_arm64_slice(&fat(&[ARM64, ARM64E_X1])), "XNU prefers arm64e.x1 over arm64");
    }

    #[test]
    fn a_short_or_foreign_file_is_left_to_the_spawn() {
        assert!(any_arm64_slice(b""));
        assert!(any_arm64_slice(b"\x7fELF\x02\x01\x01\0"));
        // A count the file does not hold is not read past its end.
        let mut cut = fat(&[ARM64E]);
        cut[7] = 200;
        assert!(!any_arm64_slice(&cut));
    }

    #[test]
    fn a_script_is_its_interpreter() {
        assert_eq!(interpreter(b"#!/bin/sh\necho"), Some(Path::new("/bin/sh")));
        assert_eq!(interpreter(b"#! /usr/bin/env python3\n"), Some(Path::new("/usr/bin/env")));
        assert_eq!(interpreter(b"#!\n"), None);
        assert_eq!(interpreter(&thin(ARM64)), None);
    }

    /// The host's own shell, which is what the parsing has to be right about.
    #[test]
    fn the_hosts_shell_is_arm64e() {
        assert!(!takes_arm64_library(Path::new("/bin/sh")));
        let this = std::env::current_exe().unwrap();
        assert!(takes_arm64_library(&this), "and this test is not");
    }
}
