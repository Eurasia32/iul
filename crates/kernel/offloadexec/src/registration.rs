//! Register files created by native offloads in a fakefs database.

use super::paths::Place;
use super::*;

// ---------------------------------------------------------------------------
// Registering what a native run created
// ---------------------------------------------------------------------------

/// The dylib redirects every path transparently, so this kernel does not know
/// which files a native run created. What it can do is look: any regular file
/// in a directory the command mentioned, with no row in `meta.db`, is one.
///
/// `db` is the fakefs that has the file, and `guest_path` what it calls it.
fn register_file_if_new(db: &fakedb::Db, guest_path: &[u8], host_path: &Path) {
    // Nearly every file has one, and looking takes no write lock.
    if db.lookup_inode(guest_path) != 0 {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(host_path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }

    // `fakedb::Db`'s own API, not its C ABI shims. This went through
    // `fakedb_write`/`fakedb_path_inode`/`fakedb_path_create`/`fakedb_commit`
    // until 2026-09-16 -- a `*mut Tx<'static>` from a `Box::into_raw`, a
    // `CString` per call and a `transmute` away of the transaction's lifetime,
    // for a Rust function three crates over. `Tx<'_>` borrows the database and
    // rolls back if it is dropped without a decision, so the early return
    // below needs no `commit` to avoid leaving the connection in one.
    let mut tx = db.write();
    if tx.path_inode(guest_path) != 0 {
        tx.commit();
        return;
    }

    use std::os::unix::fs::PermissionsExt;
    const S_IFREG: u32 = 0o100000;
    // `fakedb::IulStat`, not this crate's bindgen `iul_stat`: the disk
    // format has one owner, and its comment says so -- "sixteen bytes,
    // four little-endian u32s, in this order. Every fakefs on disk has
    // this and nothing may change it."
    // A native offload runs on a guest thread, which has a task.
    let (euid, egid) = taskview::with_current_creds(|c| (c.euid(), c.egid())).unwrap_or((0, 0));
    let stat = fakedb::IulStat {
        mode: S_IFREG | (meta.permissions().mode() & 0o777),
        uid: euid,
        gid: egid,
        rdev: 0,
    };
    tx.path_create(guest_path, &stat);
    if !tx.commit() {
        printk(&format!(
            "native_offload: could not register {} in fakefs",
            String::from_utf8_lossy(guest_path)
        ));
        return;
    }
    printk(&format!(
        "native_offload: registered {} in fakefs",
        String::from_utf8_lossy(guest_path)
    ));
}

/// One directory, not recursive.
fn scan_dir_for_new_files(dir: &Place) {
    let (Some((db, guest_dir)), Some(host_dir)) = (dir.database(), dir.host()) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&host_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.as_bytes();
        if name.first() == Some(&b'.') {
            continue;
        }
        // A symlink or a directory is not a file this run produced. The C
        // tested d_type and let DT_UNKNOWN through, which register_file_if_new
        // then rejected with a stat; this asks the same question once.
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(true) {
            continue;
        }
        let guest_path = [guest_dir, b"/", name].concat();
        register_file_if_new(db, &guest_path, &host_dir.join(entry.file_name()));
    }
}

/// Every directory the command named, plus the working directory.
///
/// Native processes commonly write to the cwd through a relative name — yt-dlp
/// calls ffmpeg with one — so it is always scanned.
///
/// Each by the filesystem that has it: they were looked up by the guest's
/// spelling in the root's database until 2026-12-25, so a file made in another
/// mount was never seen, and `./out` was entered under that name.
pub(super) fn register_new_files(argv: &[Vec<u8>]) {
    let mut dirs: Vec<Place> = Place::of(b".").into_iter().collect();
    // From 1: argv[0] is the program, not a file it was asked about.
    for arg in argv.iter().skip(1) {
        let url = super::paths::in_file_url(arg);
        let is_bare_dotfile = !arg.contains(&b'/')
            && arg.starts_with(b".")
            && arg != b"."
            && arg != b"..";
        if (!arg.contains(&b'/') && !is_bare_dotfile) || (url.is_none() && contains(arg, b"://")) {
            continue;
        }
        let arg = url.map_or(arg.as_slice(), |(_, path)| path);
        // Both as a file, which may be one the scan passes over, and as a
        // directory to scan for pattern-generated siblings.
        let Ok(file) = Place::of(arg) else {
            continue;
        };
        if let (Some((db, name)), Some(host)) = (file.database(), file.host()) {
            register_file_if_new(db, name, &host);
        }
        let dir = file.parent();
        if !dirs.iter().any(|d| d.is(&dir)) {
            dirs.push(dir);
        }
    }
    dirs.iter().for_each(scan_dir_for_new_files);
}

pub(super) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
