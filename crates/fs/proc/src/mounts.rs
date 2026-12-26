//! `/proc/mounts` and `/proc/<pid>/mountinfo` formatting.

use super::*;

/// The filesystem's name, as `/proc/mounts` and `/proc/<pid>/mountinfo` print
/// it in the `fstype` column.
///
/// Empty for a filesystem that has none, which is what the ad-hoc mounts
/// behind pipes, sockets and anonymous inodes answer. None of them is ever in
/// the mount table, so this reads as a guard rather than a case — it was a
/// `cstr()` over a `name` field that those filesystems left null, and that
/// answered the same empty slice.
fn fs_name(mount: &ffi::mount) -> &'static [u8] {
    match mount.fs.and_then(|fs| fs.name()) {
        Some(name) => name.to_bytes(),
        None => b"",
    }
}

/// A path or a source, as one field of the mounts format: Linux's `seq_escape`
/// of ` \t\n\\`, which separate fields and lines, and of `#` in a source,
/// which would begin a comment in an `fstab`.
///
/// Bytes in and bytes out: a name is not text, and one that was UTF-8 was
/// encoded a second time here until 2026-12-25, so nothing that reads this file
/// could find a mount point with an accent in its name again.
pub(crate) fn escaped(out: &mut Vec<u8>, bytes: &[u8], also: &[u8]) {
    for &b in bytes {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\\') || also.contains(&b) {
            out.extend_from_slice(format!("\\{b:03o}").as_bytes());
        } else {
            out.push(b);
        }
    }
}

/// What [`escaped`] escapes in a source besides.
const SOURCE: &[u8] = b"#";

/// The mount table `/proc/<pid>/mounts` lists: the task's namespace's, and `EINVAL` for a
/// task that has left it. The ones at the top of `/proc` are the reader's.
///
/// The namespaces are cloned under `pids_lock` and the guard is dropped
/// before the table is read: the task can exit meanwhile, and then this
/// reader holds the last reference, so it -- and any filesystem teardown it
/// leads to -- must drop without the lock (`and_then` consumes `found` first).
///
/// By id, which is the order they were mounted in and Linux's: the root comes
/// first and what covers a mount after it, which is how `umount -a` and `df`
/// read the file. The table's own order is longest point first, for lookups,
/// and is what both files listed until 2026-12-26.
fn with_table<T>(e: &mut ffi::proc_entry, f: impl FnOnce(&[&ffi::mount]) -> T) -> Result<T, c_int> {
    let in_order = |mounts: &[&ffi::mount]| {
        let mut mounts = mounts.to_vec();
        mounts.sort_unstable_by_key(|m| m.id);
        f(&mounts)
    };
    if e.pid == 0 {
        return Ok(fs_mounttable::with_mounts(in_order));
    }
    let theirs = crate::pidsnap::Found::get(e).and_then(|found| found.task().task().nsproxy_of_other());
    let ns = theirs.ok_or(guest_errno::c_int_::EINVAL)?;
    Ok(fs_mounttable::with_mounts_in(&fs_mounttable::mounts_of(&ns.mnt), in_order))
}

pub(crate) fn proc_mounts_show(e: &mut ffi::proc_entry, buf: &mut ffi::proc_data) -> c_int {
    let mut s = Vec::new();
    // The table is crates/fs/mounttable and it owns its own lock, held across
    // the whole walk -- so the listing is one snapshot and, more importantly,
    // a mount this is halfway through formatting cannot be freed under it.
    //
    // The first version of this took the mounts one at a time by index, on the
    // reasoning that each was "read and used inside one acquisition". It was
    // read inside and *used* outside: `mount_race` aborted on a null
    // dereference within seconds. Holding it across the walk is what the C list
    // walk did and is the reason that one was safe.
    let listed = with_table(e, |mounts| {
        for mount in mounts {
            let point = mount.point.to_bytes();
            let point: &[u8] = if point.is_empty() { b"/" } else { point };
            escaped(&mut s, mount.source.to_bytes(), SOURCE);
            s.push(b' ');
            escaped(&mut s, point, b"");
            s.push(b' ');
            s.extend_from_slice(fs_name(mount));
            s.push(b' ');

            let flags = mount.flags as u32;
            let mut opts = vec![
                if flags & ffi::MS_READONLY_ != 0 {
                    "ro"
                } else {
                    "rw"
                }
                .to_string(),
            ];
            if flags & ffi::MS_NOSUID_ != 0 {
                opts.push("nosuid".into());
            }
            if flags & ffi::MS_NODEV_ != 0 {
                opts.push("nodev".into());
            }
            if flags & ffi::MS_NOEXEC_ != 0 {
                opts.push("noexec".into());
            }
            let info = mount.info.to_bytes();
            if !info.is_empty() {
                opts.push(String::from_utf8_lossy(info).into_owned());
            }
            s.extend_from_slice(opts.join(",").as_bytes());
            s.extend_from_slice(b" 0 0\n");
        }
    });
    if let Err(err) = listed {
        return err;
    }
    buf.append(&s);
    0
}

/// `/proc/<pid>/mountinfo`, and the root's own.
///
/// The format `findmnt`, `df`, systemd and every container runtime read, and
/// the reason they prefer it to `/proc/mounts`: it carries the mount **id** and
/// the id of the mount it is under, so a caller can tell one mount of a
/// filesystem from another and see the tree rather than a list.
///
/// ```text
/// 36 35 98:0 / /mnt rw,noatime - ext3 /dev/root rw
/// (1)(2)(3) (4)(5)   (6)     (7)(8)     (9)     (10)
/// ```
///
/// 1 is the mount id, 2 its parent's, 3 the device, 4 the subtree of the
/// filesystem that is mounted -- always `/` here, since this kernel has no
/// bind mount of a subtree at the VFS level -- 5 the mount point, 6 the
/// options, 7 the optional fields (none, and the `-` that ends them is
/// mandatory), 8 the filesystem type, 9 the source and 10 the super options.
///
/// The **parent** is the mount whose point is the longest proper prefix of
/// this one's, which is the same rule `crates/fs/mounttable` uses to decide
/// which mount owns a path. The root is its own parent, as Linux's is.
pub(crate) fn proc_mountinfo_show(
    e: &mut ffi::proc_entry,
    buf: &mut ffi::proc_data,
) -> c_int {
    // One acquisition for the whole walk; see proc_mounts_show for why. What
    // is read out of each mount is copied into a `Mount` here, so the
    // formatting below is a pure function of plain values and can be tested
    // without a mount table.
    let rows: Result<Vec<MountRow>, c_int> = with_table(e, |mounts| {
        mounts
            .iter()
            .map(|mount| {
                let point = mount.point.to_bytes();
                // The device every file on this mount reports, from the one
                // place `stat` takes it: a mount that reports one `st_dev`
                // for its files and another here makes `df` attribute a
                // file to the wrong line.
                let dev = mount.dev() as u32;
                MountRow {
                    id: mount.id,
                    point: if point.is_empty() { b"/".to_vec() } else { point.to_vec() },
                    source: mount.source.to_bytes().to_vec(),
                    fstype: fs_name(mount).to_vec(),
                    flags: mount.flags as u32,
                    dev,
                }
            })
            .collect()
    });
    match rows {
        Ok(rows) => buf.append(&mountinfo(&rows)),
        Err(err) => return err,
    }
    0
}

/// What one line of `mountinfo` is made of, read out of a `struct mount` while
/// the table's lock is held.
pub(crate) struct MountRow {
    pub(crate) id: u32,
    pub(crate) point: Vec<u8>,
    pub(crate) source: Vec<u8>,
    pub(crate) fstype: Vec<u8>,
    pub(crate) flags: u32,
    pub(crate) dev: u32,
}

/// The whole file, as a pure function of the table.
pub(crate) fn mountinfo(rows: &[MountRow]) -> Vec<u8> {
    let mut s = Vec::new();
    for (idx, row) in rows.iter().enumerate() {
        let parent = parent_of(&row.point, &rows[..idx]).unwrap_or(row.id);
        let opts = options(row.flags);
        let (major, minor) = (fs_devices::dev_major(row.dev), fs_devices::dev_minor(row.dev));
        s.extend_from_slice(format!("{} {parent} {major}:{minor} / ", row.id).as_bytes());
        escaped(&mut s, &row.point, b"");
        s.extend_from_slice(format!(" {opts} - ").as_bytes());
        s.extend_from_slice(&row.fstype);
        s.push(b' ');
        escaped(&mut s, &row.source, SOURCE);
        s.extend_from_slice(format!(" {opts}\n").as_bytes());
    }
    s
}

/// The mount options both `/proc/mounts` and `mountinfo` print, in the order
/// Linux prints them.
pub(crate) fn options(flags: u32) -> String {
    let mut opts = vec![if flags & ffi::MS_READONLY_ != 0 {
        "ro"
    } else {
        "rw"
    }];
    for (bit, name) in [
        (ffi::MS_NOSUID_, "nosuid"),
        (ffi::MS_NODEV_, "nodev"),
        (ffi::MS_NOEXEC_, "noexec"),
    ] {
        if flags & bit != 0 {
            opts.push(name);
        }
    }
    opts.join(",")
}

/// The id of the mount `point` sits under among the mounts that already
/// existed before it (`earlier`): the longest prefix on a component boundary
/// (including an exact-match overmount), and the latest such mount when
/// several share a point. `None` for the root, which has none.
pub(crate) fn parent_of(point: &[u8], earlier: &[MountRow]) -> Option<u32> {
    let mut best: Option<(usize, u32)> = None;
    for other in earlier {
        if other.point.len() > point.len() || !point.starts_with(&other.point) {
            continue;
        }
        // "/a" is under "/" or overmounted onto "/a"; "/ab" is not under "/a".
        let boundary = other.point == point
            || other.point == b"/"
            || point.get(other.point.len()) == Some(&b'/');
        if boundary && best.is_none_or(|(len, _)| other.point.len() >= len) {
            best = Some((other.point.len(), other.id));
        }
    }
    best.map(|(_, id)| id)
}

