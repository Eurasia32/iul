//! In-memory bind mount table and path resolution.

use std::os::raw::c_int;

#[cfg(test)]
use crate::MAX_PATH;

use guest_errno::c_int_::ENOMEM;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mount {
    /// Owning fakefs superblock identity (`0` = unspecified/wildcard in tests).
    pub owner: usize,
    /// The prefix relative to the owning fakefs mount, normalised.
    pub path: String,
    /// The full guest path (equal to `path` for the root fakefs).
    pub guest_path: String,
    /// The host directory it stands for, without a trailing slash.
    pub host_path: String,
    /// Writes under it are refused with `EROFS`. The guest's root bypasses the
    /// ordinary permission check, so the mode bits in `meta.db` are not enough.
    pub read_only: bool,
    /// Match guest prefixes case-insensitively when the owning fakefs `data/`
    /// volume is case-insensitive (e.g. default macOS/iOS APFS).
    pub guest_case_insensitive: bool,
    /// Match host prefixes case-insensitively in reverse resolution when the
    /// bind target volume is case-insensitive.
    pub host_case_insensitive: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PathInfo {
    /// Whether a bind mount is registered at this exact path.
    pub is_point: bool,
    /// Whether a bind mount is at this path or anywhere below it.
    pub holds_point: bool,
    /// Whether a strictly enclosing ancestor bind mount is read-only.
    /// Always `false` for the root `"/"` (which has no parent).
    pub parent_read_only: bool,
    /// Whether the longest bind mount containing this path is read-only.
    pub read_only: bool,
    /// Translated host path bytes when this path is at or under a bind mount.
    pub host_path: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct Table {
    mounts: Vec<Mount>,
    /// The host path of the fakefs `data/` directory, once the embedder says.
    rootfs_data: Option<String>,
}

/// The remainder of `path` after the `prefix` it is under, or `None`.
///
/// The boundary rule is `bindpath::is_under`'s, including its answer for the
/// root: `/` contains everything, and the remainder is then the whole path.
fn suffix_under<'a>(prefix: &str, path: &'a str, case_insensitive: bool) -> Option<&'a str> {
    let rest = bindpath::suffix_under_bytes(prefix.as_bytes(), path.as_bytes(), case_insensitive)?;
    std::str::from_utf8(rest).ok()
}

/// A prefix and a remainder, without the `//` that concatenating a root prefix
/// with an absolute remainder would produce.
fn join(prefix: &str, rest: &str) -> String {
    if rest.is_empty() {
        return prefix.to_string();
    }
    if prefix.ends_with('/') {
        return format!("{prefix}{}", rest.trim_start_matches('/'));
    }
    format!("{prefix}{rest}")
}

fn join_bytes(prefix: &[u8], rest: &[u8]) -> Vec<u8> {
    if rest.is_empty() {
        return prefix.to_vec();
    }
    let mut out = Vec::with_capacity(prefix.len() + rest.len());
    out.extend_from_slice(prefix);
    if prefix.ends_with(b"/") {
        let trimmed = rest.iter().position(|&b| b != b'/').map_or(&[][..], |i| &rest[i..]);
        out.extend_from_slice(trimmed);
    } else {
        out.extend_from_slice(rest);
    }
    out
}

impl Table {
    fn owner_matches(mount_owner: usize, query_owner: usize) -> bool {
        query_owner == 0 || mount_owner == 0 || mount_owner == query_owner
    }

    /// The mount a fakefs-relative byte path belongs to under `owner`: the
    /// longest prefix that contains it.
    pub fn find_for(&self, owner: usize, path: &[u8]) -> Option<&Mount> {
        self.mounts
            .iter()
            .filter(|mount| {
                Self::owner_matches(mount.owner, owner)
                    && bindpath::is_under_bytes(mount.path.as_bytes(), path, mount.guest_case_insensitive)
            })
            .max_by_key(|mount| mount.path.len())
    }

    /// The mount a full guest byte path belongs to (for embedder-facing APIs
    /// that have no `&ffi::mount`).
    pub fn find_guest(&self, path: &[u8]) -> Option<&Mount> {
        self.mounts
            .iter()
            .filter(|mount| bindpath::is_under_bytes(mount.guest_path.as_bytes(), path, mount.guest_case_insensitive))
            .max_by_key(|mount| mount.guest_path.len())
    }

    /// The mount a guest path belongs to: the longest prefix that contains it.
    pub fn find(&self, path: &str) -> Option<&Mount> {
        self.find_for(0, path.as_bytes())
    }

    /// Where a fakefs-relative byte path goes on the host, or `None` if it is
    /// not under a mount of `owner`. `path` must already be normalised.
    pub fn translate_for(&self, owner: usize, path: &[u8]) -> Option<Vec<u8>> {
        let mount = self.find_for(owner, path)?;
        let rest = bindpath::suffix_under_bytes(mount.path.as_bytes(), path, mount.guest_case_insensitive)
            .expect("find_for matched");
        Some(join_bytes(mount.host_path.as_bytes(), rest))
    }

    /// Where a full guest byte path goes on the host.
    pub fn translate_guest(&self, path: &[u8]) -> Option<Vec<u8>> {
        let mount = self.find_guest(path)?;
        let rest = bindpath::suffix_under_bytes(mount.guest_path.as_bytes(), path, mount.guest_case_insensitive)
            .expect("find_guest matched");
        Some(join_bytes(mount.host_path.as_bytes(), rest))
    }

    /// Where a guest path goes on the host, or `None` if it is not under a
    /// mount. `path` must already be normalised.
    pub fn translate(&self, path: &str) -> Option<String> {
        let bytes = self.translate_for(0, path.as_bytes())?;
        String::from_utf8(bytes).ok()
    }

    /// Whether writing to this byte path on `owner` must be refused.
    pub fn is_read_only_for(&self, owner: usize, path: &[u8]) -> bool {
        self.find_for(owner, path).is_some_and(|mount| mount.read_only)
    }

    /// Whether writing to this path must be refused. One lookup, then the flag.
    pub fn is_read_only(&self, path: &str) -> bool {
        self.is_read_only_for(0, path.as_bytes())
    }

    /// Whether two byte paths on `owner` belong to one mount, or neither to any.
    pub fn is_one_mount_for(&self, owner: usize, a: &[u8], b: &[u8]) -> bool {
        self.find_for(owner, a).map(|m| (m.owner, m.path.as_str()))
            == self.find_for(owner, b).map(|m| (m.owner, m.path.as_str()))
    }

    /// Whether two paths belong to one mount, or neither to any.
    pub fn is_one_mount(&self, a: &str, b: &str) -> bool {
        self.is_one_mount_for(0, a.as_bytes(), b.as_bytes())
    }

    pub fn is_under_any_for(&self, owner: usize, path: &[u8]) -> bool {
        self.find_for(owner, path).is_some()
    }

    pub fn is_under_any(&self, path: &str) -> bool {
        self.is_under_any_for(0, path.as_bytes())
    }

    /// Whether a mount on `owner` is at `path` itself.
    pub fn is_point_for(&self, owner: usize, path: &[u8]) -> bool {
        self.mounts.iter().any(|mount| {
            Self::owner_matches(mount.owner, owner)
                && bindpath::suffix_under_bytes(mount.path.as_bytes(), path, mount.guest_case_insensitive)
                    .is_some_and(|rest| rest.is_empty())
        })
    }

    /// Whether a mount is at `path` itself.
    pub fn is_point(&self, path: &str) -> bool {
        self.is_point_for(0, path.as_bytes())
    }

    /// Whether a mount on `owner` is at `path` or anywhere below it.
    pub fn holds_point_for(&self, owner: usize, path: &[u8]) -> bool {
        self.mounts.iter().any(|mount| {
            Self::owner_matches(mount.owner, owner)
                && bindpath::is_under_bytes(path, mount.path.as_bytes(), mount.guest_case_insensitive)
        })
    }

    /// Whether a mount is at `path` or anywhere below it.
    pub fn holds_point(&self, path: &str) -> bool {
        self.holds_point_for(0, path.as_bytes())
    }

    /// Single-lock snapshot of mount-point status, read-only status, and host
    /// translation for a normalised byte path on `owner`.
    pub fn inspect_for(&self, owner: usize, path: &[u8]) -> PathInfo {
        let is_point = self.is_point_for(owner, path);
        let holds_point = is_point || self.holds_point_for(owner, path);
        let parent_read_only = if path == b"/" {
            false
        } else {
            let parent = match path.iter().rposition(|&b| b == b'/') {
                Some(0) | None => &b"/"[..],
                Some(at) => &path[..at],
            };
            self.is_read_only_for(owner, parent)
        };
        let (read_only, host_path) = match self.find_for(owner, path) {
            Some(mount) => {
                let rest = bindpath::suffix_under_bytes(mount.path.as_bytes(), path, mount.guest_case_insensitive)
                    .expect("find_for matched");
                (mount.read_only, Some(join_bytes(mount.host_path.as_bytes(), rest)))
            }
            None => (false, None),
        };
        PathInfo {
            is_point,
            holds_point,
            parent_read_only,
            read_only,
            host_path,
        }
    }

    /// A host path back to the guest path it is reachable at.
    ///
    /// Longest match here too: taking the first matching host prefix returned
    /// the outer mount's guest path for something belonging to a nested one.
    pub fn resolve(&self, host: &str) -> Option<String> {
        let mut best: Option<(&Mount, &str)> = None;
        for mount in &self.mounts {
            // A mount whose host path *contains* the fakefs data directory
            // would reverse-map every rootfs-internal descriptor to a guest
            // path under itself, which corrupts execve and metadata lookups.
            if self.contains_rootfs(&mount.host_path, mount.host_case_insensitive) {
                continue;
            }
            let Some(rest) = host_suffix(&mount.host_path, host, mount.host_case_insensitive) else {
                continue;
            };
            if best.is_none_or(|(current, _)| mount.host_path.len() > current.host_path.len()) {
                best = Some((mount, rest));
            }
        }
        let (mount, rest) = best?;
        Some(join(&mount.guest_path, rest))
    }

    /// Is `host_path` the registered fakefs data directory, or an ancestor of
    /// it? False until the embedder registers one, so the suppression is a
    /// no-op for anything that does not opt in.
    fn contains_rootfs(&self, host_path: &str, case_insensitive: bool) -> bool {
        self.rootfs_data
            .as_deref()
            .is_some_and(|rootfs| bindpath::is_under_bytes(host_path.as_bytes(), rootfs.as_bytes(), case_insensitive))
    }

    /// Add a mount owned by `mount.owner`, replacing any registration at the
    /// same `(owner, path)` (or matching case-insensitively on a
    /// case-insensitive volume).
    pub fn insert_for(&mut self, mount: Mount) -> Result<bool, c_int> {
        let same = |m: &Mount| {
            m.owner == mount.owner
                && (m.path == mount.path
                    || ((m.guest_case_insensitive || mount.guest_case_insensitive)
                        && bindpath::suffix_under_bytes(m.path.as_bytes(), mount.path.as_bytes(), true)
                            .is_some_and(|r| r.is_empty())))
        };
        let changed = match self.mounts.iter_mut().find(|m| same(m)) {
            Some(existing) => {
                let changed = existing.host_path != mount.host_path;
                *existing = mount;
                changed
            }
            None => {
                // Rust aborts on allocation failure and the C returned ENOMEM,
                // so the growth is asked for rather than assumed.
                self.mounts.try_reserve(1).map_err(|_| ENOMEM)?;
                self.mounts.push(mount);
                true
            }
        };
        Ok(changed)
    }

    /// Add a mount, replacing any registration at the same guest path.
    ///
    /// `Ok(true)` when the host path is new or has changed, which is what
    /// decides whether the caller has symlink and `meta.db` work to do. Asking
    /// separately would be two operations with a gap between them.
    pub fn insert(
        &mut self,
        path: String,
        host_path: String,
        read_only: bool,
    ) -> Result<bool, c_int> {
        let guest_path = path.clone();
        self.insert_for(Mount {
            owner: 0,
            path,
            guest_path,
            host_path,
            read_only,
            guest_case_insensitive: false,
            host_case_insensitive: false,
        })
    }

    /// Remove the mount registered on `owner` at `path`.
    pub fn remove_for(&mut self, owner: usize, path: &str) -> Option<Mount> {
        let index = self.mounts.iter().position(|mount| {
            Self::owner_matches(mount.owner, owner)
                && (mount.path == path
                    || (mount.guest_case_insensitive
                        && bindpath::suffix_under_bytes(mount.path.as_bytes(), path.as_bytes(), true)
                            .is_some_and(|r| r.is_empty())))
        })?;
        Some(self.mounts.remove(index))
    }

    /// Remove the mount registered at exactly this guest path.
    pub fn remove(&mut self, path: &str) -> Option<Mount> {
        self.remove_for(0, path)
    }

    /// Remove every mount belonging to `owner`.
    pub fn clear_owner(&mut self, owner: usize) {
        self.mounts.retain(|mount| mount.owner != owner);
    }

    pub fn clear(&mut self) {
        self.mounts.clear();
    }

    pub fn len(&self) -> usize {
        self.mounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.mounts.is_empty()
    }

    pub fn set_rootfs_data(&mut self, path: Option<&str>) {
        self.rootfs_data = path.map(trim_host_path);
    }
}

/// The remainder of `host` after the `mount` prefix, at a component boundary.
///
/// `F_GETPATH` resolves `/var` to `/private/var` on iOS, so a mount registered
/// under `/var/` is also tried against the resolved path with that prefix
/// removed. Without it, every descriptor inside such a mount reported a host
/// path that matched nothing and reversed to no guest path at all.
fn host_suffix<'a>(mount: &str, host: &'a str, case_insensitive: bool) -> Option<&'a str> {
    if let Some(rest) = suffix_under(mount, host, case_insensitive) {
        return Some(rest);
    }
    if mount.starts_with("/var/") && host.starts_with("/private/var/") {
        return suffix_under(mount, &host["/private".len()..], case_insensitive);
    }
    None
}

/// A host path as the table stores it: any trailing slash removed, so the
/// boundary comparisons have one form to deal with. The root keeps its slash,
/// because the empty string is not a path.
pub(crate) fn trim_host_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_of(mounts: &[(&str, &str, bool)]) -> Table {
        let mut table = Table::default();
        for (path, host, read_only) in mounts {
            table
                .insert(path.to_string(), trim_host_path(host), *read_only)
                .expect("room");
        }
        table
    }

    #[test]
    fn a_path_belongs_to_the_longest_mount_that_contains_it() {
        let table = table_of(&[
            ("/mnt", "/host/outer", false),
            ("/mnt/sub", "/host/inner", false),
        ]);
        assert_eq!(
            table.translate("/mnt/sub/file"),
            Some("/host/inner/file".into())
        );
        assert_eq!(
            table.translate("/mnt/other/file"),
            Some("/host/outer/other/file".into())
        );
        assert_eq!(table.translate("/mnt"), Some("/host/outer".into()));
        assert_eq!(table.translate("/elsewhere"), None);
    }

    /// What a hard link or a rename may cross. The mount is the one that owns
    /// the path, so a mount inside another is not the other, whatever host
    /// directories they stand for.
    #[test]
    fn two_paths_are_on_one_mount_when_the_same_one_owns_both() {
        let table = table_of(&[("/a", "/host", false), ("/a/in", "/host/in", false), ("/b", "/host", true)]);
        for (x, y, one) in [
            ("/a/x", "/a/y/z", true),
            ("/a", "/a/x", true),
            ("/a/x", "/a/in/x", false),
            ("/a/x", "/b/x", false),
            ("/a/x", "/x", false),
            ("/x", "/y", true),
        ] {
            assert_eq!(table.is_one_mount(x, y), one, "{x} and {y}");
            assert_eq!(table.is_one_mount(y, x), one, "{y} and {x}");
        }
    }

    /// The defect this crate was written for. `/mnt` read-only and `/mnt/rw`
    /// writable: asking for the longest *read-only* match found `/mnt` and
    /// refused every write under `/mnt/rw`. Asking whether the longest match
    /// is read-only cannot.
    #[test]
    fn a_writable_mount_nested_in_a_read_only_one_is_writable() {
        let table = table_of(&[("/mnt", "/host/ro", true), ("/mnt/rw", "/host/rw", false)]);
        assert!(table.is_read_only("/mnt/file"));
        assert!(
            !table.is_read_only("/mnt/rw/file"),
            "the nested mount is writable"
        );
        // And the other way round, which the old rule got right by accident.
        let table = table_of(&[("/mnt", "/host/rw", false), ("/mnt/ro", "/host/ro", true)]);
        assert!(!table.is_read_only("/mnt/file"));
        assert!(table.is_read_only("/mnt/ro/file"));
        // A path under no mount at all is not read-only.
        assert!(!table.is_read_only("/elsewhere"));
    }

    #[test]
    fn a_path_that_climbs_out_does_not_match_the_mount_it_started_in() {
        // "/mnt/../etc/passwd" is /etc/passwd, and rewriting it under the
        // mount's host directory would have escaped that directory.
        let normalized = bindpath::normalize("/mnt/../etc/passwd", MAX_PATH).unwrap();
        let table = table_of(&[("/mnt", "/host", false)]);
        assert_eq!(normalized, "/etc/passwd");
        assert_eq!(table.translate(&normalized), None);
    }

    #[test]
    fn a_mount_at_the_root_contains_everything() {
        let table = table_of(&[("/", "/host", true)]);
        assert!(table.is_read_only("/anything/at/all"));
        assert_eq!(table.translate("/etc"), Some("/host/etc".into()));
        assert_eq!(table.translate("/"), Some("/host".into()));
    }

    /// A host path of `/` keeps its slash — the empty string is not a path —
    /// and joining must not then produce `//etc`.
    #[test]
    fn a_host_root_does_not_produce_a_double_slash() {
        let table = table_of(&[("/mnt", "/", false)]);
        assert_eq!(table.translate("/mnt/etc"), Some("/etc".into()));
        assert_eq!(table.resolve("/etc"), Some("/mnt/etc".into()));
    }

    #[test]
    fn a_guest_root_does_not_produce_a_double_slash() {
        let table = table_of(&[("/", "/host", false)]);
        assert_eq!(table.resolve("/host/etc"), Some("/etc".into()));
    }

    #[test]
    fn a_host_path_reverses_to_the_longest_mount_that_holds_it() {
        let table = table_of(&[("/outer", "/host/a", false), ("/inner", "/host/a/b", false)]);
        assert_eq!(table.resolve("/host/a/b/file"), Some("/inner/file".into()));
        assert_eq!(
            table.resolve("/host/a/c/file"),
            Some("/outer/c/file".into())
        );
        assert_eq!(table.resolve("/host/z"), None);
        // At a component boundary: /host/ab is not under /host/a.
        assert_eq!(table.resolve("/host/ab"), None);
    }

    /// `F_GETPATH` answers `/private/var/…` for a mount registered at `/var/…`
    /// on iOS. Without this every descriptor inside such a mount reversed to
    /// nothing.
    #[test]
    fn a_var_mount_matches_the_private_var_the_host_reports() {
        let table = table_of(&[("/guest", "/var/mobile/x", false)]);
        assert_eq!(
            table.resolve("/private/var/mobile/x/file"),
            Some("/guest/file".into())
        );
        assert_eq!(
            table.resolve("/var/mobile/x/file"),
            Some("/guest/file".into())
        );
        // Still a component boundary after the prefix is stripped.
        assert_eq!(table.resolve("/private/var/mobile/xyz"), None);
    }

    /// A mount whose host directory *contains* the fakefs data directory would
    /// reverse-map every rootfs-internal descriptor to a guest path under
    /// itself, which corrupts execve and metadata lookups.
    #[test]
    fn a_mount_containing_the_rootfs_reverses_nothing() {
        let mut table = table_of(&[("/all", "/host", false)]);
        assert_eq!(
            table.resolve("/host/data/bin/sh"),
            Some("/all/data/bin/sh".into()),
            "no rootfs registered: the suppression is off"
        );
        table.set_rootfs_data(Some("/host/data"));
        assert_eq!(table.resolve("/host/data/bin/sh"), None);
        // The forward direction is unaffected — only reversing is ambiguous.
        assert_eq!(
            table.translate("/all/data/bin/sh"),
            Some("/host/data/bin/sh".into())
        );
        // A sibling prefix is not an ancestor: /host2 does not contain
        // /host/data even though the two strings share one.
        let mut table = table_of(&[("/all", "/host2", false)]);
        table.set_rootfs_data(Some("/host/data"));
        assert_eq!(table.resolve("/host2/file"), Some("/all/file".into()));
    }

    /// A trailing slash on the registered rootfs path must not defeat the
    /// boundary comparison. The C stripped it "defensively"; here it is the
    /// same normalisation the host paths get.
    #[test]
    fn a_trailing_slash_on_the_rootfs_path_still_suppresses() {
        let mut table = table_of(&[("/all", "/host", false)]);
        table.set_rootfs_data(Some("/host/data/"));
        assert_eq!(table.resolve("/host/data/bin/sh"), None);
    }

    #[test]
    fn registering_the_same_guest_path_twice_replaces_it() {
        let mut table = table_of(&[("/mnt", "/host/one", false)]);
        assert_eq!(
            table.insert("/mnt".into(), "/host/one".into(), false),
            Ok(false),
            "the same host path is not a change"
        );
        assert_eq!(
            table.insert("/mnt".into(), "/host/two".into(), true),
            Ok(true),
            "a different host path is"
        );
        assert_eq!(table.len(), 1);
        assert_eq!(table.translate("/mnt/f"), Some("/host/two/f".into()));
        assert!(table.is_read_only("/mnt/f"));
    }

    #[test]
    fn unregistering_takes_only_the_exact_mount() {
        let mut table = table_of(&[("/mnt", "/host/a", false), ("/mnt/sub", "/host/b", false)]);
        assert!(table.remove("/mnt/nothing").is_none());
        let removed = table.remove("/mnt/sub").expect("the nested mount");
        assert_eq!(removed.host_path, "/host/b");
        assert_eq!(table.len(), 1);
        // And what was routed through it falls back to the outer mount.
        assert_eq!(
            table.translate("/mnt/sub/file"),
            Some("/host/a/sub/file".into())
        );
    }

    /// The C stored the host path as given and then concatenated, so a host
    /// path ending in a slash produced `//` in every translated path — and,
    /// worse, the reverse direction's prefix comparison never matched what
    /// `F_GETPATH` reports.
    #[test]
    fn a_trailing_slash_on_a_host_path_does_not_survive() {
        let table = table_of(&[("/mnt", "/host/a/", false)]);
        assert_eq!(table.translate("/mnt/f"), Some("/host/a/f".into()));
        assert_eq!(table.resolve("/host/a/f"), Some("/mnt/f".into()));
    }

    #[test]
    fn clearing_leaves_nothing_to_match() {
        let mut table = table_of(&[("/mnt", "/host", true)]);
        table.clear();
        assert!(table.is_empty());
        assert!(!table.is_read_only("/mnt/f"));
        assert_eq!(table.translate("/mnt/f"), None);
        assert_eq!(table.resolve("/host/f"), None);
    }

    /// Which names a removal and a rename may not take: the point itself, and
    /// for a rename anything it would carry the point away with.
    #[test]
    fn a_point_is_known_from_its_own_path_and_from_above() {
        let table = table_of(&[("/a/b", "/host", false), ("/a/b/c/d", "/other", true)]);
        for (path, point, holds) in [
            ("/a/b", true, true),
            ("/a/b/c/d", true, true),
            ("/a", false, true),
            ("/", false, true),
            ("/a/b/c", false, true),
            ("/a/b/x", false, false),
            ("/a/bb", false, false),
            ("/a/b/c/d/e", false, false),
        ] {
            assert_eq!((table.is_point(path), table.holds_point(path)), (point, holds), "{path}");
        }
    }

    #[test]
    fn root_read_only_mount_has_no_read_only_parent_and_respects_owner_and_case() {
        let mut table = Table::default();
        table
            .insert_for(Mount {
                owner: 1,
                path: "/".into(),
                guest_path: "/".into(),
                host_path: "/host-root".into(),
                read_only: true,
                guest_case_insensitive: true,
                host_case_insensitive: true,
            })
            .unwrap();
        let root_info = table.inspect_for(1, b"/");
        assert!(root_info.is_point);
        assert!(root_info.holds_point);
        assert!(!root_info.parent_read_only, "root has no parent mount");
        assert!(root_info.read_only);

        let mut scoped = Table::default();
        scoped
            .insert_for(Mount {
                owner: 1,
                path: "/mnt/ro".into(),
                guest_path: "/mnt/ro".into(),
                host_path: "/host-ro".into(),
                read_only: true,
                guest_case_insensitive: true,
                host_case_insensitive: true,
            })
            .unwrap();
        scoped
            .insert_for(Mount {
                owner: 1,
                path: "/mnt/ro/in".into(),
                guest_path: "/mnt/ro/in".into(),
                host_path: "/host-in".into(),
                read_only: false,
                guest_case_insensitive: true,
                host_case_insensitive: true,
            })
            .unwrap();
        // Case-insensitive match on owner 1.
        let inner = scoped.inspect_for(1, b"/MNT/RO/IN");
        assert!(inner.is_point);
        assert!(inner.parent_read_only);
        assert!(!inner.read_only);
        // Owner 2 (e.g. /dev/shm) sees nothing.
        let other = scoped.inspect_for(2, b"/mnt/ro");
        assert!(!other.is_point && !other.holds_point && !other.read_only && other.host_path.is_none());
    }
}
