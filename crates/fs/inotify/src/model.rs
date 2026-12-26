//! Inotify watch state, event queueing and guest wire encoding.

use std::collections::{HashMap, VecDeque};
use std::ffi::c_int;

/// Bytes before the name.
const HDR: usize = 16;

// The events a watch may ask for.
pub const IN_ACCESS: u32 = 0x0000_0001;
pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const IN_CLOSE_NOWRITE: u32 = 0x0000_0010;
pub const IN_OPEN: u32 = 0x0000_0020;
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
/// Everything a watch may name.
pub const IN_ALL_EVENTS: u32 = 0x0000_0fff;

// Bits the kernel sets on an event, which a watch does not ask for.
pub const IN_UNMOUNT: u32 = 0x0000_2000;
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
pub const IN_IGNORED: u32 = 0x0000_8000;
pub const IN_ISDIR: u32 = 0x4000_0000;

// Modifiers a watch may pass alongside the events.
pub const IN_ONLYDIR: u32 = 0x0100_0000;
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
pub const IN_MASK_ADD: u32 = 0x2000_0000;
pub const IN_ONESHOT: u32 = 0x8000_0000;
pub const IN_MODIFIERS: u32 =
    IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK | IN_MASK_CREATE | IN_MASK_ADD | IN_ONESHOT;

use guest_errno::c_int_::{EEXIST, EINVAL};

/// How many events one instance will hold before it starts dropping them.
/// Linux's default `max_queued_events` is 16384 and it reports the loss with a
/// single `IN_Q_OVERFLOW` rather than growing without bound, which a guest that
/// stops reading could otherwise make it do.
pub const MAX_QUEUED: usize = 16384;

/// The name a record carries, and the bytes it occupies.
///
/// `len` is the name field's length — the NUL and the padding included — not
/// the record's. A reader adds `sizeof(struct inotify_event)` to it to find the
/// next event.
fn name_field_len(name: &[u8]) -> usize {
    if name.is_empty() {
        // An event about the watched thing itself carries no name at all, and
        // `len` is 0 rather than a lone padded NUL.
        0
    } else {
        (name.len() + 1).next_multiple_of(HDR)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name: Vec<u8>,
}

impl Event {
    /// The bytes this record occupies.
    pub fn size(&self) -> usize {
        HDR + name_field_len(&self.name)
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        let field = name_field_len(&self.name);
        out.extend_from_slice(&self.wd.to_le_bytes());
        out.extend_from_slice(&self.mask.to_le_bytes());
        out.extend_from_slice(&self.cookie.to_le_bytes());
        out.extend_from_slice(&(field as u32).to_le_bytes());
        let start = out.len();
        out.extend_from_slice(&self.name);
        // NUL and padding, all zero.
        out.resize(start + field, 0);
    }
}

#[derive(Debug)]
struct Watch {
    mask: u32,
    file: File,
}

/// What a set of watches asked for between them.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Wants {
    /// Of anything. A watch always wants `IN_IGNORED`, which it is told without
    /// asking.
    pub any: u32,
    /// By the watches on directories, which hear about what is in them: only
    /// they are told a name.
    pub by_name: u32,
}

impl Wants {
    pub fn of(file: File, mask: u32) -> Wants {
        Wants { any: mask | IN_IGNORED, by_name: if file.is_dir { mask } else { 0 } }
    }

    pub fn and(self, other: Wants) -> Wants {
        Wants { any: self.any | other.any, by_name: self.by_name | other.by_name }
    }
}

/// A file, as `stat` names it.
///
/// **What a watch is on**, as Linux's mark is on the inode: the watch follows
/// the file through a rename of it or of anything above it, hears about it by
/// any of its names, and ends with it. Until 2026-12-25 a watch was on a path,
/// so a moved file took nothing with it and a new file at the old name
/// inherited its watch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Inode {
    pub ino: u64,
    /// `st_dev`, in `stat`'s encoding.
    pub dev: u64,
}

/// One watch as `/proc/<pid>/fdinfo` lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed {
    pub wd: i32,
    /// `inotify_mark_user_mask`: the events, and of the modifiers only the two
    /// a mark keeps, `IN_ONESHOT` and `IN_EXCL_UNLINK`.
    pub mask: u32,
    pub inode: Inode,
}

/// A name: the directory it is in, if anybody could tell, and what it is
/// there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name<'a> {
    pub dir: Option<Inode>,
    pub name: &'a [u8],
}

impl Name<'_> {
    /// No name, or none anybody could tell: no directory's watch hears.
    pub const NONE: Name<'static> = Name { dir: None, name: b"" };
}

/// The file something happened to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct File {
    pub inode: Inode,
    pub is_dir: bool,
}

/// Something that happened, as the filesystem calls know it. Which watches hear
/// of it, under what masks and in what order, is [`Instance::report`]'s: a
/// caller that chose the masks told a directory's watch that the directory had
/// been deleted, and the file's own watch nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change<'a> {
    /// A name was made. `linked`: for a file that had one already.
    Made { at: Name<'a>, file: File, linked: bool },
    /// A name was removed. `gone`: it was the last, so the file is gone too.
    /// Linux says so once the file is closed as well; here that is not waited
    /// for.
    Removed { at: Name<'a>, file: File, gone: bool },
    /// A name was moved, over `replaced` if there was something there, which is
    /// `gone` if that was its last name. An exchange is two of these.
    Moved { from: Name<'a>, to: Name<'a>, file: File, replaced: Option<(File, bool)> },
    /// The file itself: `IN_MODIFY`, `IN_ATTRIB` or `IN_CLOSE_WRITE`.
    Touched { at: Name<'a>, file: File, mask: u32 },
}

/// Pairs the two halves of a rename.
///
/// Linux uses one cookie per rename so a watcher can match `IN_MOVED_FROM` with
/// `IN_MOVED_TO`; any value will do as long as it does not repeat while both
/// halves are still queued.
fn next_cookie() -> u32 {
    static COOKIE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    loop {
        let c = COOKIE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if c != 0 {
            return c;
        }
    }
}

/// One inotify descriptor.
#[derive(Debug, Default)]
pub struct Instance {
    watches: HashMap<i32, Watch>,
    /// Reverse index, so adding a watch for a file already watched updates it
    /// rather than handing out a second descriptor — which is what Linux does
    /// and what the caller relies on to avoid duplicate events.
    by_inode: HashMap<Inode, i32>,
    next_wd: i32,
    queue: VecDeque<Event>,
    /// `IN_Q_OVERFLOW` is in the queue, once: what is lost after it has been
    /// read is told again.
    overflowed: bool,
}

/// Whether a mask names something to watch for, and nothing this kernel does
/// not have.
///
/// It is a function rather than the first four lines of `add_watch` because the
/// **syscall** has to apply it before it does anything else: Linux validates the
/// mask ahead of the descriptor and the path, so
/// `inotify_add_watch(-1, "/tmp", 0)` is `EINVAL` and not `EBADF`. Two copies of
/// the rule would be two chances to disagree about which bits exist.
pub fn check_mask(mask: u32) -> Result<(), c_int> {
    // Linux's test is `!(mask & ALL_INOTIFY_BITS)`, and `ALL_INOTIFY_BITS`
    // includes the **modifiers** — so `IN_ONLYDIR` on its own is accepted and
    // makes a watch that can never fire. This asked for an *event* bit, which is
    // the rule somebody would write down, and refused it.
    //
    // Measured rather than read: `tests/guest/src/bin/inotify_probe.rs` sweeps
    // eight masks against a real kernel, and this was the one that differed. The
    // caller that reaches it is one building a mask at run time whose event bits
    // all turned out to be zero — refusing tells it the arguments are wrong when
    // Linux tells it nothing is being watched for, which is a different bug to
    // go looking for.
    if mask & (IN_ALL_EVENTS | IN_MODIFIERS) == 0 || mask & !(IN_ALL_EVENTS | IN_MODIFIERS) != 0 {
        return Err(EINVAL);
    }
    if mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
        // Contradictory: one says update the existing watch, the other says
        // fail if there is one.
        return Err(EINVAL);
    }
    Ok(())
}

impl Instance {
    pub fn new() -> Self {
        Instance {
            next_wd: 1,
            ..Default::default()
        }
    }

    /// Adds or updates a watch on `file`. Answers the watch descriptor, or a
    /// negative errno.
    pub fn add_watch(&mut self, file: File, mask: u32) -> c_int {
        if let Err(e) = check_mask(mask) {
            return e;
        }
        if let Some(&wd) = self.by_inode.get(&file.inode) {
            if mask & IN_MASK_CREATE != 0 {
                return EEXIST;
            }
            let watch = self
                .watches
                .get_mut(&wd)
                .expect("by_inode names a live watch");
            watch.mask = if mask & IN_MASK_ADD != 0 {
                watch.mask | (mask & !IN_MASK_ADD)
            } else {
                mask
            };
            return wd;
        }
        let wd = self.next_wd;
        // Never reused, so a stale descriptor is refused rather than silently
        // naming whatever was watched next.
        self.next_wd += 1;
        self.watches.insert(wd, Watch { mask, file });
        self.by_inode.insert(file.inode, wd);
        wd
    }

    pub fn rm_watch(&mut self, wd: i32) -> c_int {
        match self.watches.remove(&wd) {
            Some(watch) => {
                self.by_inode.remove(&watch.file.inode);
                // Linux reports the removal to the reader.
                self.push_raw(Event {
                    wd,
                    mask: IN_IGNORED,
                    cookie: 0,
                    name: Vec::new(),
                });
                0
            }
            None => EINVAL,
        }
    }

    fn push_raw(&mut self, event: Event) {
        if self.queue.len() >= MAX_QUEUED {
            // One overflow marker, not one per dropped event.
            if !self.overflowed {
                self.overflowed = true;
                self.queue.push_back(Event {
                    wd: -1,
                    mask: IN_Q_OVERFLOW,
                    cookie: 0,
                    name: Vec::new(),
                });
            }
            return;
        }
        // Linux coalesces an event that is identical to the one already at the
        // tail, which is what stops a program writing in a loop from filling
        // the queue with IN_MODIFY.
        if self.queue.back() == Some(&event) {
            return;
        }
        self.queue.push_back(event);
    }

    /// Queue `mask` for the watch on `inode`, if there is one and it asked.
    fn deliver(&mut self, inode: Inode, mask: u32, cookie: u32, name: &[u8]) {
        let Some(&wd) = self.by_inode.get(&inode) else {
            return;
        };
        let asked = self.watches[&wd].mask;
        if asked & mask & IN_ALL_EVENTS == 0 {
            return;
        }
        self.push_raw(Event { wd, mask, cookie, name: name.to_vec() });
        if asked & IN_ONESHOT != 0 {
            self.rm_watch(wd);
        }
    }

    /// To the watch on the directory `at` is in, with the name.
    fn tell_directory(&mut self, at: Name<'_>, mask: u32, cookie: u32) {
        if let Some(dir) = at.dir {
            self.deliver(dir, mask, cookie, at.name);
        }
    }

    /// To the watch on the file itself, which knows what it is watching: no
    /// name.
    fn tell_file(&mut self, file: File, mask: u32) {
        self.deliver(file.inode, mask, 0, b"");
    }

    /// The file is gone, and its watch with it -- `IN_IGNORED`, whether or not
    /// the watch had asked to hear why.
    fn end(&mut self, file: File) {
        self.tell_file(file, IN_DELETE_SELF);
        if let Some(&wd) = self.by_inode.get(&file.inode) {
            self.rm_watch(wd);
        }
    }

    /// Tells every watch that a change is about. Answers whether any was, so
    /// that the caller knows to wake the reader.
    ///
    /// Two watches can be interested in one change: the one on the directory,
    /// which hears about a name, and the one on the file. The masks and their
    /// order are Linux 7.4's, measured by `inotify_events`' `who-hears-what`.
    pub fn report(&mut self, change: &Change<'_>) -> bool {
        let before = (self.queue.len(), self.overflowed);
        // `IN_ISDIR` goes with an event about a directory, except that it was
        // removed or moved, which its own watch already knows.
        let isdir = |file: File| if file.is_dir { IN_ISDIR } else { 0 };
        match *change {
            Change::Made { at, file, linked } => {
                if linked {
                    self.tell_file(file, IN_ATTRIB);
                }
                self.tell_directory(at, IN_CREATE | isdir(file), 0);
            }
            Change::Removed { at, file, gone } => {
                // Its link count changed. A directory's is not reported.
                if !file.is_dir {
                    self.tell_file(file, IN_ATTRIB);
                }
                if gone {
                    self.end(file);
                }
                self.tell_directory(at, IN_DELETE | isdir(file), 0);
            }
            Change::Moved { from, to, file, replaced } => {
                let cookie = next_cookie();
                self.tell_directory(from, IN_MOVED_FROM | isdir(file), cookie);
                self.tell_directory(to, IN_MOVED_TO | isdir(file), cookie);
                if let Some((old, _)) = replaced {
                    self.tell_file(old, IN_ATTRIB | isdir(old));
                }
                self.tell_file(file, IN_MOVE_SELF);
                if let Some((old, true)) = replaced {
                    self.end(old);
                }
            }
            Change::Touched { at, file, mask } => {
                self.tell_directory(at, mask | isdir(file), 0);
                self.tell_file(file, mask | isdir(file));
            }
        }
        before != (self.queue.len(), self.overflowed)
    }

    /// What the watches here ask for, for [`crate::wanted`].
    pub fn wants(&self) -> Wants {
        self.watches.values().fold(Wants::default(), |all, w| all.and(Wants::of(w.file, w.mask)))
    }

    /// The watches, newest first: Linux puts each new mark at the head of
    /// the group's list, and descriptors are never reused, so that is
    /// descending `wd`.
    pub fn listing(&self) -> Vec<Listed> {
        let mut out: Vec<Listed> = self
            .watches
            .iter()
            .map(|(&wd, w)| Listed {
                wd,
                mask: w.mask & (IN_ALL_EVENTS | IN_ONESHOT | IN_EXCL_UNLINK),
                inode: w.file.inode,
            })
            .collect();
        out.sort_by_key(|w| std::cmp::Reverse(w.wd));
        out
    }

    pub fn has_events(&self) -> bool {
        !self.queue.is_empty()
    }

    /// Fills `cap` bytes with whole records, removing them from the queue.
    ///
    /// Answers the bytes written, or `EINVAL` when the buffer is too small for
    /// the event at the head — which is what Linux answers, rather than 0,
    /// because 0 from a read means end of file and an inotify descriptor never
    /// ends.
    pub fn read_into(&mut self, cap: usize) -> Result<Vec<u8>, c_int> {
        if self.queue.front().is_some_and(|first| first.size() > cap) {
            return Err(EINVAL);
        }
        let mut out = Vec::new();
        while let Some(event) = self.queue.pop_front_if(|e| out.len() + e.size() <= cap) {
            if event.mask == IN_Q_OVERFLOW {
                self.overflowed = false;
            }
            event.encode_into(&mut out);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_listing_is_newest_first_with_the_marks_own_bits() {
        let mut inst = Instance::new();
        let file = |ino| File { inode: Inode { ino, dev: 0x2d }, is_dir: false };
        let a = file(7);
        inst.add_watch(a, IN_CREATE | IN_ONLYDIR);
        inst.add_watch(file(9), IN_MODIFY | IN_ONESHOT);
        inst.add_watch(a, IN_DELETE | IN_MASK_ADD);
        let got = inst.listing();
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].wd, got[0].mask, got[0].inode.ino), (2, IN_MODIFY | IN_ONESHOT, 9));
        assert_eq!((got[1].wd, got[1].mask, got[1].inode), (1, IN_CREATE | IN_DELETE, a.inode));
    }

    fn read_all(inst: &mut Instance) -> Vec<u8> {
        inst.read_into(1 << 16).unwrap()
    }

    /// The mask rule is a function of its own so that `sys_inotify_add_watch`
    /// can apply it **first** — Linux validates the mask ahead of the descriptor
    /// and the path, so `inotify_add_watch(-1, "/tmp", 0)` is `EINVAL` and not
    /// `EBADF`, and `(-1, NULL, IN_ATTRIB)` is `EBADF` and not `EFAULT`. Both
    /// were the wrong way round here until `table_probe` compared them.
    #[test]
    fn a_mask_names_something_to_watch_for() {
        assert_eq!(check_mask(0), Err(EINVAL), "no bit at all");
        // A modifier with no event to modify makes a watch that can never fire,
        // and Linux accepts it: its test is against the whole set of bits it
        // knows, modifiers included. Measured by `inotify_probe`, which is the
        // only reason this reads the way it does rather than the way it looks
        // like it should.
        assert_eq!(
            check_mask(IN_ONLYDIR),
            Ok(()),
            "a modifier alone is a watch that never fires, not an error"
        );
        assert_eq!(
            check_mask(IN_ATTRIB | 0x1000),
            Err(EINVAL),
            "a bit this kernel has no name for"
        );
        assert_eq!(
            check_mask(IN_ATTRIB | IN_MASK_ADD | IN_MASK_CREATE),
            Err(EINVAL),
            "update the existing watch, and fail if there is one"
        );

        assert_eq!(check_mask(IN_ATTRIB), Ok(()));
        assert_eq!(check_mask(IN_ALL_EVENTS), Ok(()));
        assert_eq!(check_mask(IN_CREATE | IN_ONLYDIR | IN_ONESHOT), Ok(()));
    }

    /// The offsets a guest reads by.
    #[test]
    fn the_record_is_the_one_a_guest_expects() {
        assert_eq!(HDR, 16);
        let mut out = Vec::new();
        Event {
            wd: 3,
            mask: IN_CREATE,
            cookie: 0,
            name: b"hi".to_vec(),
        }
        .encode_into(&mut out);
        assert_eq!(i32::from_le_bytes(out[0..4].try_into().unwrap()), 3);
        assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()), IN_CREATE);
        assert_eq!(u32::from_le_bytes(out[8..12].try_into().unwrap()), 0);
        // len is the *name field's* length, not the record's.
        assert_eq!(u32::from_le_bytes(out[12..16].try_into().unwrap()), 16);
        assert_eq!(out.len(), 32);
        assert_eq!(&out[16..18], b"hi");
        assert!(
            out[18..].iter().all(|&b| b == 0),
            "NUL and padding are zero"
        );
    }

    #[test]
    fn an_event_about_the_watch_itself_carries_no_name() {
        let mut out = Vec::new();
        Event {
            wd: 1,
            mask: IN_IGNORED,
            cookie: 0,
            name: Vec::new(),
        }
        .encode_into(&mut out);
        assert_eq!(out.len(), 16);
        assert_eq!(u32::from_le_bytes(out[12..16].try_into().unwrap()), 0);
    }

    fn ino(ino: u64) -> Inode {
        Inode { ino, dev: 1 }
    }
    const DIR: u64 = 1;
    const FILE: u64 = 2;
    /// [`DIR`], or a file, to put a watch on.
    fn on(n: u64) -> File {
        File { inode: ino(n), is_dir: n == DIR }
    }

    fn at(name: &str) -> Name<'_> {
        Name { dir: Some(ino(DIR)), name: name.as_bytes() }
    }
    fn file(n: u64) -> File {
        File { inode: ino(n), is_dir: false }
    }
    fn made(name: &str) -> Change<'_> {
        Change::Made { at: at(name), file: file(FILE), linked: false }
    }
    fn written(name: &str) -> Change<'_> {
        Change::Touched { at: at(name), file: file(FILE), mask: IN_MODIFY }
    }

    /// `(wd, mask, name)` for everything queued.
    fn heard(inst: &mut Instance) -> Vec<(i32, u32, String)> {
        std::mem::take(&mut inst.queue)
            .into_iter()
            .map(|e| (e.wd, e.mask, String::from_utf8(e.name).unwrap()))
            .collect()
    }

    #[test]
    fn records_follow_one_another_by_the_length_a_reader_computes() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_CREATE);
        for name in ["a", "bbbbbbbbbbbbbbb", "c"] {
            inst.report(&made(name));
        }
        let buf = read_all(&mut inst);
        let mut at = 0usize;
        let mut names = Vec::new();
        while at < buf.len() {
            let len = u32::from_le_bytes(buf[at + 12..at + 16].try_into().unwrap()) as usize;
            let name = &buf[at + 16..at + 16 + len];
            let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
            names.push(String::from_utf8_lossy(&name[..end]).into_owned());
            at += 16 + len;
        }
        assert_eq!(names, ["a", "bbbbbbbbbbbbbbb", "c"]);
        assert_eq!(at, buf.len(), "the last record ends exactly at the end");
    }

    #[test]
    fn a_directorys_watch_hears_about_its_names_and_only_what_it_asked() {
        let mut inst = Instance::new();
        assert_eq!(inst.add_watch(on(DIR), IN_CREATE | IN_DELETE), 1);
        assert!(inst.report(&made("f")));
        assert!(!inst.report(&written("f")), "not asked for");
        assert!(inst.report(&Change::Removed { at: at("f"), file: file(FILE), gone: true }));
        let elsewhere = Name { dir: Some(ino(9)), name: b"f" };
        assert!(!inst.report(&Change::Made { at: elsewhere, file: file(FILE), linked: false }));
        assert_eq!(heard(&mut inst), [(1, IN_CREATE, "f".into()), (1, IN_DELETE, "f".into())]);
    }

    #[test]
    fn a_files_watch_hears_about_itself_without_a_name() {
        let mut inst = Instance::new();
        inst.add_watch(on(FILE), IN_MODIFY);
        // By a descriptor whose name nobody could tell, too.
        assert!(inst.report(&Change::Touched { at: Name::NONE, file: file(FILE), mask: IN_MODIFY }));
        let buf = read_all(&mut inst);
        assert_eq!(buf.len(), 16, "no name field");
        assert_eq!(u32::from_le_bytes(buf[4..8].try_into().unwrap()), IN_MODIFY);
    }

    /// The defect: the directory was told `IN_DELETE_SELF` and `IN_MOVE_SELF`,
    /// with the file's name, and the file's own watch was told nothing.
    #[test]
    fn being_removed_or_moved_is_told_to_the_file_and_not_to_its_directory() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_ALL_EVENTS);
        inst.add_watch(on(FILE), IN_ALL_EVENTS);
        inst.report(&Change::Moved { from: at("a"), to: at("b"), file: file(FILE), replaced: None });
        assert_eq!(
            heard(&mut inst),
            [(1, IN_MOVED_FROM, "a".into()), (1, IN_MOVED_TO, "b".into()), (2, IN_MOVE_SELF, String::new())]
        );
        inst.report(&Change::Removed { at: at("b"), file: file(FILE), gone: true });
        assert_eq!(
            heard(&mut inst),
            [
                (2, IN_ATTRIB, String::new()),
                (2, IN_DELETE_SELF, String::new()),
                (2, IN_IGNORED, String::new()),
                (1, IN_DELETE, "b".into()),
            ]
        );
        assert_eq!(inst.rm_watch(2), EINVAL, "the watch went with the file");
        // A new file is a new file, whatever it is called.
        inst.report(&Change::Touched { at: Name::NONE, file: file(3), mask: IN_MODIFY });
        assert!(!inst.has_events());
    }

    /// What a watcher needs to pair the halves of one rename and not of two.
    #[test]
    fn the_two_halves_of_a_rename_share_a_cookie_nothing_else_has() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_ALL_EVENTS);
        for (a, b) in [("a", "b"), ("b", "a")] {
            inst.report(&Change::Moved { from: at(a), to: at(b), file: file(FILE), replaced: None });
        }
        let cookies: Vec<u32> = inst.queue.iter().map(|e| e.cookie).collect();
        assert_eq!(cookies.len(), 4);
        assert!(cookies[0] == cookies[1] && cookies[2] == cookies[3], "{cookies:?}");
        assert!(cookies[0] != cookies[2] && !cookies.contains(&0), "{cookies:?}");
    }

    #[test]
    fn a_file_with_another_name_keeps_its_watch() {
        let mut inst = Instance::new();
        inst.add_watch(on(FILE), IN_DELETE_SELF | IN_ATTRIB);
        inst.report(&Change::Removed { at: at("a"), file: file(FILE), gone: false });
        inst.report(&Change::Touched { at: at("b"), file: file(FILE), mask: IN_ATTRIB });
        assert_eq!(heard(&mut inst).len(), 1, "the same event twice in a row is one");
        assert_eq!(inst.rm_watch(1), 0);
    }

    #[test]
    fn a_replaced_file_ends_and_the_one_that_took_its_name_goes_on() {
        let mut inst = Instance::new();
        inst.add_watch(on(FILE), IN_ALL_EVENTS);
        inst.add_watch(on(3), IN_MODIFY);
        inst.report(&Change::Moved { from: at("new"), to: at("f"), file: file(FILE), replaced: Some((file(3), true)) });
        assert_eq!(heard(&mut inst), [(1, IN_MOVE_SELF, String::new()), (2, IN_IGNORED, String::new())]);
        inst.report(&written("f"));
        assert_eq!(heard(&mut inst), [(1, IN_MODIFY, String::new())]);
    }

    #[test]
    fn a_directory_says_so() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_ALL_EVENTS);
        inst.add_watch(on(5), IN_ALL_EVENTS);
        let sub = File { inode: ino(5), is_dir: true };
        inst.report(&Change::Moved { from: at("a"), to: at("b"), file: sub, replaced: None });
        inst.report(&Change::Touched { at: at("b"), file: sub, mask: IN_ATTRIB });
        inst.report(&Change::Removed { at: at("b"), file: sub, gone: true });
        let masks: Vec<_> = heard(&mut inst).into_iter().map(|e| (e.0, e.1)).collect();
        assert_eq!(
            masks,
            [
                (1, IN_MOVED_FROM | IN_ISDIR),
                (1, IN_MOVED_TO | IN_ISDIR),
                (2, IN_MOVE_SELF),
                (1, IN_ATTRIB | IN_ISDIR),
                (2, IN_ATTRIB | IN_ISDIR),
                (2, IN_DELETE_SELF),
                (2, IN_IGNORED),
                (1, IN_DELETE | IN_ISDIR),
            ]
        );
    }

    #[test]
    fn watching_the_same_file_twice_updates_the_watch() {
        let mut inst = Instance::new();
        let a = inst.add_watch(on(DIR), IN_CREATE);
        let b = inst.add_watch(on(DIR), IN_MODIFY);
        assert_eq!(a, b, "the same descriptor");
        assert!(!inst.report(&made("f")), "replaced, not added");
        assert!(inst.report(&written("f")));
    }

    #[test]
    fn in_mask_add_unions_instead_of_replacing() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_CREATE);
        inst.add_watch(on(DIR), IN_MODIFY | IN_MASK_ADD);
        assert!(inst.report(&made("f")));
        assert!(inst.report(&written("f")));
    }

    #[test]
    fn in_mask_create_refuses_an_existing_watch() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_CREATE);
        assert_eq!(inst.add_watch(on(DIR), IN_CREATE | IN_MASK_CREATE), EEXIST);
        assert_eq!(inst.add_watch(on(9), IN_CREATE | IN_MASK_CREATE), 2);
    }

    /// What the filesystem calls ask before they look anything up.
    #[test]
    fn what_is_wanted_is_what_the_watches_asked_for() {
        let mut inst = Instance::new();
        assert_eq!(inst.wants(), Wants::default());
        inst.add_watch(on(DIR), IN_CREATE);
        inst.add_watch(on(FILE), IN_MODIFY);
        // The writes are the file's watch's: nobody is told a name for one.
        assert_eq!(inst.wants(), Wants { any: IN_CREATE | IN_MODIFY | IN_IGNORED, by_name: IN_CREATE });
        inst.add_watch(on(DIR), IN_MODIFY | IN_MASK_ADD);
        assert_eq!(inst.wants().by_name & IN_ALL_EVENTS, IN_CREATE | IN_MODIFY);
    }

    #[test]
    fn a_mask_naming_no_bit_this_kernel_knows_is_refused() {
        let mut inst = Instance::new();
        assert_eq!(inst.add_watch(on(DIR), 0), EINVAL);
        assert_eq!(
            inst.add_watch(on(DIR), 0x0001_0000),
            EINVAL,
            "a bit that is neither an event nor a modifier"
        );
        // A modifier on its own is a watch, not an error -- Linux's rule, and
        // `inotify_probe` is where it came from. It gets a descriptor and never
        // reports anything.
        assert!(inst.add_watch(on(DIR), IN_MASK_ADD) > 0);
    }

    #[test]
    fn removing_a_watch_reports_it_and_then_refuses_the_descriptor() {
        let mut inst = Instance::new();
        let wd = inst.add_watch(on(DIR), IN_CREATE);
        assert_eq!(inst.rm_watch(wd), 0);
        let buf = read_all(&mut inst);
        assert_eq!(
            u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            IN_IGNORED
        );
        assert_eq!(inst.rm_watch(wd), EINVAL);
        // And it hears nothing more.
        assert!(!inst.report(&made("f")));
    }

    #[test]
    fn a_descriptor_is_never_reused() {
        let mut inst = Instance::new();
        let a = inst.add_watch(on(DIR), IN_CREATE);
        inst.rm_watch(a);
        let b = inst.add_watch(on(9), IN_CREATE);
        assert_ne!(a, b, "a stale wd must not name a new watch");
    }

    #[test]
    fn oneshot_fires_once_and_ends() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_CREATE | IN_ONESHOT);
        inst.add_watch(on(FILE), IN_MODIFY | IN_ONESHOT);
        for _ in 0..2 {
            inst.report(&made("a"));
            inst.report(&written("a"));
        }
        let masks: Vec<_> = heard(&mut inst).into_iter().map(|e| (e.0, e.1)).collect();
        assert_eq!(masks, [(1, IN_CREATE), (1, IN_IGNORED), (2, IN_MODIFY), (2, IN_IGNORED)]);
    }

    #[test]
    fn a_buffer_too_small_for_the_first_event_is_einval() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_CREATE);
        inst.report(&made("name"));
        assert_eq!(inst.read_into(8), Err(EINVAL));
        // Not zero: zero from a read means end of file, and this never ends.
        assert!(inst.read_into(32).unwrap().len() == 32);
    }

    #[test]
    fn a_read_returns_whole_records_only() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_CREATE);
        inst.report(&made("a"));
        inst.report(&made("b"));
        // Room for one and a bit.
        let buf = inst.read_into(40).unwrap();
        assert_eq!(buf.len(), 32, "one whole record, not one and a fragment");
        assert!(inst.has_events(), "the other is still queued");
        assert_eq!(read_all(&mut inst).len(), 32);
    }

    #[test]
    fn an_empty_queue_reads_nothing() {
        let mut inst = Instance::new();
        assert!(inst.read_into(4096).unwrap().is_empty());
        assert!(!inst.has_events());
    }

    #[test]
    fn a_repeated_event_is_coalesced() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_MODIFY);
        for _ in 0..100 {
            inst.report(&written("f"));
        }
        assert_eq!(read_all(&mut inst).len(), 32, "one record, not a hundred");
    }

    /// Each loss is told once: the marker is in the queue or it is not, whatever
    /// is behind it. It came only once until the queue had been emptied, so a
    /// reader that never quite caught up was told of the first loss alone.
    #[test]
    fn a_loss_after_the_marker_was_read_is_told_again() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_CREATE);
        let flood = |inst: &mut Instance, round: u32| {
            for i in 0..MAX_QUEUED + 100 {
                inst.report(&made(&format!("{round}.{i}")));
            }
        };
        flood(&mut inst, 1);
        inst.read_into(32 * MAX_QUEUED / 2).unwrap();
        for i in 0..3 {
            inst.report(&made(&format!("behind{i}")));
        }
        // To the marker and past it, and not to the end.
        inst.read_into(32 * MAX_QUEUED / 2 + 16).unwrap();
        assert_eq!(inst.queue.len(), 3);
        flood(&mut inst, 2);
        let markers = |inst: &Instance| inst.queue.iter().filter(|e| e.mask == IN_Q_OVERFLOW).count();
        assert_eq!(markers(&inst), 1);
        inst.read_into(usize::MAX).unwrap();
        assert_eq!(markers(&inst), 0);
    }

    /// A guest that stops reading must not be able to grow this without bound.
    #[test]
    fn a_full_queue_overflows_once() {
        let mut inst = Instance::new();
        inst.add_watch(on(DIR), IN_CREATE);
        for i in 0..MAX_QUEUED + 100 {
            inst.report(&made(&format!("f{i}")));
        }
        assert_eq!(inst.queue.len(), MAX_QUEUED + 1, "the cap plus one marker");
        let last = inst.queue.back().unwrap();
        assert_eq!(last.mask, IN_Q_OVERFLOW);
        assert_eq!(last.wd, -1);
    }
}
