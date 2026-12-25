//! A host directory stream: an owned `DIR *`.
//!
//! realfs lists a directory through the host's `readdir`, and a guest
//! positions the listing with `telldir`/`seekdir` cookies -- so the stream is
//! state that lives as long as the guest's description. It was an
//! `AtomicPtr<DIR>` on `struct fd` until 2026-09-29, closed by hand in
//! `realfs_close`, with every `readdir`, `telldir` and `seekdir` an `unsafe`
//! call on the raw pointer. This type is the one place that holds it.
//!
//! # A position is a count, and what was read is kept
//!
//! A cookie is how many entries come before it, and every entry read since the
//! last rewind is kept so that the count still means the same one after names
//! have been made and removed. A guest is given a cookie with every entry it
//! lists (`d_off`), so they have to cost nothing to make.
//!
//! The host's `telldir` made them until 2026-12-25. Darwin's allocates a record
//! for each position it gives out, keeps it until `closedir`, and looks through
//! all of them for the next -- so a listing cost its length squared: 28 us an
//! entry at 24,000 of them against 1.5 at 1,500, on an arm64 Mac.
//!
//! **Why not `rustix::fs::Dir`.** After one failed `readdir` it reports
//! end-of-directory for ever, where this kernel reports the error each time and
//! lets the guest decide.
//!
//! **The lock.** `readdir` on one `DIR` is not safe from two threads, and a
//! `tell`/`read`/`seek` sequence is one operation to a caller.
//! `sys_getdents64` holds the description's lock across a whole listing, which
//! covers the second; the `Mutex` here makes the first a property of the type
//! rather than of its callers.

use std::io;
use std::os::fd::{IntoRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::{Mutex, MutexGuard};

pub struct HostDir(Mutex<Stream>);

struct Stream {
    dir: NonNull<libc::DIR>,
    /// Every entry the host has given since the last rewind, in order.
    seen: Vec<Seen>,
    /// Their names, end to end.
    names: Vec<u8>,
    /// How many of `seen` come before the position. The host's own stream is
    /// always at the end of them.
    at: usize,
}

struct Seen {
    ino: u64,
    kind: u8,
    /// Where its name ends in `Stream::names`; it begins where the one before
    /// it ends.
    name_end: usize,
}

// SAFETY: a `DIR` is not tied to the thread that opened it, and every use of
// the pointer is under the mutex.
unsafe impl Send for HostDir {}
// SAFETY: as above -- `&HostDir` reaches the pointer only through the mutex.
unsafe impl Sync for HostDir {}

/// One entry, borrowed from the stream until the next read.
pub struct Entry<'a> {
    pub ino: u64,
    /// The host's `DT_*`, which is Linux's numbering.
    pub kind: u8,
    pub name: &'a [u8],
    /// Whether it was read before, and is what was there then: a name that has
    /// been removed since is still answered.
    pub again: bool,
}

impl Stream {
    /// Read one more entry from the host into `seen`. `false` at the end.
    ///
    /// `readdir` reports both "end" and "error" as null and tells them apart
    /// by `errno`, which it does not otherwise set -- so `errno` is cleared
    /// first.
    fn extend(&mut self) -> io::Result<bool> {
        // Reserve ahead of `readdir` so an allocation failure cannot drop an
        // entry already consumed from the host directory stream.
        let no_room = |_| io::Error::from_raw_os_error(libc::ENOMEM);
        self.seen.try_reserve(1).map_err(no_room)?;
        self.names.try_reserve(256).map_err(no_room)?;
        clear_errno();
        // SAFETY: the stream is open and `&mut self` makes this the only call.
        let dirent = unsafe { libc::readdir(self.dir.as_ptr()) };
        if dirent.is_null() {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(0) | None => Ok(false),
                _ => Err(err),
            };
        }
        // SAFETY: `readdir` answered a valid entry, which stays valid until
        // the next call on this stream.
        let d = unsafe { &*dirent };
        let name = unsafe { std::ffi::CStr::from_ptr(d.d_name.as_ptr()) }.to_bytes();
        // How many there are is the directory's to say, and a guest can make
        // as many as it likes: an error, not an abort.
        self.names.try_reserve(name.len()).map_err(no_room)?;
        self.names.extend_from_slice(name);
        self.seen.push(Seen { ino: d.d_ino, kind: d.d_type, name_end: self.names.len() });
        Ok(true)
    }

    fn entry(&self, index: usize, again: bool) -> Entry<'_> {
        let start = index.checked_sub(1).map_or(0, |before| self.seen[before].name_end);
        let Seen { ino, kind, name_end } = self.seen[index];
        Entry { ino, kind, name: &self.names[start..name_end], again }
    }
}

impl HostDir {
    /// A stream over `fd`, which it takes over and closes with the stream.
    /// On failure `fd` is dropped, and so closed: `fdopendir` takes a
    /// descriptor over only when it succeeds.
    pub fn open(fd: OwnedFd) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        // SAFETY: `fd` is open.
        let dir = unsafe { libc::fdopendir(fd.as_raw_fd()) };
        let dir = NonNull::new(dir).ok_or_else(io::Error::last_os_error)?;
        let _owned_by_the_stream = fd.into_raw_fd();
        Ok(Self(Mutex::new(Stream { dir, seen: Vec::new(), names: Vec::new(), at: 0 })))
    }

    fn lock(&self) -> MutexGuard<'_, Stream> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The next entry, handed to `f`; `Ok(None)` at the end.
    pub fn read<R>(&self, f: impl FnOnce(Entry<'_>) -> R) -> io::Result<Option<R>> {
        let mut s = self.lock();
        let again = s.at < s.seen.len();
        if !again && !s.extend()? {
            return Ok(None);
        }
        s.at += 1;
        Ok(Some(f(s.entry(s.at - 1, again))))
    }

    /// The position: a cookie for [`HostDir::seek`], good until a rewind.
    pub fn tell(&self) -> i64 {
        self.lock().at as i64
    }

    /// Go to a position from [`HostDir::tell`]. 0 is a rewind, which reads the
    /// directory again and sees what has changed. One past what has been read
    /// -- another stream's, or a guess -- is that many entries on, or the end.
    pub fn seek(&self, cookie: i64) {
        let mut s = self.lock();
        let want = usize::try_from(cookie).unwrap_or(0);
        if want == 0 {
            // SAFETY: the stream is open, under the lock.
            unsafe { libc::rewinddir(s.dir.as_ptr()) };
            s.seen.clear();
            s.names.clear();
        }
        while s.seen.len() < want && matches!(s.extend(), Ok(true)) {}
        s.at = want.min(s.seen.len());
    }
}

impl Drop for HostDir {
    fn drop(&mut self) {
        let dir = self.0.get_mut().unwrap_or_else(|p| p.into_inner()).dir;
        // SAFETY: the stream is open and this is its only owner. `closedir`
        // closes the descriptor `open` was given as well.
        unsafe { libc::closedir(dir.as_ptr()) };
    }
}

fn clear_errno() {
    // SAFETY: `__error` answers this thread's errno slot.
    unsafe { *libc::__error() = 0 };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn dir_with(names: &[&str]) -> (std::path::PathBuf, HostDir) {
        let root = std::env::temp_dir().join(format!(
            "hostdir-{}-{}",
            std::process::id(),
            names.join("-")
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        for n in names {
            fs::write(root.join(n), b"").unwrap();
        }
        let fd: OwnedFd = fs::File::open(&root).unwrap().into();
        (root.clone(), HostDir::open(fd).unwrap())
    }

    fn names(dir: &HostDir) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(n) = dir.read(|e| e.name.to_vec()).unwrap() {
            out.push(n);
        }
        out.sort();
        out
    }

    #[test]
    fn lists_every_entry_and_then_ends() {
        let (root, dir) = dir_with(&["a", "b"]);
        assert_eq!(names(&dir), [&b"."[..], b"..", b"a", b"b"]);
        assert!(dir.read(|_| ()).unwrap().is_none(), "end stays the end");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_cookie_seeks_back_to_where_it_was_taken() {
        let (root, dir) = dir_with(&["x", "y", "z"]);
        dir.read(|_| ()).unwrap();
        let here = dir.tell();
        let next = dir.read(|e| e.name.to_vec()).unwrap();
        dir.seek(here);
        assert_eq!(dir.read(|e| e.name.to_vec()).unwrap(), next);
        fs::remove_dir_all(root).unwrap();
    }

    /// A position nobody gave out: past the end is the end, and one on another
    /// stream over the same directory is as many entries on.
    #[test]
    fn a_position_past_what_was_read_is_that_far_on() {
        let (root, dir) = dir_with(&["a", "b", "c"]);
        let all: Vec<_> = std::iter::from_fn(|| dir.read(|e| e.name.to_vec()).unwrap()).collect();
        assert_eq!(all.len(), 5);
        let other = HostDir::open(fs::File::open(&root).unwrap().into()).unwrap();
        other.seek(3);
        assert_eq!((other.tell(), other.read(|e| (e.name.to_vec(), e.again)).unwrap()), (3, Some((all[3].clone(), false))));
        other.seek(1);
        assert_eq!(other.read(|e| (e.name.to_vec(), e.again)).unwrap(), Some((all[1].clone(), true)));
        other.seek(1000);
        assert!(other.read(|_| ()).unwrap().is_none());
        assert_eq!(other.tell(), 5);
        other.seek(-1);
        assert_eq!(other.tell(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    /// Every cookie of a listing answers what followed it, for as long as the
    /// stream is open, whatever happens to the directory meanwhile.
    #[test]
    fn a_cookie_outlives_what_happens_to_the_directory() {
        let all: Vec<String> = (0..500).map(|i| format!("n{i:03}")).collect();
        let (root, _) = dir_with(&["positions"]);
        for n in &all {
            fs::write(root.join(n), b"").unwrap();
        }
        // Opened once they are there: a stream reads ahead as it is made.
        let dir = HostDir::open(fs::File::open(&root).unwrap().into()).unwrap();
        let mut seen = Vec::new();
        while let Some(name) = dir.read(|e| e.name.to_vec()).unwrap() {
            seen.push((name, dir.tell()));
        }
        assert_eq!(seen.len(), all.len() + 3, "and the three that are there anyway");

        for (i, n) in all.iter().enumerate() {
            if i % 3 == 0 {
                fs::remove_file(root.join(n)).unwrap();
            }
            fs::write(root.join(format!("new{i}")), b"").unwrap();
        }
        let still = |n: &[u8]| root.join(std::str::from_utf8(n).unwrap()).exists();
        for i in [0, 1, 250, 251, seen.len() - 1] {
            dir.seek(seen[i].1);
            assert_eq!(dir.tell(), seen[i].1);
            let mut rest = Vec::new();
            while let Some(name) = dir.read(|e| e.name.to_vec()).unwrap() {
                // POSIX leaves both open: a name made since may be listed, and
                // so may one removed since.
                if still(&name) && !name.starts_with(b"new") {
                    rest.push(name);
                }
            }
            let mut want: Vec<_> = seen[i + 1..].iter().map(|s| s.0.clone()).filter(|n| still(n)).collect();
            rest.sort();
            want.sort();
            assert_eq!(rest, want, "from position {i}");
        }

        dir.seek(0);
        let from_the_start = names(&dir);
        assert!(from_the_start.contains(&b"new499".to_vec()), "a rewind sees what is there now");
        assert!(!from_the_start.contains(&b"n000".to_vec()), "and not what is gone");
        fs::remove_dir_all(root).unwrap();
    }

    /// A listing costs what its length says, and not its square.
    ///
    /// `sys_getdents64` asks for a position after every entry. See the module
    /// comment for what the host's `telldir` made of that.
    #[test]
    fn a_listing_costs_the_same_per_entry_however_long_it_is() {
        let per_entry = |n: usize| {
            let (root, _) = dir_with(&[&format!("cost{n}")]);
            for i in 0..n {
                fs::write(root.join(format!("{i}")), b"").unwrap();
            }
            let best = (0..3)
                .map(|_| {
                    let dir = HostDir::open(fs::File::open(&root).unwrap().into()).unwrap();
                    let start = std::time::Instant::now();
                    let mut count = 0usize;
                    let mut cookies = 0;
                    while dir.read(|_| ()).unwrap().is_some() {
                        cookies += dir.tell();
                        count += 1;
                    }
                    assert_eq!(count, n + 3);
                    assert_ne!(cookies, 0);
                    start.elapsed().as_nanos() as f64 / count as f64
                })
                .fold(f64::MAX, f64::min);
            fs::remove_dir_all(root).unwrap();
            best
        };
        let (short, long) = (per_entry(1_500), per_entry(24_000));
        assert!(long < short * 4.0, "{short:.0} ns an entry in a short listing, {long:.0} in a long one");
    }

    #[test]
    fn a_file_is_not_a_directory_and_its_descriptor_is_not_leaked() {
        let path = std::env::temp_dir().join(format!("hostdir-file-{}", std::process::id()));
        fs::write(&path, b"").unwrap();
        let fd: OwnedFd = fs::File::open(&path).unwrap().into();
        let err = HostDir::open(fd).err().expect("a file is not a directory");
        assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn dropping_it_closes_the_descriptor() {
        let (root, dir) = dir_with(&["q"]);
        let raw = {
            let d = dir.lock();
            // SAFETY: the stream is open.
            unsafe { libc::dirfd(d.dir.as_ptr()) }
        };
        let ino = |fd| {
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `st` is written on success and read only then.
            (unsafe { libc::fstat(fd, st.as_mut_ptr()) } == 0)
                .then(|| unsafe { st.assume_init() }.st_ino)
        };
        let ours = ino(raw).expect("open while the stream is");
        drop(dir);
        // Another test in this binary may have been handed the same number
        // since, so the question is whether it still names *this* directory.
        assert_ne!(ino(raw), Some(ours), "the stream's descriptor outlived it");
        fs::remove_dir_all(root).unwrap();
    }
}
