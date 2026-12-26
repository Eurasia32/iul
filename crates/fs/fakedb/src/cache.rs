//! What `paths` and `stats` say, kept so that SQLite is not asked again.
//!
//! Resolving a path asks the mount about every component, and on fakefs each question
//! is a SQLite round trip: 1.5 us, against 0.5 for the host `lstat` the same question
//! costs on realfs, and most of it is taking and giving back a file lock. A tree that is
//! walked repeatedly, which is what a build or an `npm` run does, asks the same questions
//! over and over.
//!
//! **A transaction says what it changed**, one [`Change`] for a statement, and they are
//! made here when it has committed. Until 2026-12-26 any transaction that ended emptied
//! all of this, reads included, so unpacking an archive, which is four of them for a
//! file, looked every directory of every path up again.
//!
//! **Another connection's changes** are looked for at the start of each write
//! transaction (`Db::write`), and then everything goes. That is when they were noticed
//! before, too.
//!
//! Negative answers are kept as well. The walk asks about components that do not exist --
//! an `open` with `O_CREAT` asks about its own target -- and a miss costs the same round
//! trip as a hit.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::{IulStat, db::InodeT, subtree_range};

/// How many names, and how many rows, are kept before they are dropped.
///
/// A name is its own key, so an entry is the path and some tens of bytes; a few thousand
/// is well under a megabyte. When it fills it is cleared rather than evicted one at a
/// time: the working set of a build or an `npm` run is a directory tree that is walked
/// repeatedly, so the useful entries come straight back, and an eviction policy is a
/// thing to get wrong for no measured gain.
pub(crate) const CACHE_MAX: usize = 4096;

/// What a statement changed.
pub(crate) enum Change {
    /// This path names this inode now, or nothing.
    Name(Vec<u8>, Option<InodeT>),
    /// The names at and below this path are not what they were.
    Subtree(Vec<u8>),
    /// This inode's row is this now, or gone.
    Row(InodeT, Option<IulStat>),
    /// This inode has lost a name, or never had one.
    Unnamed(InodeT),
    /// Whether this inode has a name has been looked at, and its row is gone if not.
    Settled(InodeT),
}

/// Which inodes may have a `stats` row with no `paths` entry.
enum Unnamed {
    /// Exact set of inodes that lost a name or were created unnamed since open.
    Exact(HashSet<InodeT>),
    /// Another connection wrote or the set exceeded `CACHE_MAX`; callers must ask
    /// the database before skipping orphan cleanup.
    Unknown,
}

impl Default for Unnamed {
    fn default() -> Self {
        Self::Exact(HashSet::new())
    }
}

#[derive(Default)]
pub(crate) struct Cache {
    /// Which inode a path names, or that it names none. In the order of the paths, so
    /// that what is below a directory is a range.
    names: BTreeMap<Vec<u8>, Option<InodeT>>,
    rows: HashMap<InodeT, IulStat>,
    /// The inodes that may have a row and no name: see `Db::inode_orphaned`.
    unnamed: Unnamed,
}

impl Cache {
    /// What the path names: `None` if that is not known here, and `Some(None)` if it is
    /// known to name nothing.
    pub fn path(&self, path: &[u8]) -> Option<Option<(IulStat, InodeT)>> {
        match *self.names.get(path)? {
            Some(inode) => Some(Some((*self.rows.get(&inode)?, inode))),
            None => Some(None),
        }
    }

    pub fn row(&self, inode: InodeT) -> Option<IulStat> {
        self.rows.get(&inode).copied()
    }

    /// `Some(false)` when `inode` is known to still have a path (skip cleanup),
    /// `Some(true)` when it is known to need an orphan check, or `None` when
    /// another connection's writes or overflow require checking the database.
    pub fn may_be_unnamed(&self, inode: InodeT) -> Option<bool> {
        match &self.unnamed {
            Unnamed::Exact(set) => Some(set.contains(&inode)),
            Unnamed::Unknown => None,
        }
    }

    /// Keep what the database answered about a path.
    pub fn learn(&mut self, path: &[u8], answer: Option<(IulStat, InodeT)>) {
        if let Some((stat, inode)) = answer {
            self.learn_row(inode, stat);
        }
        self.name(path.to_vec(), answer.map(|(_, inode)| inode));
    }

    pub fn learn_row(&mut self, inode: InodeT, stat: IulStat) {
        if self.rows.len() >= CACHE_MAX {
            self.rows.clear();
        }
        self.rows.insert(inode, stat);
    }

    fn name(&mut self, path: Vec<u8>, inode: Option<InodeT>) {
        if self.names.len() >= CACHE_MAX {
            self.names.clear();
        }
        self.names.insert(path, inode);
    }

    pub fn apply(&mut self, change: Change) {
        match change {
            Change::Name(path, inode) => self.name(path, inode),
            Change::Subtree(path) => {
                let (low, high) = subtree_range(&path);
                let below: Vec<Vec<u8>> = self.names.range(low..high).map(|(name, _)| name.clone()).collect();
                for name in below.iter().chain([&path]) {
                    self.names.remove(name);
                }
            }
            Change::Row(inode, Some(stat)) => self.learn_row(inode, stat),
            Change::Row(inode, None) => {
                self.rows.remove(&inode);
            }
            Change::Unnamed(inode) => {
                if let Unnamed::Exact(set) = &mut self.unnamed {
                    if set.len() >= CACHE_MAX && !set.contains(&inode) {
                        self.unnamed = Unnamed::Unknown;
                    } else {
                        set.insert(inode);
                    }
                }
            }
            Change::Settled(inode) => {
                if let Unnamed::Exact(set) = &mut self.unnamed {
                    set.remove(&inode);
                }
            }
        }
    }

    /// Another connection wrote or a rollback failed: cached entries and the exact
    /// unnamed set can no longer be trusted.
    pub fn external_change(&mut self) {
        self.clear();
        self.unnamed = Unnamed::Unknown;
    }

    pub fn clear(&mut self) {
        self.names.clear();
        self.rows.clear();
    }

    pub fn len(&self) -> usize {
        self.names.len().max(self.rows.len())
    }
}
