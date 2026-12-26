//! inotify: whether anything is actually reported.
//!
//! `inotify_args` checks that a watch validates its arguments, and passed
//! throughout while `kernel/inotify.c` said outright that "nothing generates
//! events, so a read has nothing to return and never will". A watcher was
//! handed a watch descriptor and then waited for ever. That is the same shape
//! as `sock_race` passing while `SCM_RIGHTS` passed no descriptors: a test can
//! check every argument of a call that does nothing.
//!
//! So these ask what arrives.

use guest_tests::{Harness, check, check_fails, cpath, sys};

const IN_MODIFY: u32 = 0x0000_0002;
const IN_ATTRIB: u32 = 0x0000_0004;
const IN_CLOSE_WRITE: u32 = 0x0000_0008;
const IN_MOVED_FROM: u32 = 0x0000_0040;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_DELETE_SELF: u32 = 0x0000_0400;
const IN_MOVE_SELF: u32 = 0x0000_0800;
const IN_ALL_EVENTS: u32 = 0x0000_0fff;
const IN_IGNORED: u32 = 0x0000_8000;
const IN_ISDIR: u32 = 0x4000_0000;
const IN_ONESHOT: u32 = 0x8000_0000;
const IN_MASK_ADD: u32 = 0x2000_0000;
const IN_ONLYDIR: u32 = 0x0100_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Ev {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: String,
}

fn init() -> i32 {
    unsafe { libc::inotify_init1(libc::IN_NONBLOCK) }
}

fn add(fd: i32, path: &str, mask: u32) -> i32 {
    unsafe { libc::inotify_add_watch(fd, cpath(path).as_ptr(), mask) }
}

/// Every event queued, parsed the way a reader parses them: by `len`, which is
/// the name field's length and not the record's.
fn drain(fd: i32) -> Vec<Ev> {
    let mut out = Vec::new();
    loop {
        let mut buf = [0u8; 8192];
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        let n = n as usize;
        let mut at = 0usize;
        while at + 16 <= n {
            let wd = i32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
            let mask = u32::from_le_bytes(buf[at + 4..at + 8].try_into().unwrap());
            let cookie = u32::from_le_bytes(buf[at + 8..at + 12].try_into().unwrap());
            let len = u32::from_le_bytes(buf[at + 12..at + 16].try_into().unwrap()) as usize;
            if at + 16 + len > n {
                break;
            }
            let raw = &buf[at + 16..at + 16 + len];
            let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
            out.push(Ev {
                wd,
                mask,
                cookie,
                name: String::from_utf8_lossy(&raw[..end]).into_owned(),
            });
            at += 16 + len;
        }
    }
    out
}

fn has(events: &[Ev], mask: u32, name: &str) -> bool {
    events.iter().any(|e| e.mask & mask == mask && e.name == name)
}

fn t_directory_events(h: &mut Harness, dir: &str) {
    h.group("directory");
    let watched = format!("{dir}/watched");
    let _ = std::fs::remove_dir_all(&watched);
    unsafe { libc::mkdir(cpath(&watched).as_ptr(), 0o755) };

    let fd = init();
    if fd < 0 {
        check!(h, false, "inotify_init1: errno {}", sys::errno());
        return;
    }
    let wd = add(fd, &watched, IN_ALL_EVENTS);
    check!(h, wd > 0, "adding a watch: {wd} errno {}", sys::errno());

    // Creating a file.
    let f = unsafe {
        libc::open(cpath(&format!("{watched}/a")).as_ptr(),
                   libc::O_CREAT | libc::O_WRONLY, 0o644)
    };
    check!(h, f >= 0, "creating a file in the watched directory");
    let events = drain(fd);
    check!(h, has(&events, IN_CREATE, "a"), "IN_CREATE for it: {events:?}");
    check!(
        h,
        events.iter().all(|e| e.wd == wd),
        "reported against the watch descriptor that was handed out: {events:?}"
    );

    // Writing to it.
    sys::write(f, b"hello");
    let events = drain(fd);
    check!(h, has(&events, IN_MODIFY, "a"), "IN_MODIFY for a write: {events:?}");

    // Closing it.
    sys::close(f);
    let events = drain(fd);
    check!(
        h,
        has(&events, IN_CLOSE_WRITE, "a"),
        "IN_CLOSE_WRITE for the close: {events:?}"
    );

    // Renaming, which is two halves sharing a cookie.
    unsafe {
        libc::rename(
            cpath(&format!("{watched}/a")).as_ptr(),
            cpath(&format!("{watched}/b")).as_ptr(),
        )
    };
    let events = drain(fd);
    check!(h, has(&events, IN_MOVED_FROM, "a"), "IN_MOVED_FROM: {events:?}");
    check!(h, has(&events, IN_MOVED_TO, "b"), "IN_MOVED_TO: {events:?}");
    let from = events.iter().find(|e| e.mask & IN_MOVED_FROM != 0).map(|e| e.cookie);
    let to = events.iter().find(|e| e.mask & IN_MOVED_TO != 0).map(|e| e.cookie);
    check!(
        h,
        from.is_some() && from == to && from != Some(0),
        "and the two halves share a non-zero cookie: {from:?} {to:?}"
    );

    // A directory, which carries IN_ISDIR.
    unsafe { libc::mkdir(cpath(&format!("{watched}/d")).as_ptr(), 0o755) };
    let events = drain(fd);
    check!(
        h,
        has(&events, IN_CREATE | IN_ISDIR, "d"),
        "IN_CREATE with IN_ISDIR for a directory: {events:?}"
    );
    unsafe { libc::rmdir(cpath(&format!("{watched}/d")).as_ptr()) };
    let events = drain(fd);
    check!(
        h,
        has(&events, IN_DELETE | IN_ISDIR, "d"),
        "IN_DELETE with IN_ISDIR for its removal: {events:?}"
    );

    // Unlinking.
    unsafe { libc::unlink(cpath(&format!("{watched}/b")).as_ptr()) };
    let events = drain(fd);
    check!(h, has(&events, IN_DELETE, "b"), "IN_DELETE: {events:?}");

    sys::close(fd);
}

fn t_only_what_was_asked_for(h: &mut Harness, dir: &str) {
    h.group("mask");
    let watched = format!("{dir}/narrow");
    let _ = std::fs::remove_dir_all(&watched);
    unsafe { libc::mkdir(cpath(&watched).as_ptr(), 0o755) };

    let fd = init();
    let wd = add(fd, &watched, IN_DELETE);
    check!(h, wd > 0, "a watch for IN_DELETE alone");

    // Creating is not IN_DELETE.
    let f = unsafe {
        libc::open(cpath(&format!("{watched}/x")).as_ptr(),
                   libc::O_CREAT | libc::O_WRONLY, 0o644)
    };
    sys::write(f, b"x");
    sys::close(f);
    let events = drain(fd);
    check!(h, events.is_empty(), "reports nothing for a create: {events:?}");

    unsafe { libc::unlink(cpath(&format!("{watched}/x")).as_ptr()) };
    let events = drain(fd);
    check!(h, has(&events, IN_DELETE, "x"), "and reports the delete: {events:?}");

    // Another directory is not this one.
    let other = format!("{dir}/other");
    let _ = std::fs::remove_dir_all(&other);
    unsafe { libc::mkdir(cpath(&other).as_ptr(), 0o755) };
    let _ = std::fs::write(format!("{other}/y"), b"y");
    unsafe { libc::unlink(cpath(&format!("{other}/y")).as_ptr()) };
    let events = drain(fd);
    check!(
        h,
        events.is_empty(),
        "and nothing about a directory it is not watching: {events:?}"
    );
    sys::close(fd);
}

fn t_watch_a_file(h: &mut Harness, dir: &str) {
    h.group("file");
    let path = format!("{dir}/single");
    let _ = std::fs::write(&path, b"start");

    let fd = init();
    let wd = add(fd, &path, IN_MODIFY | IN_ATTRIB);
    check!(h, wd > 0, "watching a file rather than a directory: errno {}", sys::errno());

    let f = unsafe { libc::open(cpath(&path).as_ptr(), libc::O_WRONLY, 0) };
    sys::write(f, b"more");
    sys::close(f);
    let events = drain(fd);
    // An event about the watched thing itself carries no name.
    check!(
        h,
        events.iter().any(|e| e.mask & IN_MODIFY != 0 && e.name.is_empty()),
        "IN_MODIFY about the file itself, with no name: {events:?}"
    );
    sys::close(fd);
}

fn t_watch_management(h: &mut Harness, dir: &str) {
    h.group("watches");
    let a = format!("{dir}/wa");
    let b = format!("{dir}/wb");
    for p in [&a, &b] {
        let _ = std::fs::remove_dir_all(p);
        unsafe { libc::mkdir(cpath(p).as_ptr(), 0o755) };
    }
    let fd = init();

    let wa = add(fd, &a, IN_CREATE);
    let wb = add(fd, &b, IN_CREATE);
    check!(h, wa > 0 && wb > 0 && wa != wb, "two directories get two watches: {wa} {wb}");

    // The same path again is the same descriptor, not a second one.
    check!(h, add(fd, &a, IN_CREATE) == wa, "watching the same path again reuses it");

    // IN_MASK_ADD unions rather than replacing.
    check!(h, add(fd, &a, IN_DELETE | IN_MASK_ADD) == wa, "IN_MASK_ADD keeps the descriptor");
    let _ = std::fs::write(format!("{a}/f"), b"f");
    unsafe { libc::unlink(cpath(&format!("{a}/f")).as_ptr()) };
    let events = drain(fd);
    check!(
        h,
        has(&events, IN_CREATE, "f") && has(&events, IN_DELETE, "f"),
        "and both events arrive: {events:?}"
    );

    // Removing a watch reports IN_IGNORED and then refuses the descriptor.
    check!(h, unsafe { libc::inotify_rm_watch(fd, wa) } == 0, "removing a watch");
    let events = drain(fd);
    check!(
        h,
        events.iter().any(|e| e.mask & IN_IGNORED != 0 && e.wd == wa),
        "IN_IGNORED for the removal: {events:?}"
    );
    check_fails!(
        h,
        unsafe { libc::inotify_rm_watch(fd, wa) },
        libc::EINVAL,
        "removing it twice"
    );
    // And it hears nothing more.
    let _ = std::fs::write(format!("{a}/g"), b"g");
    let events = drain(fd);
    check!(h, events.is_empty(), "a removed watch is silent: {events:?}");

    sys::close(fd);
}

fn t_errors(h: &mut Harness, dir: &str) {
    h.group("errors");
    let fd = init();
    check!(h, fd >= 0, "inotify_init1");

    check_fails!(
        h,
        add(fd, &format!("{dir}/does-not-exist"), IN_CREATE),
        libc::ENOENT,
        "watching a path that does not exist"
    );
    check_fails!(h, add(fd, dir, 0), libc::EINVAL, "a mask naming no event");
    check_fails!(
        h,
        add(fd, dir, 0x0001_0000),
        libc::EINVAL,
        "a mask naming a bit that is not an event"
    );

    // IN_ONLYDIR on a file.
    let file = format!("{dir}/plain");
    let _ = std::fs::write(&file, b"p");
    check_fails!(
        h,
        add(fd, &file, IN_CREATE | IN_ONLYDIR),
        libc::ENOTDIR,
        "IN_ONLYDIR on a file"
    );

    check_fails!(
        h,
        unsafe { libc::inotify_add_watch(9999, cpath(dir).as_ptr(), IN_CREATE) },
        libc::EBADF,
        "a descriptor that is not open"
    );
    // A descriptor that is open but is not an inotify.
    let notinotify = unsafe { libc::open(cpath(dir).as_ptr(), libc::O_RDONLY, 0) };
    check_fails!(
        h,
        unsafe { libc::inotify_add_watch(notinotify, cpath(dir).as_ptr(), IN_CREATE) },
        libc::EINVAL,
        "a descriptor that is not an inotify"
    );
    sys::close(notinotify);

    // Reading with nothing queued, on a non-blocking descriptor.
    let mut buf = [0u8; 64];
    check_fails!(
        h,
        unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } as i64,
        libc::EAGAIN,
        "a non-blocking read with nothing queued"
    );

    // A buffer too small for the event at the head is EINVAL, not 0 -- 0 from
    // a read means end of file and an inotify descriptor never ends.
    let wd = add(fd, dir, IN_CREATE);
    check!(h, wd > 0, "a watch to generate one");
    let _ = std::fs::write(format!("{dir}/tiny"), b"t");
    let mut small = [0u8; 8];
    check_fails!(
        h,
        unsafe { libc::read(fd, small.as_mut_ptr().cast(), small.len()) } as i64,
        libc::EINVAL,
        "a buffer too small for the first event"
    );
    // And the event is still there.
    let events = drain(fd);
    check!(h, has(&events, IN_CREATE, "tiny"), "the event survived: {events:?}");
    sys::close(fd);
}

fn t_oneshot(h: &mut Harness, dir: &str) {
    h.group("oneshot");
    let watched = format!("{dir}/once");
    let _ = std::fs::remove_dir_all(&watched);
    unsafe { libc::mkdir(cpath(&watched).as_ptr(), 0o755) };
    let fd = init();
    let wd = add(fd, &watched, IN_CREATE | IN_ONESHOT);
    check!(h, wd > 0, "a one-shot watch");

    let _ = std::fs::write(format!("{watched}/first"), b"1");
    let events = drain(fd);
    check!(h, has(&events, IN_CREATE, "first"), "fires once: {events:?}");

    let _ = std::fs::write(format!("{watched}/second"), b"2");
    let events = drain(fd);
    check!(
        h,
        !has(&events, IN_CREATE, "second"),
        "and not again: {events:?}"
    );
    sys::close(fd);
}

/// Everything a directory watcher acts on. Not the four about opening, reading
/// and closing, which would bury the ones each case is about.
const CHANGES: u32 =
    IN_MODIFY | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF;

/// Every watch that hears about one change, and in what order: the watched
/// thing (`"."` is the directory), the mask, and the name.
///
/// The sequences are Linux 7.4's, measured by running this program there. A
/// watch on a file hears that it was removed or moved, and the directory
/// above it hears the name go: until 2026-12-25 it was the directory that was
/// told `IN_DELETE_SELF`, with the file's name, and the file's own watch was
/// told nothing.
fn t_who_hears_what(h: &mut Harness, dir: &str) {
    h.group("who-hears-what");
    let top = format!("{dir}/seq");
    let p = |name: &str| match name {
        "." => top.clone(),
        _ => format!("{top}/{name}"),
    };
    type Heard = (&'static str, u32, &'static str);
    let mut case = |what: &str, watch: &[&'static str], act: &dyn Fn(), want: &[Heard]| {
        // A fresh tree: two files of five bytes, a second name for one of
        // them, and a directory with a file in it.
        let _ = std::fs::remove_dir_all(&top);
        std::fs::create_dir_all(p("d")).unwrap();
        for f in ["f", "g", "l1", "d/x"] {
            std::fs::write(p(f), b"hello").unwrap();
        }
        std::fs::hard_link(p("l1"), p("l2")).unwrap();
        let fd = init();
        let wds: Vec<(i32, &'static str)> = watch.iter().map(|w| (add(fd, &p(w), CHANGES), *w)).collect();
        act();
        let named = |wd: i32| wds.iter().find(|w| w.0 == wd).map_or("?", |w| w.1);
        let got: Vec<(&str, u32, String)> =
            drain(fd).into_iter().map(|e| (named(e.wd), e.mask, e.name)).collect();
        sys::close(fd);
        let same = got.len() == want.len()
            && got.iter().zip(want).all(|(g, w)| g.0 == w.0 && g.1 == w.1 && g.2 == w.2);
        let show = |e: &[(&str, u32, String)]| {
            e.iter().map(|(w, m, n)| format!("{w}:{m:#x}:{n}")).collect::<Vec<_>>().join(" ")
        };
        let want: Vec<(&str, u32, String)> = want.iter().map(|w| (w.0, w.1, w.2.to_string())).collect();
        check!(h, same, "{what}: heard [{}], wanted [{}]", show(&got), show(&want));
    };
    let c = |name: &str| cpath(&p(name));
    let with_fd = |name: &str, flags: i32, f: &dyn Fn(i32)| {
        let fd = sys::open(&p(name), flags, 0);
        f(fd);
        sys::close(fd);
    };
    const DIR: u32 = IN_ISDIR;

    case("unlink(f)", &[".", "f"], &|| { sys::unlink(&p("f")); },
         &[("f", IN_ATTRIB, ""), ("f", IN_DELETE_SELF, ""), ("f", IN_IGNORED, ""), (".", IN_DELETE, "f")]);
    case("unlink of one name of two", &[".", "l1"], &|| { sys::unlink(&p("l1")); },
         &[("l1", IN_ATTRIB, ""), (".", IN_DELETE, "l1")]);
    case("rmdir(d)", &[".", "d"], &|| { sys::unlink(&p("d/x")); sys::rmdir(&p("d")); },
         &[("d", IN_DELETE, "x"), ("d", IN_DELETE_SELF, ""), ("d", IN_IGNORED, ""), (".", IN_DELETE | DIR, "d")]);
    case("rename(f, h)", &[".", "f"], &|| { sys::rename(&p("f"), &p("h")); },
         &[(".", IN_MOVED_FROM, "f"), (".", IN_MOVED_TO, "h"), ("f", IN_MOVE_SELF, "")]);
    case("rename(f, g), which was there", &[".", "f", "g"], &|| { sys::rename(&p("f"), &p("g")); },
         &[(".", IN_MOVED_FROM, "f"), (".", IN_MOVED_TO, "g"), ("g", IN_ATTRIB, ""), ("f", IN_MOVE_SELF, ""),
           ("g", IN_DELETE_SELF, ""), ("g", IN_IGNORED, "")]);
    case("rename(d, e), a directory", &[".", "d", "d/x"], &|| { sys::rename(&p("d"), &p("e")); },
         &[(".", IN_MOVED_FROM | DIR, "d"), (".", IN_MOVED_TO | DIR, "e"), ("d", IN_MOVE_SELF, "")]);
    // A watch is on the thing and not on its name: it goes where that goes.
    case("a write after the directory above moved", &["d", "d/x"], &|| {
        sys::rename(&p("d"), &p("e"));
        sys::truncate(&p("e/x"), 1);
    }, &[("d", IN_MOVE_SELF, ""), ("d", IN_MODIFY, "x"), ("d/x", IN_MODIFY, "")]);
    case("a new file where a moved one was", &["f"], &|| {
        sys::rename(&p("f"), &p("h"));
        sys::rename(&p("g"), &p("f"));
        sys::truncate(&p("f"), 1);
        sys::truncate(&p("h"), 1);
    }, &[("f", IN_MOVE_SELF, ""), ("f", IN_MODIFY, "")]);
    case("rename(f, f)", &[".", "f"], &|| { sys::rename(&p("f"), &p("f")); }, &[]);
    case("rename between two names of one file", &[".", "l1"], &|| { sys::rename(&p("l1"), &p("l2")); }, &[]);
    case("RENAME_EXCHANGE of a directory and a file", &[".", "d", "f"], &|| unsafe {
        libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, c("d").as_ptr(), libc::AT_FDCWD, c("f").as_ptr(), 2);
    }, &[(".", IN_MOVED_FROM | DIR, "d"), (".", IN_MOVED_TO | DIR, "f"), ("d", IN_MOVE_SELF, ""),
         (".", IN_MOVED_FROM, "f"), (".", IN_MOVED_TO, "d"), ("f", IN_MOVE_SELF, "")]);

    case("link(f, k)", &[".", "f"], &|| { sys::link(&p("f"), &p("k")); },
         &[("f", IN_ATTRIB, ""), (".", IN_CREATE, "k")]);
    case("mkfifo", &["."], &|| { unsafe { libc::mkfifo(c("p").as_ptr(), 0o644) }; }, &[(".", IN_CREATE, "p")]);
    case("symlink", &["."], &|| { sys::symlink("x", &p("s")); }, &[(".", IN_CREATE, "s")]);

    let attrib: &[Heard] = &[(".", IN_ATTRIB, "f"), ("f", IN_ATTRIB, "")];
    case("chmod", &[".", "f"], &|| { sys::chmod(&p("f"), 0o600); }, attrib);
    let chown = |uid: u32, gid: u32| -> i32 { unsafe { libc::chown(c("f").as_ptr(), uid, gid) } };
    let chown_rc = std::cell::RefCell::new(Vec::new());
    case("chown", &[".", "f"], &|| { chown_rc.borrow_mut().push(("chown", chown(0, u32::MAX))); }, attrib);
    // Of nobody it changes the change time alone, which nobody hears of. Unless the mode
    // loses its set-id bits.
    case("chown(-1, -1)", &[".", "f"], &|| {
        chown_rc.borrow_mut().push(("chown(-1, -1)", chown(u32::MAX, u32::MAX)));
    }, &[]);
    case("fchown(-1, -1)", &[".", "f"], &|| with_fd("f", libc::O_RDONLY, &|fd| {
        chown_rc.borrow_mut().push(("fchown(-1, -1)", unsafe { libc::fchown(fd, u32::MAX, u32::MAX) }));
    }), &[]);
    case("chmod(04755), chown(-1, -1)", &[".", "f"], &|| {
        sys::chmod(&p("f"), 0o4755);
        chown_rc.borrow_mut().push(("chmod(04755) + chown(-1, -1)", chown(u32::MAX, u32::MAX)));
    }, &[(".", IN_ATTRIB, "f"), ("f", IN_ATTRIB, ""), (".", IN_ATTRIB, "f"), ("f", IN_ATTRIB, "")]);
    case("chmod of a directory", &[".", "d"], &|| { sys::chmod(&p("d"), 0o700); },
         &[(".", IN_ATTRIB | DIR, "d"), ("d", IN_ATTRIB | DIR, "")]);
    case("utimensat", &[".", "f"], &|| { unsafe { libc::utimensat(libc::AT_FDCWD, c("f").as_ptr(), std::ptr::null(), 0) }; }, attrib);
    case("setxattr", &[".", "f"], &|| {
        unsafe { libc::setxattr(c("f").as_ptr(), c"user.a".as_ptr(), c"1".as_ptr().cast(), 1, 0) };
    }, attrib);
    case("fchmod of a descriptor open to read", &[".", "f"], &|| with_fd("f", libc::O_RDONLY, &|fd| {
        unsafe { libc::fchmod(fd, 0o600) };
    }), attrib);
    case("futimens", &[".", "f"], &|| with_fd("f", libc::O_RDONLY, &|fd| {
        unsafe { libc::futimens(fd, std::ptr::null()) };
    }), attrib);
    case("fsetxattr", &[".", "f"], &|| with_fd("f", libc::O_RDONLY, &|fd| {
        unsafe { libc::fsetxattr(fd, c"user.a".as_ptr(), c"1".as_ptr().cast(), 1, 0) };
    }), attrib);

    let modify: &[Heard] = &[(".", IN_MODIFY, "f"), ("f", IN_MODIFY, "")];
    case("truncate", &[".", "f"], &|| { sys::truncate(&p("f"), 0); }, modify);
    case("truncate to the size it has", &[".", "f"], &|| { sys::truncate(&p("f"), 5); }, modify);
    case("ftruncate", &[".", "f"], &|| with_fd("f", libc::O_RDWR, &|fd| { sys::ftruncate(fd, 0); }), modify);
    case("open(O_TRUNC)", &[".", "f"], &|| with_fd("f", libc::O_WRONLY | libc::O_TRUNC, &|_| ()), modify);
    case("pwrite", &[".", "f"], &|| with_fd("f", libc::O_RDWR, &|fd| {
        unsafe { libc::pwrite(fd, c"z".as_ptr().cast(), 1, 0) };
    }), modify);
    case("a write of nothing", &[".", "f"], &|| with_fd("f", libc::O_RDWR, &|fd| { sys::write(fd, b""); }), &[]);
    case("copy_file_range", &[".", "f"], &|| with_fd("f", libc::O_RDWR, &|out| with_fd("g", libc::O_RDONLY, &|src| unsafe {
        libc::syscall(libc::SYS_copy_file_range, src, 0usize, out, 0usize, 5usize, 0u32);
    })), modify);
    case("sendfile", &[".", "f"], &|| with_fd("f", libc::O_RDWR, &|out| with_fd("g", libc::O_RDONLY, &|src| unsafe {
        libc::sendfile(out, src, std::ptr::null_mut(), 5);
    })), modify);

    // A descriptor written twice, and its file renamed in between: the name in
    // the event is the one it has, not the one it was opened or written by.
    let poke = |fd: i32| { unsafe { libc::pwrite(fd, c"z".as_ptr().cast(), 1, 0) }; };
    case("writes before and after a rename", &[".", "f"], &|| with_fd("f", libc::O_RDWR, &|fd| {
        poke(fd);
        sys::rename(&p("f"), &p("h"));
        poke(fd);
    }), &[(".", IN_MODIFY, "f"), ("f", IN_MODIFY, ""), (".", IN_MOVED_FROM, "f"), (".", IN_MOVED_TO, "h"),
          ("f", IN_MOVE_SELF, ""), (".", IN_MODIFY, "h"), ("f", IN_MODIFY, "")]);
    case("writes before and after a move to another directory", &[".", "d"], &|| with_fd("f", libc::O_RDWR, &|fd| {
        poke(fd);
        sys::rename(&p("f"), &p("d/f"));
        poke(fd);
    }), &[(".", IN_MODIFY, "f"), (".", IN_MOVED_FROM, "f"), ("d", IN_MOVED_TO, "f"), ("d", IN_MODIFY, "f")]);
    case("writes before and after the directory above moved", &["d"], &|| with_fd("d/x", libc::O_RDWR, &|fd| {
        poke(fd);
        sys::rename(&p("d"), &p("e"));
        poke(fd);
    }), &[("d", IN_MODIFY, "x"), ("d", IN_MOVE_SELF, ""), ("d", IN_MODIFY, "x")]);
    case("writes before and after an exchange", &["."], &|| with_fd("f", libc::O_RDWR, &|fd| {
        poke(fd);
        unsafe {
            libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, c("f").as_ptr(), libc::AT_FDCWD, c("g").as_ptr(), 2);
        }
        poke(fd);
    }), &[(".", IN_MODIFY, "f"), (".", IN_MOVED_FROM, "f"), (".", IN_MOVED_TO, "g"),
          (".", IN_MOVED_FROM, "g"), (".", IN_MOVED_TO, "f"), (".", IN_MODIFY, "g")]);

    // A watch that did not ask to hear of the removal still ends with the file.
    let other = std::cell::RefCell::new(Vec::new());
    case("a file two instances watch", &["f"], &|| {
        let fd = init();
        add(fd, &p("f"), IN_MODIFY);
        sys::unlink(&p("f"));
        *other.borrow_mut() = drain(fd);
        sys::close(fd);
    }, &[("f", IN_ATTRIB, ""), ("f", IN_DELETE_SELF, ""), ("f", IN_IGNORED, "")]);
    let other = other.into_inner();
    check!(h, other.len() == 1 && other[0].mask == IN_IGNORED, "the one that asked for writes only: {other:?}");
    for (name, r) in chown_rc.into_inner() {
        check!(h, r == 0, "{name} succeeded: {r}");
    }
    let _ = std::fs::remove_dir_all(&top);

    // The root directory is a directory. Its watch was kept under one spelling
    // of the path and asked for under another.
    let fd = init();
    let wd = add(fd, "/", IN_CREATE | IN_DELETE);
    sys::mkdir("/inoev_in_root", 0o755);
    sys::rmdir("/inoev_in_root");
    let got: Vec<_> = drain(fd).into_iter().filter(|e| e.name == "inoev_in_root").map(|e| (e.wd, e.mask)).collect();
    check!(h, got == [(wd, IN_CREATE | IN_ISDIR), (wd, IN_DELETE | IN_ISDIR)], "in the root directory: {got:x?}");
    sys::close(fd);

    // Two names of one file are one thing to watch.
    let (a, b) = (format!("{dir}/one"), format!("{dir}/two"));
    let _ = std::fs::write(&a, b"x");
    let _ = std::fs::remove_file(&b);
    let _ = std::fs::hard_link(&a, &b);
    let fd = init();
    check!(h, add(fd, &a, IN_MODIFY) == add(fd, &b, IN_MODIFY), "a second name gets the same watch");
    sys::close(fd);
}

fn t_poll(h: &mut Harness, dir: &str) {
    h.group("poll");
    let watched = format!("{dir}/polled");
    let _ = std::fs::remove_dir_all(&watched);
    unsafe { libc::mkdir(cpath(&watched).as_ptr(), 0o755) };
    let fd = init();
    add(fd, &watched, IN_CREATE);

    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let n = unsafe { libc::poll(&mut pfd, 1, 0) };
    check!(
        h,
        n == 0,
        "an inotify with nothing queued is not ready: {n} revents {:#x}",
        pfd.revents
    );

    let _ = std::fs::write(format!("{watched}/p"), b"p");
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let n = unsafe { libc::poll(&mut pfd, 1, 1000) };
    check!(
        h,
        n == 1 && pfd.revents & libc::POLLIN != 0,
        "and becomes readable when something happens: {n} revents {:#x}",
        pfd.revents
    );
    sys::close(fd);
}

/// The three events that change nothing: a file was opened, read, and closed
/// having been open to be read. They were accepted in a mask and never came.
fn t_opens_and_reads(h: &mut Harness, dir: &str) {
    h.group("opens-and-reads");
    let top = format!("{dir}/reads");
    let _ = std::fs::remove_dir_all(&top);
    let _ = std::fs::create_dir_all(format!("{top}/d"));
    let p = |name: &str| format!("{top}/{name}");
    // More than one page, which a copy inside the kernel takes in pieces.
    let contents = [b'x'; 9000];
    for name in ["f", "g", "d/x"] {
        let _ = std::fs::write(p(name), contents);
    }
    const OPEN: u32 = libc::IN_OPEN;
    const ACCESS: u32 = libc::IN_ACCESS;
    const CLOSE: u32 = libc::IN_CLOSE_NOWRITE;
    let mut case = |what: &str, act: &dyn Fn(), want: &[(u32, &str)]| {
        let fd = init();
        add(fd, &top, IN_ALL_EVENTS);
        act();
        let got: Vec<(u32, String)> = drain(fd).into_iter().map(|e| (e.mask, e.name)).collect();
        sys::close(fd);
        let same = got.len() == want.len() && got.iter().zip(want).all(|(g, w)| g.0 == w.0 && g.1 == w.1);
        check!(h, same, "{what}: heard {got:x?}, wanted {want:x?}");
    };
    let with_fd = |name: &str, flags: i32, f: &dyn Fn(i32)| {
        let fd = sys::open(&p(name), flags, 0o600);
        f(fd);
        sys::close(fd);
    };
    let read = |fd: i32, len: usize| {
        let mut buf = [0u8; 9000];
        unsafe { libc::read(fd, buf.as_mut_ptr().cast(), len) }
    };

    case("an open and a close", &|| with_fd("f", libc::O_RDONLY, &|_| {}), &[(OPEN, "f"), (CLOSE, "f")]);
    case("a duplicate, closed first", &|| with_fd("f", libc::O_RDONLY, &|fd| {
        let other = unsafe { libc::dup(fd) };
        sys::close(other);
        read(fd, 1);
    }), &[(OPEN, "f"), (ACCESS, "f"), (CLOSE, "f")]);
    case("reads to the end", &|| with_fd("f", libc::O_RDONLY, &|fd| while read(fd, 1000) > 0 {}),
        &[(OPEN, "f"), (ACCESS, "f"), (CLOSE, "f")]);
    case("a read at the end", &|| with_fd("f", libc::O_RDONLY, &|fd| {
        unsafe { libc::lseek(fd, 0, libc::SEEK_END) };
        read(fd, 1);
    }), &[(OPEN, "f"), (CLOSE, "f")]);
    case("pread and readv", &|| with_fd("f", libc::O_RDONLY, &|fd| {
        let mut b = 0u8;
        let one = libc::iovec { iov_base: (&raw mut b).cast(), iov_len: 1 };
        unsafe { libc::pread(fd, (&raw mut b).cast(), 1, 5) };
        with_fd("g", libc::O_RDONLY, &|_| {});
        unsafe { libc::readv(fd, &one, 1) };
    }), &[(OPEN, "f"), (ACCESS, "f"), (OPEN, "g"), (CLOSE, "g"), (ACCESS, "f"), (CLOSE, "f")]);
    case("a file written", &|| with_fd("f", libc::O_WRONLY, &|fd| {
        unsafe { libc::write(fd, c"y".as_ptr().cast(), 1) };
    }), &[(OPEN, "f"), (IN_MODIFY, "f"), (IN_CLOSE_WRITE, "f")]);
    case("one emptied", &|| with_fd("g", libc::O_WRONLY | libc::O_TRUNC, &|_| {}),
        &[(OPEN, "g"), (IN_MODIFY, "g"), (IN_CLOSE_WRITE, "g")]);
    case("one made", &|| with_fd("new", libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, &|_| {}),
        &[(IN_CREATE, "new"), (OPEN, "new"), (IN_CLOSE_WRITE, "new")]);
    case("a copy in the kernel", &|| with_fd("f", libc::O_RDONLY, &|from| {
        with_fd("g", libc::O_WRONLY, &|to| {
            unsafe { libc::sendfile(to, from, std::ptr::null_mut(), 9000) };
        });
    }), &[(OPEN, "f"), (OPEN, "g"), (ACCESS, "f"), (IN_MODIFY, "g"), (IN_CLOSE_WRITE, "g"), (CLOSE, "f")]);
    case("O_PATH opens nothing", &|| with_fd("f", libc::O_PATH, &|_| {}), &[]);
    case("a refused open", &|| {
        sys::open(&p("nothing"), libc::O_RDONLY, 0);
        sys::open(&p("f"), libc::O_RDONLY | libc::O_DIRECTORY, 0);
    }, &[]);
    case("through /proc/self/fd", &|| with_fd("f", libc::O_RDONLY, &|fd| {
        read(fd, 1);
        sys::close(sys::open(&format!("/proc/self/fd/{fd}"), libc::O_RDONLY, 0));
    }), &[(OPEN, "f"), (ACCESS, "f"), (OPEN, "f"), (CLOSE, "f")]);
    case("a directory listed", &|| with_fd("d", libc::O_RDONLY | libc::O_DIRECTORY, &|fd| {
        let mut buf = [0u8; 1024];
        while unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) } > 0 {}
    }), &[(OPEN | IN_ISDIR, "d"), (ACCESS | IN_ISDIR, "d"), (CLOSE | IN_ISDIR, "d")]);
}

/// A queue that fills says so once, and again when it fills again: the marker
/// is there or it is not, whether or not the reader ever caught up. An indexer
/// scans everything again when it sees one, and misses what was lost without.
fn t_overflow(h: &mut Harness, dir: &str) {
    h.group("overflow");
    let limit = std::fs::read_to_string("/proc/sys/fs/inotify/max_queued_events")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    check!(h, limit > 0, "the queue's limit: {limit}");

    let watched = format!("{dir}/overflow");
    let _ = std::fs::create_dir(&watched);
    let files: Vec<_> = ["a", "b"]
        .iter()
        .map(|name| {
            let path = format!("{watched}/{name}");
            let _ = std::fs::write(&path, b"");
            cpath(&path)
        })
        .collect();
    let fd = init();
    add(fd, &watched, libc::IN_ATTRIB);
    // Turn about, or each would be the same event as the one before it and be
    // merged with it.
    let changes = |n: usize| {
        for i in 0..n {
            unsafe { libc::chmod(files[i % 2].as_ptr(), 0o644) };
        }
    };
    // Reads `n` records and counts the markers. Each is 32 bytes with a name
    // and 16 without, which the marker is, and there is no reading half of one.
    let read = |n: usize| {
        let mut markers = 0;
        for i in 0..n {
            let mut buf = [0u8; 47];
            let got = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), 47) };
            if got <= 0 {
                return (i, markers);
            }
            let mask = u32::from_ne_bytes(buf[4..8].try_into().unwrap());
            markers += usize::from(mask & libc::IN_Q_OVERFLOW != 0);
        }
        (n, markers)
    };

    changes(limit + 10);
    let half = limit / 2;
    let r = read(half);
    check!(h, r == (half, 0), "half of a full queue: {r:?}");
    changes(3);
    let r = read(limit - half + 1);
    check!(h, r.1 == 1, "then the marker: {r:?}");
    // Three are still there, so the queue has not been empty since.
    changes(limit + 10);
    let r = read(limit + 10);
    check!(h, r == (limit + 1, 1), "a second loss has its own: {r:?} of {}", limit + 1);
    sys::close(fd);
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| "/tmp/inoev".into());
    let _ = std::fs::remove_dir_all(&dir);
    unsafe { libc::mkdir(cpath(&dir).as_ptr(), 0o755) };
    let mut h = Harness::new();
    t_directory_events(&mut h, &dir);
    t_only_what_was_asked_for(&mut h, &dir);
    t_watch_a_file(&mut h, &dir);
    t_watch_management(&mut h, &dir);
    t_errors(&mut h, &dir);
    t_oneshot(&mut h, &dir);
    t_who_hears_what(&mut h, &dir);
    t_poll(&mut h, &dir);
    t_opens_and_reads(&mut h, &dir);
    t_overflow(&mut h, &dir);
    std::process::exit(h.finish());
}
