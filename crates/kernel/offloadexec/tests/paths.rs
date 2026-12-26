//! The files an in-process handler is given are the ones the guest named.

use asbestos_gadgets as _;
use iul as _;

mod common;

use std::collections::HashMap;
use std::ffi::{CString, c_char, c_int};
use std::path::PathBuf;
use std::sync::{Mutex, Once};

use guest_errno::c_int_::ENOEXEC;
use taskview::ffi;

use common::{exec, guest_file, install, process, register, root};

const PWD: ffi::At<'static> = ffi::At::Pwd;

/// The arguments and the working directory a handler had.
type Shown = (Vec<String>, PathBuf);

/// What a handler was called.
static CALLED: Mutex<Option<String>> = Mutex::new(None);

extern "C" fn called(argc: c_int, argv: *mut *mut c_char, _: c_int, _: c_int, _: c_int) -> c_int {
    // SAFETY: as in `show`.
    let args = unsafe { common::args(argc, argv) };
    *CALLED.lock().unwrap() = Some(args[0].clone());
    0
}

/// By its first argument.
static SHOWN: Mutex<Option<HashMap<String, Shown>>> = Mutex::new(None);

extern "C" fn show(argc: c_int, argv: *mut *mut c_char, _: c_int, _: c_int, _: c_int) -> c_int {
    // SAFETY: what this was called with.
    let args = unsafe { common::args(argc, argv) };
    let cwd = std::env::current_dir().unwrap();
    SHOWN.lock().unwrap().get_or_insert_default().insert(args[1].clone(), (args[2..].to_vec(), cwd));
    0
}

/// Writes its name to each file it is given.
extern "C" fn make(argc: c_int, argv: *mut *mut c_char, _: c_int, _: c_int, _: c_int) -> c_int {
    // SAFETY: as in `show`.
    let args = unsafe { common::args(argc, argv) };
    let made = args[1..].iter().all(|path| std::fs::write(path, path).is_ok());
    c_int::from(!made)
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// `/in.txt`, `/dir`, a system of its own under `/jail`, a fakefs at `/fake`
/// and a tmpfs at `/tmpfs`; and a file of the host's beside the guest's root.
fn tree() -> &'static std::path::Path {
    static MADE: Once = Once::new();
    MADE.call_once(|| {
        register("show", show);
        register("make", make);
        register("called", called);
        for dir in ["dir", "jail/dir", "fake", "tmpfs"] {
            std::fs::create_dir_all(root().join(dir)).unwrap();
        }
        for file in ["in.txt", "jail/in.txt", "../outside"] {
            std::fs::write(root().join(file), file).unwrap();
        }
        let fake = root().join("../fakefs");
        std::fs::create_dir_all(fake.join("data")).unwrap();
        let fake = fake.canonicalize().unwrap();
        assert_eq!(fakedb::db::create_at(&c(fake.to_str().unwrap())), Ok(()));
        let data = c(fake.join("data").to_str().unwrap());
        assert_eq!(fs_mount::mount(fs_fake::fakefs.0, &data, c"/fake", c"", 0), Ok(()));
        assert_eq!(fs_mount::mount(tmpfs::tmpfs.0, c"tmpfs", c"/tmpfs", c"", 0), Ok(()));
        process(|| {
            assert_eq!(fs_generic::symlink_at(c"/in.txt", PWD, c"/link"), 0);
            assert_eq!(fs_generic::symlink_at(c"in.txt", PWD, c"/beside"), 0);
            // Where only the host has a file, and a directory.
            let outside = root().join("../outside").canonicalize().unwrap();
            assert_eq!(fs_generic::symlink_at(&c(outside.to_str().unwrap()), PWD, c"/out"), 0);
            assert_eq!(fs_generic::symlink_at(&c(outside.parent().unwrap().to_str().unwrap()), PWD, c"/outdir"), 0);
            assert_eq!(fs_generic::mkdir_at(PWD, c"/x:", 0o755), 0);
            // Names that a program may take for something else.
            assert_eq!(fs_generic::symlink_at(&c(outside.to_str().unwrap()), PWD, c"/-l"), 0);
            assert_eq!(fs_generic::mkdir_at(PWD, c"/-d", 0o755), 0);
            assert_eq!(fs_generic::symlink_at(&c("/%2e%2e/outside"), PWD, c"/coded"), 0);
            assert_eq!(fs_generic::symlink_at(&c("/in.txt"), PWD, c"/50%"), 0);
            drop(guest_file("/out?x"));
            drop(guest_file("/out#x"));
            assert_eq!(fs_generic::mkdir_at(PWD, c"/fake/dir", 0o755), 0);
            drop(guest_file("/fake/real"));
            assert_eq!(fs_generic::symlink_at(c"/fake/real", PWD, c"/fake/link"), 0);
            assert_eq!(fs_generic::mknod_at(PWD, c"/fake/null", (ffi::S_IFCHR | 0o666) as u16, 1 << 8 | 3), 0);
            assert_eq!(fs_generic::mknod_at(PWD, c"/fake/blk", (ffi::S_IFBLK | 0o660) as u16, 8 << 8), 0);
            drop(guest_file("/tmpfs/x"));
        })
        .recv()
        .unwrap();
    });
    root()
}

/// The host's directory behind `/fake`.
fn fake() -> PathBuf {
    tree().parent().unwrap().join("fakefs/data")
}

fn enter(root: &'static str, cwd: &'static str) {
    let open = |path: &str| fs_generic::generic_openat(PWD, &c(path), ffi::O_RDONLY_ as c_int, 0).unwrap();
    let dir = open(root);
    taskview::with_current_fs(|fs| fs.chroot(dir)).unwrap();
    let dir = open(cwd);
    taskview::with_current_fs(|fs| fs.chdir(dir)).unwrap();
    let out = open("/");
    (0..3).for_each(|_| install(&out));
}

#[test]
fn an_argument_is_the_file_the_guest_means() {
    let host = tree();
    let at = |path: &str| host.join(path).to_str().unwrap().to_owned();
    let in_fake = |path: &str| fake().join(path).to_str().unwrap().to_owned();
    for (n, (jail, cwd, arg, want)) in [
        ("/", "/", "/in.txt", at("in.txt")),
        ("/", "/", "/dir/", at("dir/")),
        // Above the root is the root, as it is to the guest.
        ("/", "/", "/../outside", at("outside")),
        ("/", "/dir", "../../../outside", at("outside")),
        ("/", "/dir", "../in.txt", at("in.txt")),
        ("/", "/dir", "../none/../../outside", at("outside")),
        // A system of the guest's own, which is where its paths begin.
        ("/jail", "/", "/in.txt", at("jail/in.txt")),
        ("/jail", "/dir", "/../in.txt", at("jail/in.txt")),
        ("/jail", "/dir", "../../in.txt", at("jail/in.txt")),
        // Links, which only the guest's own walk follows in a fakefs.
        ("/", "/", "/link", at("in.txt")),
        ("/", "/", "/fake/link", in_fake("real")),
        ("/", "/", "/fake/dir/new", in_fake("dir/new")),
        ("/", "/", "/fake/no_such_dir/x", in_fake("no_such_dir/x")),
        ("/", "/", "fake/no_such_dir/x", in_fake("no_such_dir/x")),
        ("/", "/", "/fake/null", "/dev/null".into()),
        // A name nothing has, which is not the host's file of that name.
        ("/", "/", "/none/such/x", at("none/such/x")),
        // And what is not a path, or is the working directory's.
        ("/", "/", "https://example.com/a/../b", "https://example.com/a/../b".into()),
        ("/", "/", "in..txt", "in..txt".into()),
        ("/", "/dir", "./x", "./x".into()),
        ("/", "/", "s/../X/", "s/../X/".into()),
        ("/", "/", "-I../../include", "-I../../include".into()),
        ("/", "/", "a word, and/or two", "a word, and/or two".into()),
        ("/", "/", "dir/none/x", "dir/none/x".into()),
        // Unless it is a link that the host follows to somewhere else, or not at all.
        ("/", "/", "link", at("in.txt")),
        ("/", "/", "beside", "beside".into()),
        ("/", "/fake", "link", in_fake("real")),
        ("/", "/", "fake/link", in_fake("real")),
        ("/", "/fake", "null", "/dev/null".into()),
        // Nor is a name a URL that is one of a directory here.
        ("/", "/", "x://../../../../outside", at("outside")),
        ("/", "/", "file:///in.txt", format!("file://{}", at("in.txt"))),
        ("/", "/", "file:/../../outside", format!("file:{}", at("outside"))),
        ("/", "/", "file:nonexistent/../../../../outside", format!("file:{}", at("outside"))),
        ("/", "/dir", "file:x", "file:x".into()),
        ("/", "/", "FILE:///in.txt", format!("FILE://{}", at("in.txt"))),
        ("/", "/", "file:-d/../in.txt", format!("file:{}", at("in.txt"))),
        // An option is one, though a path to the guest.
        ("/", "/", "-d", "-d".into()),
        ("/", "/", "-", "-".into()),
        ("/", "/", "--out=/in.txt", "--out=/in.txt".into()),
        ("/", "/", "50%", at("in.txt")),
    ]
    .into_iter()
    .enumerate()
    {
        let tag = format!("argument {n}");
        let run = exec(&["show", &tag, arg], move || enter(jail, cwd));
        assert_eq!(run.status(), Some(0), "{arg}");
        let (args, ran_in) = SHOWN.lock().unwrap().as_mut().unwrap().remove(&tag).unwrap();
        assert_eq!(args, [want], "{arg} from {cwd} in {jail}");
        let in_the_root = host.join(jail.trim_start_matches('/')).join(cwd.trim_start_matches('/'));
        assert_eq!(ran_in, if cwd == "/fake" { fake() } else { in_the_root });
    }
}

/// A program of many names goes by the one it was called.
#[test]
fn a_program_has_the_name_it_was_called_by() {
    tree();
    process(|| assert_eq!(fs_generic::symlink_at(c"/in.txt", PWD, c"/called"), 0)).recv().unwrap();
    assert_eq!(exec(&["called"], || enter("/", "/")).status(), Some(0));
    assert_eq!(CALLED.lock().unwrap().as_deref(), Some("called"));
}

/// Emulated instead, if there is anything to emulate.
#[test]
fn a_file_the_host_does_not_have_is_not_offloaded() {
    tree();
    for (cwd, arg) in [
        ("/", "/tmpfs/x"),
        ("/", "tmpfs/x"),
        ("/", "/tmpfs/no_such_dir/x"),
        ("/", "tmpfs/no_such_dir/x"),
        ("/tmpfs", "/in.txt"),
        ("/", "/fake/blk"),
        // Links to what the guest does not have and the host does.
        ("/", "/out"),
        ("/", "out"),
        ("/", "/outdir/new"),
        ("/", "outdir/new"),
        ("/", "/outdir/sub/new"),
        ("/", "outdir/sub/new"),
        ("/dir", "../out"),
        ("/", "file:///out"),
        ("/", "file:///%2e%2e/outside"),
        ("/", "file:///coded"),
        ("/", "FILE:///out"),
        // `/out` to one program and a file beside it to another.
        ("/", "file:///out?x"),
        ("/", "file:///out#x"),
        ("/", "file://localhost/in.txt"),
        // Files, if the program says that its options have ended.
        ("/", "-l"),
        ("/", "-d/../../outside"),
    ] {
        let run = exec(&["show", "refused", arg], move || enter("/", cwd));
        assert_eq!(run.errno(), Some(ENOEXEC), "{arg} from {cwd}");
    }
    assert!(!SHOWN.lock().unwrap().get_or_insert_default().contains_key("refused"));
}

/// A fakefs shows the guest what its database names, and a native program writes
/// past that.
#[test]
fn what_a_program_makes_is_there_for_the_guest() {
    tree();
    let run = exec(&["make", "by-name", ".by-dotfile", "./by-dot", "../beside", "/fake/dir/by-path"], || enter("/", "/fake/dir"));
    assert_eq!(run.status(), Some(0));
    let found = process(|| {
        ["/fake/dir/by-name", "/fake/dir/.by-dotfile", "/fake/dir/by-dot", "/fake/beside", "/fake/dir/by-path"].map(|path| {
            let mut st = ffi::statbuf::default();
            fs_generic::generic_statat(PWD, &c(path), &mut st, false)
        })
    });
    assert_eq!(found.recv().unwrap(), [0; 5]);
}
