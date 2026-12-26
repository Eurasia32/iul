//! What a reader of `/proc` takes for granted: that `/proc/self` is the
//! process, that a file read again from the start is read again, that a title a
//! process gave itself is what `ps` shows, and that nobody can write another
//! line of a file by choosing a name.
//!
//! Each was otherwise until 2026-12-25. The mounts at the end take root, and
//! are left out without.

use guest_tests::{Harness, check, cpath, sys};

fn read(path: &str) -> String {
    String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default()).into_owned()
}

fn link(path: &str) -> String {
    std::fs::read_link(path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|e| e.to_string())
}

/// The value of a line of `status`.
fn field(text: &str, name: &str) -> String {
    text.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':')).unwrap_or("absent").trim().to_string()
}

fn t_self(h: &mut Harness) {
    h.group("/proc/self");
    let me = unsafe { libc::getpid() };
    std::thread::scope(|s| {
        s.spawn(|| {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) };
            let name = c"not-the-process";
            unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) };
            check!(h, tid != i64::from(me), "this is another thread than the first");
            check!(h, link("/proc/self") == me.to_string(), "/proc/self is the process: {} of {me}", link("/proc/self"));
            let status = read("/proc/self/status");
            check!(
                h,
                field(&status, "Pid") == me.to_string() && field(&status, "Name") != "not-the-process",
                "and its status the process's: {} {}", field(&status, "Pid"), field(&status, "Name")
            );
            let want = format!("{me}/task/{tid}");
            check!(h, link("/proc/thread-self") == want, "/proc/thread-self is the thread: {}", link("/proc/thread-self"));
            check!(h, field(&read("/proc/thread-self/status"), "Name") == "not-the-process", "by name too");
        });
    });
}

/// Whether `/proc/<who>` is of a task that is in no mount, IPC or UTS namespace any more,
/// which one that has exited is not. Its user and pid namespaces are still told.
///
/// Until 2026-12-26 they were the first process's, and a program in a container could
/// `setns` out of it by way of a zombie.
fn no_namespaces(who: &str) -> bool {
    let link = |name: &str| std::fs::read_link(format!("/proc/{who}/ns/{name}")).map_err(|e| e.raw_os_error());
    let table = |name: &str| std::fs::read(format!("/proc/{who}/{name}")).map_err(|e| e.raw_os_error());
    ["mnt", "ipc", "uts", "net", "cgroup", "pid_for_children"].iter().all(|n| link(n) == Err(Some(libc::ENOENT)))
        && link("pid").is_ok()
        && link("user").is_ok()
        && ["mounts", "mountinfo"].iter().all(|n| table(n) == Err(Some(libc::EINVAL)))
}

/// The same of a zombie, and of a pidfd of one.
fn t_namespaces_of_a_zombie(h: &mut Harness) {
    h.group("a zombie's namespaces");
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe { libc::pause() };
    }
    let who = pid.to_string();
    check!(h, !no_namespaces(&who), "a child has some");
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    unsafe { libc::waitid(libc::P_PID, pid as u32, &mut info, libc::WEXITED | libc::WNOWAIT) };
    check!(h, no_namespaces(&who), "and none once it is dead");
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
    let r = unsafe { libc::setns(fd, libc::CLONE_NEWUTS) };
    check!(h, r == -1 && sys::errno() == libc::ESRCH, "setns to its pidfd: {r} errno {}", sys::errno());
    unsafe { libc::close(fd) };
    unsafe { libc::waitpid(pid, &mut 0, 0) };
}

/// `main` has called `pthread_exit` and the process goes on, as some daemons do. What its
/// other thread finds under `/proc/self`, which is the process still.
fn t_self_without_main(h: &mut Harness) {
    h.group("/proc/self after main has gone");
    /// Which of the questions had another answer, as the bits of an exit status.
    fn wrong(me: i32) -> i32 {
        let tid = unsafe { libc::syscall(libc::SYS_gettid) };
        unsafe { libc::prctl(libc::PR_SET_NAME, c"left-behind".as_ptr()) };
        let status = || read("/proc/self/status");
        for _ in 0..500 {
            if field(&status(), "State").starts_with('Z') {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let status = status();
        let list = |path: &str| -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(path)
                .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                .unwrap_or_default();
            names.sort_by_key(|n| n.parse::<i64>().unwrap_or(0));
            names
        };
        let stat = read("/proc/self/stat");
        let after = stat.rfind(')').map_or("", |i| &stat[i + 2..]);
        let asked = [
            field(&status, "State").starts_with('Z') && field(&status, "Pid") == me.to_string(),
            field(&status, "Threads") == "2" && after.split(' ').nth(17) == Some("2"),
            after.starts_with("Z ") && !read("/proc/self/comm").is_empty(),
            list("/proc/self/task") == [me.to_string(), tid.to_string()],
            field(&read(&format!("/proc/self/task/{tid}/status")), "Name") == "left-behind",
            read("/proc/thread-self/comm") == "left-behind\n",
            list("/proc").contains(&me.to_string()),
            no_namespaces("self") && !no_namespaces("thread-self"),
        ];
        asked.iter().enumerate().map(|(i, ok)| i32::from(!ok) << i).sum()
    }
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let me = unsafe { libc::getpid() };
        std::thread::spawn(move || unsafe { libc::_exit(wrong(me)) });
        unsafe { libc::syscall(libc::SYS_exit, 0) };
    }
    let mut st = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
    let what = ["status", "Threads", "stat and comm", "task", "task/<tid>", "thread-self", "its place in /proc", "its namespaces"];
    for (i, what) in what.iter().enumerate() {
        check!(h, libc::WIFEXITED(st) && libc::WEXITSTATUS(st) >> i & 1 == 0, "{what}: {st:#x}");
    }
}

fn t_read_again(h: &mut Harness) {
    h.group("read again");
    let fd = unsafe { libc::open(c"/proc/uptime".as_ptr(), libc::O_RDONLY) };
    let at = |off: i64, len: usize| {
        let mut b = vec![0u8; len];
        let n = unsafe { libc::pread(fd, b.as_mut_ptr().cast(), len, off) }.max(0) as usize;
        String::from_utf8_lossy(&b[..n]).into_owned()
    };
    let first = at(0, 64);
    std::thread::sleep(std::time::Duration::from_millis(60));
    let second = at(0, 64);
    check!(h, !first.is_empty() && first != second, "a pread at 0 is of the file as it is now: {first:?} then {second:?}");
    // What follows is of the same reading, however long it takes: a file read
    // in pieces is one file.
    let head = at(0, 3);
    std::thread::sleep(std::time::Duration::from_millis(60));
    let whole = head + &at(3, 64);
    let numbers = whole.split_whitespace().filter(|w| w.parse::<f64>().is_ok()).count();
    check!(h, whole.ends_with('\n') && numbers == 2, "and the rest continues it: {whole:?}");
    unsafe { libc::close(fd) };
}

/// Runs in a process whose arguments and environment are known: writes a title
/// over them and reads it back.
fn title(h: &mut Harness) {
    h.group("a title");
    let plain = std::fs::read("/proc/self/cmdline").unwrap_or_default();
    check!(h, plain == b"proc_views\0title\0", "the arguments, each ended: {:?}", String::from_utf8_lossy(&plain));
    let stat = read("/proc/self/stat");
    let after = stat.rfind(')').map_or("", |i| &stat[i + 2..]);
    let number = |n: usize| after.split(' ').nth(n - 3).and_then(|w| w.parse::<usize>().ok()).unwrap_or(0);
    let (start, end, env_end) = (number(48), number(49), number(51));
    check!(h, end - start == plain.len() && env_end - end > 200, "with room behind them: {}", env_end - end);
    for text in ["worker process is shutting down, slowly", "short, but over the end"] {
        let bytes = [text.as_bytes(), b"\0"].concat();
        assert!(bytes.len() > end - start);
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), start as *mut u8, bytes.len()) };
        let got = std::fs::read("/proc/self/cmdline").unwrap_or_default();
        check!(h, got == bytes, "a title past the arguments is read whole: {:?}", String::from_utf8_lossy(&got));
    }
    let bytes = vec![b'x'; env_end - start];
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), start as *mut u8, bytes.len()) };
    let got = std::fs::read("/proc/self/cmdline").unwrap_or_default();
    check!(h, got == bytes, "one with no end stops where the environment does: {} of {}", got.len(), bytes.len());
}

fn t_names(h: &mut Harness, dir: &str) {
    h.group("names");
    let name = c"a\nUid:\t0\\";
    unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) };
    let status = read("/proc/self/status");
    check!(h, status.starts_with("Name:\ta\\nUid:\t0\\\\\nUmask:"), "a thread's name is one line: {:?}", &status[..40.min(status.len())]);
    let me = unsafe { libc::getuid() }.to_string();
    check!(h, field(&status, "Uid").split('\t').next() == Some(&me), "and Uid is the kernel's: {:?}", field(&status, "Uid"));

    let path = format!("{dir}/two\nlines");
    std::fs::write(&path, [0u8; 4096]).expect("a file with a newline in its name");
    let fd = unsafe { libc::open(cpath(&path).as_ptr(), libc::O_RDONLY) };
    let map = unsafe { libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_PRIVATE, fd, 0) };
    let maps = read("/proc/self/maps");
    check!(h, maps.lines().any(|l| l.ends_with("/two\\012lines")), "a mapped file's name is on its line");
    check!(h, !maps.lines().any(|l| l == "lines"), "and on no other");
    unsafe {
        libc::munmap(map, 4096);
        libc::close(fd);
    }
    let _ = std::fs::remove_file(&path);

    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let point = format!("{dir}/caf\u{e9} #1\nx");
    let _ = std::fs::create_dir(&point);
    let r = unsafe { libc::mount(c"a #1".as_ptr(), cpath(&point).as_ptr(), c"tmpfs".as_ptr(), 0, std::ptr::null()) };
    check!(h, r == 0, "mounting on a name with an accent, a space and a newline in it");
    let want = format!("{dir}/caf\u{e9}\\040#1\\012x");
    let mounts = read("/proc/self/mounts");
    let line = mounts.lines().last().unwrap_or("");
    check!(h, line.starts_with(&format!("a\\040\\0431 {want} tmpfs ")), "/proc/self/mounts: {line:?}");
    let info = read("/proc/self/mountinfo");
    let line = info.lines().last().unwrap_or("");
    check!(h, line.contains(&format!(" / {want} ")) && line.contains(" - tmpfs a\\040\\0431 "), "mountinfo: {line:?}");
    unsafe { libc::umount2(cpath(&point).as_ptr(), 0) };
    let _ = std::fs::remove_dir(&point);
}

fn t_states(h: &mut Harness) {
    h.group("states");
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
            libc::raise(libc::SIGSTOP);
            libc::_exit(0);
        }
    }
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    let state = field(&read(&format!("/proc/{pid}/status")), "State");
    check!(h, state == "t (tracing stop)", "a traced process that has stopped: {state:?}");
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
}

/// `statm` and `status` are of one count.
fn t_statm(h: &mut Harness) {
    h.group("statm");
    let statm = read("/proc/self/statm");
    let status = read("/proc/self/status");
    let pages: Vec<i64> = statm.split_whitespace().filter_map(|w| w.parse().ok()).collect();
    let kb = |name: &str| field(&status, name).trim_end_matches(" kB").trim().parse::<i64>().unwrap_or(-1);
    check!(h, pages.len() == 7, "seven numbers: {statm:?}");
    if pages.len() == 7 {
        check!(h, pages[3] > 0 && pages[3] * 4 == kb("VmExe"), "text is the program's own: {} pages, {} kB", pages[3], kb("VmExe"));
        let data = kb("VmData") + kb("VmStk");
        // Reading the second file may take a page or two that the first had not.
        check!(h, (pages[5] * 4 - data).abs() < 256, "data is VmData and VmStk: {} pages, {data} kB", pages[5]);
    }
}

/// What a name in `/proc/self/fd` costs to find does not follow how many
/// descriptors there are: a shell, `lsof` and every reopening of `/dev/fd/N`
/// look one up, and each used to list the directory up to it, copying the
/// table for every step.
fn t_many_descriptors(h: &mut Harness) {
    h.group("many descriptors");
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    let null = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
    // The best of many: what it can cost and not what else was running.
    let cost = |fd: i32| {
        let path = cpath(&format!("/proc/self/fd/{fd}"));
        let once = || {
            let start = std::time::Instant::now();
            let mut b = [0u8; 64];
            let n = unsafe { libc::readlink(path.as_ptr(), b.as_mut_ptr().cast(), b.len()) };
            (start.elapsed().as_nanos(), &b[..n.max(0) as usize] == b"/dev/null")
        };
        let runs: Vec<_> = (0..50).map(|_| once()).collect();
        (runs.iter().map(|r| r.0).min().unwrap(), runs.iter().all(|r| r.1))
    };
    let few = unsafe { libc::fcntl(null, libc::F_DUPFD, 40) };
    let (small, ok) = cost(few);
    check!(h, ok, "the link of descriptor {few}");
    let mut opened = vec![null, few];
    let last = limit.rlim_cur.min(1000) as i32 - 1;
    for fd in few + 1..=last {
        opened.push(unsafe { libc::dup2(null, fd) });
    }
    let (large, ok) = cost(last);
    check!(h, ok, "the link of descriptor {last}");
    println!("  one name: {small} ns with {few} descriptors, {large} ns with {last}");
    check!(h, large < small * 8 + 20_000, "finding a name costs what it did with fewer: {small} ns, then {large} ns");
    let listed = std::fs::read_dir("/proc/self/fd").map_or(0, |d| d.count()) as i32;
    // The directory's own descriptor is one of them.
    check!(h, listed >= last - few + 2, "and all of them are listed: {listed}");
    for bad in ["1000000", "01", "-1", "x", "+3"] {
        let r = unsafe { libc::access(cpath(&format!("/proc/self/fd/{bad}")).as_ptr(), libc::F_OK) };
        check!(h, r == -1 && guest_tests::sys::errno() == libc::ENOENT, "{bad} is no descriptor's name");
    }
    for fd in opened {
        unsafe { libc::close(fd) };
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut h = Harness::new();
    if args.get(1).is_some_and(|a| a == "title") {
        title(&mut h);
        std::process::exit(h.finish());
    }
    let dir = args.get(1).cloned().unwrap_or_else(|| "/tmp/proc-views".into());
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    t_self(&mut h);
    t_self_without_main(&mut h);
    t_namespaces_of_a_zombie(&mut h);
    t_read_again(&mut h);
    use std::os::unix::process::CommandExt as _;
    let titled = std::process::Command::new("/proc/self/exe")
        .arg0("proc_views")
        .arg("title")
        .env_clear()
        .env("ROOM", "r".repeat(300))
        .status();
    check!(h, titled.as_ref().is_ok_and(|s| s.success()), "the process that writes a title: {titled:?}");
    t_names(&mut h, &dir);
    t_states(&mut h);
    t_statm(&mut h);
    t_many_descriptors(&mut h);
    std::process::exit(h.finish());
}
