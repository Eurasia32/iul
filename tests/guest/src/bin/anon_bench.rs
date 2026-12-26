//! What private anonymous memory costs from the `mmap` to the `munmap`, all of it used or
//! a little, by one thread or by four at once.
//!
//! A measurement, not a check. Compare builds interleaved, with `compute_bench` as the
//! control. `anon_bench [case]...`; every case without an argument. Nothing here maps
//! more than 256 MB at a time.

use std::time::Instant;

const PAGE: usize = 4096;
const KB: usize = 1 << 10;
const MB: usize = 1 << 20;

/// One mapping of `len` bytes, of which every page from `first` bytes on is stored to.
fn once(len: usize, first: usize) {
    // SAFETY: a fresh private mapping, used and unmapped here.
    unsafe {
        let at = libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
        assert_ne!(at, libc::MAP_FAILED);
        for page in (first..len).step_by(PAGE) {
            at.cast::<u8>().add(page).write_volatile(1);
        }
        libc::munmap(at, len);
    }
}

/// Microseconds for each, over a fifth of a second and no less than three.
fn time(f: impl Fn()) -> f64 {
    let (start, mut n) = (Instant::now(), 0u32);
    while n < 3 || start.elapsed().as_millis() < 200 {
        f();
        n += 1;
    }
    start.elapsed().as_secs_f64() * 1e6 / f64::from(n)
}

fn main() {
    let only: Vec<String> = std::env::args().skip(1).collect();
    let case = |name: &str, f: &dyn Fn()| {
        if only.is_empty() || only.iter().any(|o| o == name) {
            println!("{name} {:.1}", time(f));
        }
    };
    for (name, len) in [("fill-256K", 256 * KB), ("fill-1M", MB), ("fill-2M", 2 * MB), ("fill-4M", 4 * MB), ("fill-16M", 16 * MB), ("fill-64M", 64 * MB)] {
        case(name, &|| once(len, 0));
    }
    // A thread's stack: the last few pages of it.
    for (name, len) in [("stack-1M", MB), ("stack-2M", 2 * MB), ("stack-8M", 8 * MB)] {
        case(name, &|| once(len, len - 5 * PAGE));
    }
    case("reserve-256M", &|| once(256 * MB, 256 * MB - 5 * PAGE));
    // Four threads that fill memory in one address space. What one maps the others wait for.
    for (name, len) in [("four-fill-4M", 4 * MB), ("four-fill-8M", 8 * MB)] {
        case(name, &|| {
            std::thread::scope(|s| {
                for _ in 0..4 {
                    s.spawn(|| (0..4).for_each(|_| once(len, 0)));
                }
            });
        });
    }
    // Eight threads with stacks of 8 MB that do nothing.
    case("threads-8M", &|| {
        let all: Vec<_> = (0..8).map(|_| std::thread::Builder::new().stack_size(8 * MB).spawn(|| {}).unwrap()).collect();
        all.into_iter().for_each(|t| t.join().unwrap());
    });
    // And a child of a process with thirty-two such mappings, which `fork` goes through.
    case("fork-32x8M", &|| {
        // SAFETY: private mappings, used and unmapped here; the child ends at once.
        unsafe {
            let all: Vec<_> = (0..32)
                .map(|_| {
                    let at = libc::mmap(std::ptr::null_mut(), 8 * MB, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
                    assert_ne!(at, libc::MAP_FAILED);
                    at.cast::<u8>().add(8 * MB - PAGE).write_volatile(1);
                    at
                })
                .collect();
            for _ in 0..4 {
                let pid = libc::fork();
                assert!(pid >= 0);
                if pid == 0 {
                    libc::_exit(0);
                }
                while libc::waitpid(pid, std::ptr::null_mut(), 0) < 0 {
                    assert_eq!(*libc::__errno_location(), libc::EINTR);
                }
            }
            all.into_iter().for_each(|at| {
                libc::munmap(at, 8 * MB);
            });
        }
    });
}
