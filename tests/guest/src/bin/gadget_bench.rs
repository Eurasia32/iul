//! What the interpreter's commonest and dearest instructions cost, and what one
//! thread pays for another's `mmap`.
//!
//! A measurement, not a check. `add` and `mul` are the controls: a gadget costs a
//! dispatch plus its own body, so the interesting number is the difference
//! from `add`, and a change that moves `add` moved the machine.
//!
//!   gadget_bench [<iterations, millions>]

use std::arch::asm;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Eight copies of an instruction to a loop iteration, with whatever sets up
/// their operands ahead of it.
macro_rules! bench {
    ($name:expr, $iters:expr, $insn:expr) => {{
        let n: u64 = $iters / 8;
        let t = Instant::now();
        // SAFETY: register arithmetic on registers named as clobbered.
        unsafe {
            asm!(
                "movi v1.16b, #0x5a", "movi v0.16b, #0x33", "mov x9, #7", "mov x10, #9",
                "cmp x9, x10",
                "2:",
                $insn, $insn, $insn, $insn, $insn, $insn, $insn, $insn,
                "sub {n}, {n}, #1",
                "cbnz {n}, 2b",
                n = inout(reg) n => _,
                out("x8") _, out("x9") _, out("x10") _, out("v0") _, out("v1") _,
                options(nostack),
            );
        }
        println!("{:<26} {:8.2} ns/insn", $name, t.elapsed().as_nanos() as f64 / (n as f64 * 8.0));
    }};
}

/// `n` calls through a pointer to a function that does nothing.
fn indirect_calls(n: u64) -> f64 {
    let t = Instant::now();
    // SAFETY: the leaf is the label below and touches nothing.
    unsafe {
        asm!(
            "adr {f}, 3f",
            "2:", "blr {f}", "sub {n}, {n}, #1", "cbnz {n}, 2b", "b 4f",
            "3:", "ret",
            "4:",
            n = inout(reg) n => _, f = out(reg) _, out("x30") _,
        );
    }
    t.elapsed().as_nanos() as f64 / n as f64
}

/// `n` bytecodes through a threaded interpreter: four handlers, each ending in a
/// `br` to the next one, which is what CPython and V8's Ignition are made of.
fn threaded_code(n: u64) -> f64 {
    let t = Instant::now();
    // SAFETY: jumps between the labels below, by a table on this frame.
    unsafe {
        let mut table = [0u64; 4];
        asm!(
            "adr x8, 10f", "str x8, [{t}]", "adr x8, 11f", "str x8, [{t}, #8]",
            "adr x8, 12f", "str x8, [{t}, #16]", "adr x8, 13f", "str x8, [{t}, #24]",
            // The next opcode is a counter's low bits, so all four are used.
            "10:", "add x10, x10, #1", "b 14f",
            "11:", "eor x10, x10, x9", "b 14f",
            "12:", "add x10, x10, x9", "b 14f",
            "13:", "sub x10, x10, #3",
            "14:", "subs {n}, {n}, #1", "b.eq 15f", "and x8, {n}, #3", "ldr x8, [{t}, x8, lsl #3]", "br x8",
            "15:",
            t = in(reg) table.as_mut_ptr(), n = inout(reg) n => _,
            out("x8") _, inout("x9") 5u64 => _, inout("x10") 1u64 => _,
        );
    }
    t.elapsed().as_nanos() as f64 / n as f64
}

/// ChaCha20's double round over four blocks at a time, in the shape every NEON
/// implementation has: add, exclusive-or, and a rotate that is `shl` + `sri`.
fn chacha_blocks(rounds: u64) -> f64 {
    use std::arch::aarch64::*;
    let t = Instant::now();
    // SAFETY: AdvSIMD is baseline.
    unsafe {
        let mut v: [uint32x4_t; 16] = std::array::from_fn(|i| vdupq_n_u32(0x6170_7865 ^ i as u32));
        macro_rules! rotl {
            ($x:expr, $n:literal) => {
                vsriq_n_u32::<{ 32 - $n }>(vshlq_n_u32::<$n>($x), $x)
            };
        }
        macro_rules! quarter {
            ($a:literal, $b:literal, $c:literal, $d:literal) => {
                v[$a] = vaddq_u32(v[$a], v[$b]);
                v[$d] = rotl!(veorq_u32(v[$d], v[$a]), 16);
                v[$c] = vaddq_u32(v[$c], v[$d]);
                v[$b] = rotl!(veorq_u32(v[$b], v[$c]), 12);
                v[$a] = vaddq_u32(v[$a], v[$b]);
                v[$d] = rotl!(veorq_u32(v[$d], v[$a]), 8);
                v[$c] = vaddq_u32(v[$c], v[$d]);
                v[$b] = rotl!(veorq_u32(v[$b], v[$c]), 7);
            };
        }
        for _ in 0..rounds {
            quarter!(0, 4, 8, 12);
            quarter!(1, 5, 9, 13);
            quarter!(2, 6, 10, 14);
            quarter!(3, 7, 11, 15);
            quarter!(0, 5, 10, 15);
            quarter!(1, 6, 11, 12);
            quarter!(2, 7, 8, 13);
            quarter!(3, 4, 9, 14);
        }
        std::hint::black_box(v);
    }
    t.elapsed().as_nanos() as f64 / rounds as f64
}

/// Sixty-four functions called through a table, each with a page of data of its
/// own, which is enough working set for a lost cache to show.
fn work(calls: u64, data: &[u64]) -> u64 {
    macro_rules! table {
        ($($i:literal)*) => { [$({
            #[inline(never)]
            fn f(d: &[u64], x: u64) -> u64 { x.wrapping_mul(31).wrapping_add(d[$i * 512]) ^ $i }
            f as fn(&[u64], u64) -> u64
        }),*] };
    }
    let table = std::hint::black_box(table!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27
        28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63));
    let mut x = 1;
    for i in 0..calls {
        x = table[(i & 63) as usize](data, x);
    }
    x
}

/// `work` while another thread maps and unmaps a page every `every`, or does not.
/// Answers ns per call and how many times the other thread got round.
fn beside_a_mapper(calls: u64, every: Option<Duration>) -> (f64, u64) {
    let data = vec![3u64; 64 * 512];
    let done = AtomicBool::new(false);
    let laps = AtomicU64::new(0);
    std::thread::scope(|s| {
        if let Some(every) = every {
            let (done, laps) = (&done, &laps);
            s.spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    // SAFETY: a page nothing else knows about.
                    unsafe {
                        let p = libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
                        libc::munmap(p, 4096);
                    }
                    laps.fetch_add(1, Ordering::Relaxed);
                    std::thread::sleep(every);
                }
            });
        }
        std::hint::black_box(work(1000, &data));
        let t = Instant::now();
        std::hint::black_box(work(calls, &data));
        let ns = t.elapsed().as_nanos() as f64 / calls as f64;
        done.store(true, Ordering::Relaxed);
        (ns, laps.load(Ordering::Relaxed))
    })
}

fn main() {
    let millions: u64 = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(8);
    let Some(n) = (millions > 0).then(|| millions.checked_mul(1_000_000)).flatten() else {
        eprintln!("gadget_bench: iterations (in millions) must be a positive integer without overflow");
        std::process::exit(2);
    };
    bench!("add x (control)", n, "add x8, x9, x10");
    bench!("add v.4s (control)", n, "add v1.4s, v1.4s, v0.4s");
    bench!("movz", n, "movz x8, #0x1234, lsl #16");
    bench!("movn", n, "movn x8, #0x1234");
    bench!("movk", n, "movk x8, #0x1234, lsl #16");
    bench!("csel", n, "csel x8, x9, x10, lt");
    bench!("cset", n, "cset w8, ne");
    bench!("cinc", n, "cinc x8, x9, hi");
    bench!("shl v.4s", n, "shl v0.4s, v1.4s, #7");
    bench!("shl v.16b", n, "shl v0.16b, v1.16b, #3");
    bench!("ushr v.4s", n, "ushr v0.4s, v1.4s, #7");
    bench!("sshr v.2d", n, "sshr v0.2d, v1.2d, #7");
    bench!("usra v.2d", n, "usra v0.2d, v1.2d, #7");
    bench!("sri v.4s", n, "sri v0.4s, v1.4s, #25");
    bench!("sli v.8h", n, "sli v0.8h, v1.8h, #3");
    println!("{:<26} {:8.2} ns/double round", "chacha20 x4 (shl+sri)", chacha_blocks(n / 200));
    println!("{:<26} {:8.2} ns/call", "blr + ret", indirect_calls(n / 4));
    println!("{:<26} {:8.2} ns/bytecode", "br, threaded code", threaded_code(n / 4));
    let calls = n / 4;
    for (name, every) in [
        ("calls, alone", None),
        ("calls, mmap every 1 ms", Some(Duration::from_millis(1))),
        ("calls, mmap every 100 us", Some(Duration::from_micros(100))),
    ] {
        let (ns, laps) = beside_a_mapper(calls, every);
        println!("{name:<26} {ns:8.2} ns/call  ({laps} mmap+munmap)");
    }
}
